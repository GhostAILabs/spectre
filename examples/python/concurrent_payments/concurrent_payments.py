"""Concurrent payments and refund state machine (Python).

Part 1 — Exhaustive BFS (`spectre.Model`):
- At most one `Charge` effect is emitted per payment (only on initial `Submit` from `Draft`).
- Cancelling an in-flight authorization emits a compensating `Void` effect.
- Refunded + pending amounts never exceed the captured amount, and `Refunded` equals the full capture.
- Every reachable state can reach `Refunded` or `Cancelled`, and terminal states are immutable.

Part 2 — Unbounded-Length SMT Inductive Proof (`spectre.SmtProof`):
- Zero-install `BuiltIn` proves $10B per-variable balance bounds by interval refinement.
- `Z3` and `Cvc5` prove the relational conservation invariant
  `available + reserved + settled == total_deposited` over $10B balances for unbounded execution
  lengths, and refute a buggy unguarded `settle_unguarded` transition with a concrete
  counterexample.
"""

from __future__ import annotations

import asyncio
import os
import pathlib
import shutil
import sys

try:
    import spectre
except ImportError:
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "bindings/python/python"))
    import spectre

MAX_CENTS = 1_000_000_000_000  # $10,000,000,000.00 in integer cents

ALL_PHASES = ("Draft", "Authorizing", "Cancelling", "Captured", "Refunding", "Refunded", "Cancelled")
TERMINAL = frozenset({"Refunded", "Cancelled"})


def make_payment(amount_cents: int = 100) -> dict:
    return {
        "status": "Draft",
        "pending_cents": 0,
        "amount_cents": amount_cents,
        "captured_cents": 0,
        "refunded_cents": 0,
        "charges_emitted": 0,
    }


def is_terminal(state: dict) -> bool:
    return state["status"] in TERMINAL


def on_draft(s: dict, ev: dict) -> tuple[dict, list[dict]]:
    if ev["type"] == "Submit" and s["amount_cents"] > 0:
        return {**s, "status": "Authorizing", "charges_emitted": s["charges_emitted"] + 1}, [
            {"type": "Charge", "cents": s["amount_cents"]}
        ]
    if ev["type"] == "Cancel":
        return {**s, "status": "Cancelled"}, []
    return s, []


def on_authorizing(s: dict, ev: dict) -> tuple[dict, list[dict]]:
    if ev["type"] == "ChargeSucceeded":
        return {**s, "status": "Captured", "captured_cents": s["amount_cents"]}, []
    if ev["type"] == "ChargeFailed":
        return {**s, "status": "Cancelled"}, []
    if ev["type"] == "Cancel":
        return {**s, "status": "Cancelling"}, [{"type": "Void", "cents": s["amount_cents"]}]
    return s, []


def on_cancelling(s: dict, ev: dict) -> tuple[dict, list[dict]]:
    if ev["type"] == "VoidSucceeded":
        return {**s, "status": "Cancelled"}, []
    if ev["type"] == "VoidFailed":
        return s, [{"type": "Void", "cents": s["amount_cents"]}]
    if ev["type"] == "ChargeSucceeded":
        return {**s, "status": "Captured", "captured_cents": s["amount_cents"]}, []
    return s, []


def on_captured(s: dict, ev: dict) -> tuple[dict, list[dict]]:
    if ev["type"] == "RequestRefund" and 0 < ev["cents"] <= s["captured_cents"] - s["refunded_cents"]:
        return {**s, "status": "Refunding", "pending_cents": ev["cents"]}, [
            {"type": "Refund", "cents": ev["cents"]}
        ]
    return s, []


def on_refunding(s: dict, ev: dict) -> tuple[dict, list[dict]]:
    if ev["type"] == "RefundSucceeded":
        refunded = s["refunded_cents"] + s["pending_cents"]
        status = "Refunded" if refunded == s["captured_cents"] else "Captured"
        return {**s, "status": status, "refunded_cents": refunded, "pending_cents": 0}, []
    if ev["type"] == "RefundFailed":
        return {**s, "status": "Captured", "pending_cents": 0}, []
    return s, []


TRANSITIONS = {
    "Draft": on_draft,
    "Authorizing": on_authorizing,
    "Cancelling": on_cancelling,
    "Captured": on_captured,
    "Refunding": on_refunding,
}

EVENTS = [
    {"type": "Submit"},
    {"type": "ChargeSucceeded"},
    {"type": "ChargeFailed"},
    {"type": "VoidSucceeded"},
    {"type": "VoidFailed"},
    {"type": "RefundSucceeded"},
    {"type": "RefundFailed"},
    {"type": "Cancel"},
    *({"type": "RequestRefund", "cents": c} for c in (0, 20, 40, 60, 100, 150)),
]

MODEL = (
    spectre.Model(
        make_payment(100),
        transitions=TRANSITIONS,
        events=lambda _s: EVENTS,
        phase=lambda s: s["status"],
        phases=ALL_PHASES,
        terminal=is_terminal,
    )
    .in_phase(
        "Refunded",
        "refunded payments match the full captured amount",
        lambda s: s["refunded_cents"] == s["captured_cents"],
    )
    .on_transition(
        "Captured",
        "Refunding",
        "refund effect matches the pending refund amount",
        lambda _o, _e, n, fx: fx == [{"type": "Refund", "cents": n["pending_cents"]}],
    )
    .on_transition(
        "Authorizing",
        "Cancelling",
        "cancelling in-flight authorization emits compensating Void",
        lambda o, ev, _n, fx: (
            ev["type"] != "Cancel" or fx == [{"type": "Void", "cents": o["amount_cents"]}]
        ),
    )
    .post(
        "at most one Charge per transition",
        lambda _o, _e, _n, fx: sum(1 for e in fx if e["type"] == "Charge") <= 1,
    )
    .never("more than one charge is ever emitted", lambda s: s["charges_emitted"] > 1)
    .never(
        "refunded amount exceeds captured amount",
        lambda s: s["refunded_cents"] + s["pending_cents"] > s["captured_cents"],
    )
    .effect_requires(
        "payments are never double-charged",
        lambda e: e["type"] == "Charge",
        lambda old, _e, nxt: (
            nxt["charges_emitted"] <= 1
            and old["status"] == "Draft"
            and old["charges_emitted"] == 0
        )
        or "duplicate Charge effect",
    )
    .terminal_immutable()
    .can_always_reach_terminal()
    .require_phases(ALL_PHASES)
)


class PaymentDriver:
    def __init__(self, script: list[dict]) -> None:
        self._events = iter(script)
        self.effects: list[dict] = []

    def next_event(self, state: dict) -> dict | None:
        del state
        return next(self._events, None)

    def handle(self, effect: dict) -> list[dict]:
        self.effects.append(effect)
        if effect["type"] == "Charge":
            return [{"type": "ChargeSucceeded"}]
        if effect["type"] == "Refund":
            return [{"type": "RefundSucceeded"}]
        return []


# ============================================================================
# Part 2: Unbounded-Length SMT Inductive Proofs ($10B Ledger Conservation)
# ============================================================================


def payment_balance_bounds_proof() -> spectre.SmtProof:
    balance = spectre.SymInt.var("balance")
    return (
        spectre.SmtProof()
        .var("balance", 0, MAX_CENTS)
        .init(balance == 0)
        .invariant("balance stays within 0..=$10B", (balance >= 0) & (balance <= MAX_CENTS))
        .transition("credit_dollar", balance <= (MAX_CENTS - 100), {"balance": balance + 100})
        .transition("debit_dollar", balance >= 100, {"balance": balance - 100})
    )


def payment_ledger_conservation_proof() -> spectre.SmtProof:
    available = spectre.SymInt.var("available")
    reserved = spectre.SymInt.var("reserved")
    settled = spectre.SymInt.var("settled")
    total_deposited = spectre.SymInt.var("total_deposited")
    amount = spectre.SymInt.var("amount")
    return (
        spectre.SmtProof()
        .var("available", 0, MAX_CENTS)
        .var("reserved", 0, MAX_CENTS)
        .var("settled", 0, MAX_CENTS)
        .var("total_deposited", 0, MAX_CENTS)
        .var("amount", 1, MAX_CENTS)
        .init(
            (available == 0)
            & (reserved == 0)
            & (settled == 0)
            & (total_deposited == 0)
            & (amount >= 1)
            & (amount <= MAX_CENTS)
        )
        .invariant(
            "ledger conservation: available + reserved + settled == total_deposited",
            (available + reserved + settled) == total_deposited,
        )
        .transition(
            "deposit",
            (total_deposited + amount) <= MAX_CENTS,
            {"available": available + amount, "total_deposited": total_deposited + amount},
        )
        .transition(
            "place_hold",
            available >= amount,
            {"available": available - amount, "reserved": reserved + amount},
        )
        .transition(
            "settle_hold",
            reserved >= amount,
            {"reserved": reserved - amount, "settled": settled + amount},
        )
        .transition(
            "release_hold",
            reserved >= amount,
            {"reserved": reserved - amount, "available": available + amount},
        )
    )


def buggy_payment_settle_proof() -> spectre.SmtProof:
    available = spectre.SymInt.var("available")
    reserved = spectre.SymInt.var("reserved")
    settled = spectre.SymInt.var("settled")
    total_deposited = spectre.SymInt.var("total_deposited")
    amount = spectre.SymInt.var("amount")
    return (
        spectre.SmtProof()
        .var("available", 0, MAX_CENTS)
        .var("reserved", 0, MAX_CENTS)
        .var("settled", 0, MAX_CENTS)
        .var("total_deposited", 0, MAX_CENTS)
        .var("amount", 1, MAX_CENTS)
        .init(
            (available == 0)
            & (reserved == 0)
            & (settled == 0)
            & (total_deposited == 0)
            & (amount >= 1)
            & (amount <= MAX_CENTS)
        )
        .invariant(
            "ledger conservation: available + reserved + settled == total_deposited",
            (available + reserved + settled) == total_deposited,
        )
        # BUG: omits `reserved >= amount` guard before debiting `reserved`!
        .transition(
            "settle_unguarded",
            (available >= 100)
            & (available <= MAX_CENTS - 100)
            & ((settled + amount) <= MAX_CENTS),
            {"reserved": reserved - amount, "settled": settled + amount},
        )
    )


def _has_local_solver(env_var: str, exe_name: str, cached_path: str | None) -> bool:
    if os.environ.get(env_var):
        return True
    if shutil.which(exe_name) is not None:
        return True
    if cached_path is not None and pathlib.Path(cached_path).is_file():
        return True
    return False


def _verify_relational_backend(
    backend: spectre.Z3 | spectre.Cvc5, expected_method: str
) -> None:
    cfg = spectre.SmtConfig(timeout_ms=5_000)
    proved = payment_ledger_conservation_proof().verify(backend, config=cfg).assert_proved()
    assert proved.is_proved and proved.method == expected_method
    print(f"PASS [SMT {expected_method} conservation]: {proved.format_compact()}")

    refuted = buggy_payment_settle_proof().verify(backend, config=cfg)
    assert refuted.is_counterexample
    assert refuted.phase == "step:settle_unguarded"
    assert refuted.counterexample is not None
    assert refuted.counterexample["reserved"] < refuted.counterexample["amount"]
    print(f"PASS [SMT {expected_method} bug refutation]: {refuted.format_compact()}")


def verify_smt() -> None:
    bounds = payment_balance_bounds_proof().verify(spectre.BuiltIn()).assert_proved()
    assert bounds.is_proved and bounds.method == "interval-refinement"
    print(f"PASS [SMT BuiltIn bounds]: {bounds.format_compact()}")

    relational_builtin = payment_ledger_conservation_proof().verify(spectre.BuiltIn())
    assert relational_builtin.is_unknown
    buggy_builtin = buggy_payment_settle_proof().verify(spectre.BuiltIn())
    assert buggy_builtin.is_unknown
    print(f"INFO [SMT BuiltIn relational boundary]: {relational_builtin.format_compact()}")

    if os.environ.get("SPECTRE_REQUIRE_Z3") == "1":
        _verify_relational_backend(spectre.Z3.ensure_installed(), "z3")
    elif _has_local_solver("SPECTRE_Z3_BIN", "z3", spectre.Z3.cached_binary_path()):
        _verify_relational_backend(spectre.Z3(), "z3")
    else:
        print("SKIP [SMT z3]: `z3` not found (set SPECTRE_REQUIRE_Z3=1 to auto-install)")

    if os.environ.get("SPECTRE_REQUIRE_CVC5") == "1":
        _verify_relational_backend(spectre.Cvc5.ensure_installed(), "cvc5")
    elif _has_local_solver("SPECTRE_CVC5_BIN", "cvc5", spectre.Cvc5.cached_binary_path()):
        _verify_relational_backend(spectre.Cvc5(), "cvc5")
    else:
        print("SKIP [SMT cvc5]: `cvc5` not found (set SPECTRE_REQUIRE_CVC5=1 to auto-install)")


async def main() -> None:
    # Part 1: Exhaustive BFS + Actor execution
    report = MODEL.verify(10_000).assert_ok()
    assert report.phases_reached == 7
    print(f"PASS [Concurrent Payments BFS]: {report.format_compact()}")

    driver = PaymentDriver([
        {"type": "Submit"},
        {"type": "Submit"},
        {"type": "RequestRefund", "cents": 40},
        {"type": "RequestRefund", "cents": 80},
        {"type": "RequestRefund", "cents": 60},
    ])
    final_state = await MODEL.actor(driver)
    assert final_state["status"] == "Refunded" and final_state["refunded_cents"] == 100
    assert len(driver.effects) == 3
    print(f"Actor finished: {final_state['status']} ({len(driver.effects)} effects)")

    # Part 2: Unbounded-length SMT inductive proofs ($10B balances)
    verify_smt()


if __name__ == "__main__":
    asyncio.run(main())
