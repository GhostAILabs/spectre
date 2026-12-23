"""Concurrent payments and refund state machine (Python).

Proves no double-charge, no over-refund, exact full refund, and terminal immutability.
"""

from __future__ import annotations

import asyncio
import pathlib
import sys

try:
    import spectre
except ImportError:
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "bindings/python/python"))
    import spectre

ALL_PHASES = ("Draft", "Authorizing", "Captured", "Refunding", "Refunded", "Cancelled")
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
    if ev["type"] in ("ChargeFailed", "Cancel"):
        return {**s, "status": "Cancelled"}, []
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
    "Captured": on_captured,
    "Refunding": on_refunding,
}

EVENTS = [
    {"type": "Submit"},
    {"type": "ChargeSucceeded"},
    {"type": "ChargeFailed"},
    {"type": "RefundSucceeded"},
    {"type": "RefundFailed"},
    {"type": "Cancel"},
    *({"type": "RequestRefund", "cents": c} for c in (0, 20, 40, 60, 100, 150)),
]

MODEL = (
    spectre.Model(
        transitions=TRANSITIONS,
        events=lambda _s: EVENTS,
        phase=lambda s: s["status"],
        is_terminal=is_terminal,
        in_phase={
            "Refunded": {
                "refunded payments match the full captured amount": lambda s: s["refunded_cents"] == s["captured_cents"]
            }
        },
        on_transition={
            ("Captured", "Refunding"): {
                "refund effect matches the pending refund amount": lambda _o, _e, n, fx: fx == [{"type": "Refund", "cents": n["pending_cents"]}]
            }
        },
        post={
            "payments are never double-charged": lambda old, _e, nxt, fx: (
                nxt["charges_emitted"] <= 1
                and (not any(e["type"] == "Charge" for e in fx) or (old["status"] == "Draft" and old["charges_emitted"] == 0))
            ) or "duplicate Charge effect",
            "terminal states never change": lambda old, _e, nxt, _fx: not is_terminal(old) or nxt == old,
        },
    )
    .never("more than one charge is ever emitted", lambda s: s["charges_emitted"] > 1)
    .never(
        "refunded amount exceeds captured amount",
        lambda s: s["refunded_cents"] + s["pending_cents"] > s["captured_cents"],
    )
    .no_effects_in("Refunded")
    .no_effects_in("Cancelled")
    .can_always_reach_terminal()
)


class PaymentDriver:
    def __init__(self, script: list[dict]) -> None:
        self._events = iter(script)
        self.effects: list[dict] = []

    def next_event(self, _state: dict) -> dict | None:
        return next(self._events, None)

    def handle(self, effect: dict) -> list[dict]:
        self.effects.append(effect)
        if effect["type"] == "Charge":
            return [{"type": "ChargeSucceeded"}]
        if effect["type"] == "Refund":
            return [{"type": "RefundSucceeded"}]
        return []


async def main() -> None:
    report = MODEL.verify(
        make_payment(100), max_states=10_000, fuzz=False, require_phases=ALL_PHASES
    ).assert_ok(exhaustive=True)
    assert report.phases_reached == 6 and not report.has_lints(), report
    print(f"PASS [Concurrent Payments]: {report.format_compact()}")

    driver = PaymentDriver([
        {"type": "Submit"},
        {"type": "Submit"},
        {"type": "RequestRefund", "cents": 40},
        {"type": "RequestRefund", "cents": 80},
        {"type": "RequestRefund", "cents": 60},
    ])
    final_state = await MODEL.actor(make_payment(100), driver)
    assert final_state["status"] == "Refunded" and final_state["refunded_cents"] == 100
    assert len(driver.effects) == 3
    print(f"Actor finished: {final_state['status']} ({len(driver.effects)} effects)")


if __name__ == "__main__":
    asyncio.run(main())
