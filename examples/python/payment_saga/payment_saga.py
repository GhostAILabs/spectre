"""Payment and refund saga state machine (Python mirror of examples/rust/payment_saga/payment_saga.rs).

Models payment submission, authorization, capture, partial/full refunds, and cancellation,
and proves no double-charge, no over-refund, exact full refund, and terminal immutability.
"""

from __future__ import annotations

import pathlib
import sys

try:
    import spectre
except ImportError:
    _py_dir = (
        pathlib.Path(__file__).resolve().parents[3]
        / "bindings"
        / "python"
        / "python"
    )
    if _py_dir.exists():
        sys.path.insert(0, str(_py_dir))
    import spectre

ALL_PHASES = (
    "Draft",
    "Authorizing",
    "Captured",
    "Refunding",
    "Refunded",
    "Cancelled",
)
TERMINAL_PHASES = frozenset({"Refunded", "Cancelled"})


def make_payment(amount_cents: int = 100) -> dict:
    return {
        "status": "Draft",
        "pending_cents": 0,
        "amount_cents": amount_cents,
        "captured_cents": 0,
        "refunded_cents": 0,
        "charges_emitted": 0,
    }


def phase(state: dict) -> str:
    return state["status"]


def is_terminal(state: dict) -> bool:
    return state["status"] in TERMINAL_PHASES


def on_draft(state: dict, event: dict) -> tuple[dict, list[dict]]:
    kind = event["type"]
    if kind == "Submit" and state["amount_cents"] > 0:
        nxt = dict(state)
        nxt["status"] = "Authorizing"
        nxt["charges_emitted"] += 1
        return nxt, [{"type": "Charge", "cents": state["amount_cents"]}]
    if kind == "Cancel":
        nxt = dict(state)
        nxt["status"] = "Cancelled"
        return nxt, []
    return state, []


def on_authorizing(state: dict, event: dict) -> tuple[dict, list[dict]]:
    kind = event["type"]
    if kind == "ChargeSucceeded":
        nxt = dict(state)
        nxt["status"] = "Captured"
        nxt["captured_cents"] = state["amount_cents"]
        return nxt, []
    if kind in ("ChargeFailed", "Cancel"):
        nxt = dict(state)
        nxt["status"] = "Cancelled"
        return nxt, []
    return state, []


def on_captured(state: dict, event: dict) -> tuple[dict, list[dict]]:
    if event["type"] == "RequestRefund":
        cents = event["cents"]
        if 0 < cents <= state["captured_cents"] - state["refunded_cents"]:
            nxt = dict(state)
            nxt["status"] = "Refunding"
            nxt["pending_cents"] = cents
            return nxt, [{"type": "Refund", "cents": cents}]
    return state, []


def on_refunding(state: dict, event: dict) -> tuple[dict, list[dict]]:
    kind = event["type"]
    if kind == "RefundSucceeded":
        nxt = dict(state)
        nxt["refunded_cents"] += state["pending_cents"]
        nxt["pending_cents"] = 0
        nxt["status"] = (
            "Refunded" if nxt["refunded_cents"] == nxt["captured_cents"] else "Captured"
        )
        return nxt, []
    if kind == "RefundFailed":
        nxt = dict(state)
        nxt["pending_cents"] = 0
        nxt["status"] = "Captured"
        return nxt, []
    return state, []


TRANSITIONS = {
    "Draft": on_draft,
    "Authorizing": on_authorizing,
    "Captured": on_captured,
    "Refunding": on_refunding,
}


INVARIANTS = {
    "charges_at_most_once": lambda s: s["charges_emitted"] <= 1
    or "more than one charge emitted",
    "refund_never_exceeds_captured": lambda s: (
        s["refunded_cents"] + s["pending_cents"] <= s["captured_cents"]
    )
    or "refunded or pending refund exceeds captured amount",
}

IN_PHASE = {
    "Refunded": {
        "refunded_is_exact": lambda s: (
            s["refunded_cents"] == s["captured_cents"]
        )
        or "Refunded phase reached without exact full refund",
    },
}

ON_ENTER = {
    "Authorizing": {
        "charge_emitted_once_on_authorize": lambda old, _ev, nxt, fx: (
            old["charges_emitted"] == 0
            and nxt["charges_emitted"] == 1
            and fx == [{"type": "Charge", "cents": old["amount_cents"]}]
        )
        or "entering Authorizing must emit exact Charge effect once",
    },
}

ON_TRANSITION = {
    ("Captured", "Refunding"): {
        "refund_effect_matches_pending": lambda _old, _ev, nxt, fx: (
            fx == [{"type": "Refund", "cents": nxt["pending_cents"]}]
        )
        or "Captured -> Refunding must emit matching Refund effect",
    },
}

POST_CONDITIONS = {
    "no_double_charge": lambda old, _ev, nxt, fx: (
        nxt["charges_emitted"] <= 1
        and (
            not any(e["type"] == "Charge" for e in fx)
            or (old["status"] == "Draft" and old["charges_emitted"] == 0)
        )
    )
    or "Charge effect emitted after payment already authorized or captured",
    "terminal_immutable": lambda old, _ev, nxt, fx: (
        not is_terminal(old) or (nxt == old and len(fx) == 0)
    )
    or "terminal payment mutated or emitted effects",
}


def events_for(refunds: list[int]) -> list[dict]:
    evs: list[dict] = [
        {"type": "Submit"},
        {"type": "ChargeSucceeded"},
        {"type": "ChargeFailed"},
        {"type": "RefundSucceeded"},
        {"type": "RefundFailed"},
        {"type": "Cancel"},
    ]
    evs.extend({"type": "RequestRefund", "cents": c} for c in refunds)
    return evs


BFS_EVENTS = events_for([0, 20, 40, 60, 100, 150])
FUZZ_EVENTS = events_for([0, 1, 15, 25, 40, 50, 60, 100, 200])


def main() -> None:
    print("=== Payment & Refund Saga (Python) ===")

    # 1. Exhaustive BFS verification (fuzz=False) with liveness & phase coverage
    bfs = spectre.verify(
        make_payment(100),
        transitions=TRANSITIONS,
        events=lambda _s: BFS_EVENTS,
        phase=phase,
        is_terminal=is_terminal,
        invariants=INVARIANTS,
        in_phase=IN_PHASE,
        on_enter=ON_ENTER,
        on_transition=ON_TRANSITION,
        post=POST_CONDITIONS,
        can_always_reach_terminal=True,
        require_phases=ALL_PHASES,
        max_states=10_000,
        fuzz=False,
    ).assert_ok(exhaustive=True)
    assert bfs.phases_reached == 6 and not bfs.has_lints(), bfs
    print(f"=== Exhaustive BFS ===\n{bfs.format_pretty()}")

    # 2. Hybrid BFS + coverage-guided fuzzing
    hybrid = spectre.verify(
        make_payment(100),
        transitions=TRANSITIONS,
        events=lambda _s: FUZZ_EVENTS,
        phase=phase,
        is_terminal=is_terminal,
        invariants=INVARIANTS,
        in_phase=IN_PHASE,
        on_enter=ON_ENTER,
        on_transition=ON_TRANSITION,
        post=POST_CONDITIONS,
        can_always_reach_terminal=True,
        require_phases=ALL_PHASES,
        max_states=8,
        fuzz={"iterations": 500, "max_steps": 24, "rng_seed": 0x5EED_1001},
    ).assert_ok()
    assert not hybrid.exhaustive and hybrid.phases_reached == 6, hybrid
    print(f"=== Hybrid BFS+Fuzz ===\n{hybrid.format_pretty()}")

    # 3. Negative proof: deliberately broken invariant is caught and shrunk to 4 steps
    broken_invariants = {
        **INVARIANTS,
        "forbid_refunded_bug": lambda s: s["status"] != "Refunded"
        or "unexpectedly reached Refunded",
    }
    neg = spectre.verify(
        make_payment(100),
        transitions=TRANSITIONS,
        events=lambda _s: FUZZ_EVENTS,
        phase=phase,
        is_terminal=is_terminal,
        invariants=broken_invariants,
        in_phase=IN_PHASE,
        on_enter=ON_ENTER,
        on_transition=ON_TRANSITION,
        post=POST_CONDITIONS,
        max_states=5,
        fuzz={"iterations": 2_000, "max_steps": 24, "rng_seed": 42},
    )
    assert not neg.ok and neg.violation is not None, "broken invariant must be caught"
    v = neg.violation
    assert v.kind == "invariant" and v.rule == "forbid_refunded_bug", v
    assert len(v.trace) == 4, f"expected minimal 4-step trace, got {v.trace}"
    print(f"=== Negative Proof (shrunk to {len(v.trace)} steps) ===\n{neg.format_pretty()}")


if __name__ == "__main__":
    main()
