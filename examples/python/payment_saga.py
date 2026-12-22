"""Payment and refund saga state machine (Python mirror of examples/payment_saga.rs).

Models payment submission, authorization, capture, partial/full refunds, and cancellation,
and proves no double-charge, no over-refund, exact full refund, and terminal immutability.
"""

from __future__ import annotations

import pathlib
import sys

try:
    import spectre_py
except ImportError:
    _debug_dir = (
        pathlib.Path(__file__).resolve().parents[2]
        / "crates"
        / "spectre-py"
        / "target"
        / "debug"
    )
    if _debug_dir.exists():
        sys.path.insert(0, str(_debug_dir))
    import spectre_py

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


def transition(state: dict, event: dict) -> tuple[dict, list[dict]]:
    if is_terminal(state):
        return state, []

    nxt = dict(state)
    fx: list[dict] = []
    status = state["status"]
    kind = event["type"]

    if status == "Draft" and kind == "Submit" and state["amount_cents"] > 0:
        nxt["status"] = "Authorizing"
        nxt["charges_emitted"] += 1
        fx.append({"type": "Charge", "cents": state["amount_cents"]})
    elif (status == "Draft" and kind == "Cancel") or (
        status == "Authorizing" and kind in ("ChargeFailed", "Cancel")
    ):
        nxt["status"] = "Cancelled"
    elif status == "Authorizing" and kind == "ChargeSucceeded":
        nxt["status"] = "Captured"
        nxt["captured_cents"] = state["amount_cents"]
    elif status == "Captured" and kind == "RequestRefund":
        cents = event["cents"]
        if 0 < cents <= state["captured_cents"] - state["refunded_cents"]:
            nxt["status"] = "Refunding"
            nxt["pending_cents"] = cents
            fx.append({"type": "Refund", "cents": cents})
    elif status == "Refunding" and kind == "RefundSucceeded":
        nxt["refunded_cents"] += state["pending_cents"]
        nxt["pending_cents"] = 0
        nxt["status"] = (
            "Refunded" if nxt["refunded_cents"] == nxt["captured_cents"] else "Captured"
        )
    elif status == "Refunding" and kind == "RefundFailed":
        nxt["pending_cents"] = 0
        nxt["status"] = "Captured"

    return nxt, fx


INVARIANTS = {
    "charges_at_most_once": lambda s: s["charges_emitted"] <= 1
    or "more than one charge emitted",
    "refund_never_exceeds_captured": lambda s: (
        s["refunded_cents"] + s["pending_cents"] <= s["captured_cents"]
    )
    or "refunded or pending refund exceeds captured amount",
    "refunded_is_exact": lambda s: (
        s["status"] != "Refunded" or s["refunded_cents"] == s["captured_cents"]
    )
    or "Refunded phase reached without exact full refund",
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


BFS_EVENTS = events_for([0, 40, 60, 100, 150])
FUZZ_EVENTS = events_for([0, 1, 15, 25, 40, 50, 60, 100, 200])


def main() -> None:
    print("=== Payment & Refund Saga (Python) ===")

    # 1. Exhaustive BFS verification (fuzz=False)
    bfs = spectre_py.verify(
        make_payment(100),
        transition=transition,
        events=lambda _s: BFS_EVENTS,
        phase=phase,
        is_terminal=is_terminal,
        invariants=INVARIANTS,
        post=POST_CONDITIONS,
        max_states=10_000,
        fuzz=False,
    )
    assert bfs.ok and bfs.exhaustive and bfs.phases_reached == 6, bfs
    print(
        f"PASS [Exhaustive BFS]: {bfs.states_explored} states, "
        f"{bfs.transitions_explored} transitions, {bfs.phases_reached} phases, "
        f"exhaustive={bfs.exhaustive}"
    )

    # 2. Hybrid BFS + coverage-guided fuzzing
    hybrid = spectre_py.verify(
        make_payment(100),
        transition=transition,
        events=lambda _s: FUZZ_EVENTS,
        phase=phase,
        is_terminal=is_terminal,
        invariants=INVARIANTS,
        post=POST_CONDITIONS,
        max_states=8,
        fuzz={"iterations": 500, "max_steps": 24, "rng_seed": 0x5EED_1001},
    )
    assert hybrid.ok and not hybrid.exhaustive and hybrid.phases_reached == 6, hybrid
    print(
        f"PASS [Hybrid BFS+Fuzz]: {hybrid.states_explored} states, "
        f"{hybrid.transitions_explored} transitions, {hybrid.phases_reached} phases, "
        f"exhaustive={hybrid.exhaustive}"
    )

    # 3. Negative proof: deliberately broken invariant is caught and shrunk to 4 steps
    broken_invariants = {
        **INVARIANTS,
        "forbid_refunded_bug": lambda s: s["status"] != "Refunded"
        or "unexpectedly reached Refunded",
    }
    neg = spectre_py.verify(
        make_payment(100),
        transition=transition,
        events=lambda _s: FUZZ_EVENTS,
        phase=phase,
        is_terminal=is_terminal,
        invariants=broken_invariants,
        post=POST_CONDITIONS,
        max_states=5,
        fuzz={"iterations": 2_000, "max_steps": 24, "rng_seed": 42},
    )
    assert not neg.ok and neg.violation is not None, "broken invariant must be caught"
    v = neg.violation
    assert v.kind == "invariant" and v.rule == "forbid_refunded_bug", v
    assert len(v.trace) == 4, f"expected minimal 4-step trace, got {v.trace}"
    print(
        f"PASS [Negative Proof]: caught {v.kind} `{v.rule}` and shrunk trace to "
        f"{len(v.trace)} steps: {v.trace}"
    )


if __name__ == "__main__":
    main()
