"""Concurrent payments and refund state machine (Python).

Proves:
- At most one `Charge` effect is emitted per payment (only on initial `Submit` from `Draft`).
- Cancelling an in-flight authorization emits a compensating `Void` effect.
- Refunded + pending amounts never exceed the captured amount, and `Refunded` equals the full capture.
- Every reachable state can reach `Refunded` or `Cancelled`, and terminal states are immutable.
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
    report = MODEL.verify(10_000).assert_ok()
    assert report.phases_reached == 7
    print(f"PASS [Concurrent Payments]: {report.format_compact()}")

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


if __name__ == "__main__":
    asyncio.run(main())
