"""Step-up auth & access-control state machine (Python).

Models expiring step-up grants and failure lockout, proving secret-reveal
authorization, TTL/failure bounds, terminal lockout, and read-only isolation.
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

MAX_TTL = 2
MAX_FAILURES = 2
ALL_PHASES = ("SignedOut", "ReadOnly", "StepUpPending", "Elevated", "Locked")
EVENTS = (
    "LoginReadOnly",
    "LoginOwner",
    "Read",
    "RequestStepUp",
    "StepUpOk",
    "StepUpFail",
    "RevealSecret",
    "Tick",
    "DropPrivilege",
    "Revoke",
)


def signed_out() -> dict:
    return {"phase": "SignedOut"}


def read_only(can_step_up: bool) -> dict:
    return {"phase": "ReadOnly", "can_step_up": can_step_up}


def step_up_pending(failures: int) -> dict:
    return {"phase": "StepUpPending", "failures": failures}


def elevated(ttl: int) -> dict:
    return {"phase": "Elevated", "ttl": ttl}


def locked() -> dict:
    return {"phase": "Locked"}


def on_signed_out(s: dict, ev: str) -> tuple[dict, list[str]]:
    if ev == "LoginReadOnly":
        return read_only(False), []
    if ev == "LoginOwner":
        return read_only(True), []
    if ev == "Revoke":
        return locked(), []
    return s, []


def on_read_only(s: dict, ev: str) -> tuple[dict, list[str]]:
    if ev == "Read":
        return s, ["ReadAllowed"]
    if ev == "RequestStepUp" and s["can_step_up"]:
        return step_up_pending(0), []
    if ev == "Revoke":
        return locked(), []
    return s, []


def on_step_up_pending(s: dict, ev: str) -> tuple[dict, list[str]]:
    if ev == "StepUpOk":
        return elevated(MAX_TTL), []
    if ev == "StepUpFail":
        nxt = s["failures"] + 1
        return (locked() if nxt >= MAX_FAILURES else step_up_pending(nxt)), []
    if ev == "DropPrivilege":
        return read_only(True), []
    if ev == "Revoke":
        return locked(), []
    return s, []


def on_elevated(s: dict, ev: str) -> tuple[dict, list[str]]:
    if ev == "Read":
        return s, ["ReadAllowed"]
    if ev == "RevealSecret" and s["ttl"] > 0:
        return s, ["SecretRevealed"]
    if ev == "Tick":
        return (read_only(True) if s["ttl"] <= 1 else elevated(s["ttl"] - 1)), []
    if ev == "DropPrivilege":
        return read_only(True), []
    if ev == "Revoke":
        return locked(), []
    return s, []


TRANSITIONS = {
    "SignedOut": on_signed_out,
    "ReadOnly": on_read_only,
    "StepUpPending": on_step_up_pending,
    "Elevated": on_elevated,
}

BASE_INVARIANTS = {
    "step-up TTL never exceeds MAX_TTL": lambda s: (
        s["phase"] != "Elevated" or 0 < s["ttl"] <= MAX_TTL
    ) or "Elevated TTL out of bounds (1..=MAX_TTL)",
    "step-up failures stay below MAX_FAILURES before lockout": lambda s: (
        s["phase"] != "StepUpPending" or s["failures"] < MAX_FAILURES
    ) or "StepUpPending failures reached or exceeded MAX_FAILURES",
}

BASE_POST = {
    "sensitive actions require an active, non-expired step-up grant": lambda old, _e, _n, fx: (
        "SecretRevealed" not in fx or (old["phase"] == "Elevated" and old["ttl"] > 0)
    ) or "SecretRevealed emitted without an active Elevated grant",
    "locked sessions never emit actions": lambda old, _e, nxt, fx: (
        old["phase"] != "Locked" or (nxt == old and not fx)
    ) or "locked session mutated or emitted actions",
}

MODEL = spectre.Model(
    transitions=TRANSITIONS,
    events=lambda _s: EVENTS,
    phase=lambda s: s["phase"],
    is_terminal=lambda s: s["phase"] == "Locked",
    invariants=BASE_INVARIANTS,
    post=BASE_POST,
).can_always_reach_terminal()

READ_ONLY_MODEL = spectre.Model(
    transitions=TRANSITIONS,
    events=lambda _s: EVENTS,
    phase=lambda s: s["phase"],
    is_terminal=lambda s: s["phase"] == "Locked",
    invariants=BASE_INVARIANTS,
    post={
        **BASE_POST,
        "read-only sessions never escalate to Elevated or reveal secrets": lambda _o, _e, nxt, fx: (
            nxt["phase"] not in ("StepUpPending", "Elevated") and "SecretRevealed" not in fx
        ) or "read-only session escalated or revealed a secret",
    },
).can_always_reach_terminal()


class SessionDriver:
    def __init__(self, script: list[str]) -> None:
        self._events = iter(script)
        self.effects: list[str] = []

    def next_event(self, _state: dict) -> str | None:
        return next(self._events, None)

    def handle(self, effect: str) -> None:
        self.effects.append(effect)


async def main() -> None:
    report = MODEL.verify(
        signed_out(), max_states=1_000, fuzz=False, require_phases=ALL_PHASES
    ).assert_ok(exhaustive=True)
    assert report.phases_reached == len(ALL_PHASES) and not report.has_lints(), report
    print(f"PASS [Access Controls]: {report.format_compact()}")

    ro_report = READ_ONLY_MODEL.verify(
        read_only(False), max_states=1_000, fuzz=False
    ).assert_ok(exhaustive=True)
    assert not ro_report.has_lints(), ro_report
    print(f"PASS [Read-Only Isolation]: {ro_report.format_compact()}")

    script = [
        "LoginOwner",
        "Read",
        "RequestStepUp",
        "StepUpOk",
        "RevealSecret",
        "Tick",
        "Tick",
        "RevealSecret",
        "RequestStepUp",
        "StepUpFail",
        "StepUpFail",
        "Read",
    ]
    driver = SessionDriver(script)
    final_state = await MODEL.actor(signed_out(), driver)
    assert final_state["phase"] == "Locked" and driver.effects == ["ReadAllowed", "SecretRevealed"]
    print(f"Actor finished: {final_state['phase']} (effects={driver.effects})")


if __name__ == "__main__":
    asyncio.run(main())
