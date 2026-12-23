"""Access controls state machine (Python).

Proves that a read-only entrypoint can never escalate to write permissions,
and that revoked sessions never mutate or emit actions.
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

ALL_PHASES = ("Anonymous", "ReadOnly", "ReadWrite", "Revoked")
EVENTS = ("LoginReadOnly", "LoginFull", "ElevateWrite", "Read", "Write", "Logout", "Revoke")


def make_session() -> dict:
    return {"phase": "Anonymous", "entrypoint": "none", "can_write": False}


def revoked() -> dict:
    return {"phase": "Revoked", "entrypoint": "none", "can_write": False}


def on_anonymous(s: dict, ev: str) -> tuple[dict, list[str]]:
    if ev == "LoginReadOnly":
        return {"phase": "ReadOnly", "entrypoint": "read_only", "can_write": False}, []
    if ev == "LoginFull":
        return {"phase": "ReadOnly", "entrypoint": "full", "can_write": False}, []
    if ev == "Revoke":
        return revoked(), []
    return s, []


def on_read_only(s: dict, ev: str) -> tuple[dict, list[str]]:
    if ev == "Read":
        return s, ["AllowRead"]
    if ev == "ElevateWrite" and s["entrypoint"] == "full":
        return {**s, "phase": "ReadWrite", "can_write": True}, []
    if ev == "Logout":
        return make_session(), []
    if ev == "Revoke":
        return revoked(), []
    return s, []


def on_read_write(s: dict, ev: str) -> tuple[dict, list[str]]:
    if ev == "Read":
        return s, ["AllowRead"]
    if ev == "Write":
        return s, ["AllowWrite"]
    if ev == "Logout":
        return make_session(), []
    if ev == "Revoke":
        return revoked(), []
    return s, []


TRANSITIONS = {
    "Anonymous": on_anonymous,
    "ReadOnly": on_read_only,
    "ReadWrite": on_read_write,
}

MODEL = spectre.Model(
    transitions=TRANSITIONS,
    events=lambda _s: EVENTS,
    phase=lambda s: s["phase"],
    is_terminal=lambda s: s["phase"] == "Revoked",
    invariants={
        "read-only sessions never gain write access": lambda s: (
            s["entrypoint"] != "read_only" or (s["phase"] != "ReadWrite" and not s["can_write"])
        ) or "read-only entrypoint escalated to write permissions",
        "write access requires full login": lambda s: (
            not s["can_write"] or (s["phase"] == "ReadWrite" and s["entrypoint"] == "full")
        ) or "write permission granted without full entrypoint",
    },
    post={
        "write actions require an authorized ReadWrite session": lambda old, _e, _n, fx: (
            "AllowWrite" not in fx or (old["phase"] == "ReadWrite" and old["entrypoint"] == "full")
        ) or "AllowWrite emitted outside authorized ReadWrite session",
        "revoked sessions never emit actions": lambda old, _e, nxt, fx: old["phase"] != "Revoked" or (nxt == old and not fx),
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
        make_session(), max_states=10_000, fuzz=False, require_phases=ALL_PHASES
    ).assert_ok(exhaustive=True)
    assert report.phases_reached == 4 and not report.has_lints(), report
    print(f"PASS [Access Controls]: {report.format_compact()}")

    driver = SessionDriver(["LoginReadOnly", "ElevateWrite", "Write", "Read", "Revoke", "Write"])
    final_state = await MODEL.actor(make_session(), driver)
    assert final_state["phase"] == "Revoked" and driver.effects == ["AllowRead"]
    print(f"Actor finished: {final_state['phase']} (effects={driver.effects})")


if __name__ == "__main__":
    asyncio.run(main())
