"""Minimal role-based access-control state machine (Python).

Proves viewers never escalate to Editor or write, and revoked sessions stay silent.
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

ALL_PHASES = ("SignedOut", "Viewer", "Editor", "Revoked")
EVENTS = ("LoginViewer", "LoginEditor", "Read", "Write", "DropToViewer", "Revoke")


def on_signed_out(s: str, ev: str) -> tuple[str, list[str]]:
    if ev == "LoginViewer":
        return "Viewer", []
    if ev == "LoginEditor":
        return "Editor", []
    return ("Revoked", []) if ev == "Revoke" else (s, [])


def on_viewer(s: str, ev: str) -> tuple[str, list[str]]:
    if ev == "Read":
        return s, ["ReadOk"]
    return ("Revoked", []) if ev == "Revoke" else (s, [])


def on_editor(s: str, ev: str) -> tuple[str, list[str]]:
    if ev == "Read":
        return s, ["ReadOk"]
    if ev == "Write":
        return s, ["WriteOk"]
    if ev == "DropToViewer":
        return "Viewer", []
    return ("Revoked", []) if ev == "Revoke" else (s, [])


MODEL = spectre.Model(
    transitions={"SignedOut": on_signed_out, "Viewer": on_viewer, "Editor": on_editor},
    events=lambda _s: EVENTS,
    phase=lambda s: s,
    is_terminal=lambda s: s == "Revoked",
    post={
        "viewers never escalate to Editor or emit WriteOk": lambda o, _e, n, fx: (
            o != "Viewer" or (n != "Editor" and "WriteOk" not in fx)
        ) or "viewer escalated to Editor or emitted WriteOk",
        "revoked sessions never emit actions": lambda o, _e, n, fx: (
            o != "Revoked" or (n == o and not fx)
        ) or "revoked session mutated or emitted actions",
    },
).can_always_reach_terminal()


class SessionDriver:
    def __init__(self, script: list[str]) -> None:
        self._events = iter(script)
        self.effects: list[str] = []

    def next_event(self, _state: str) -> str | None:
        return next(self._events, None)

    def handle(self, effect: str) -> None:
        self.effects.append(effect)


async def main() -> None:
    report = MODEL.verify(
        "SignedOut", max_states=100, fuzz=False, require_phases=ALL_PHASES
    ).assert_ok(exhaustive=True)
    assert report.phases_reached == len(ALL_PHASES) and not report.has_lints(), report
    print(f"PASS [Access Controls]: {report.format_compact()}")

    viewer_report = MODEL.verify("Viewer", max_states=100, fuzz=False).assert_ok(exhaustive=True)
    assert not viewer_report.has_lints(), viewer_report
    print(f"PASS [Viewer Isolation]: {viewer_report.format_compact()}")

    script = ["LoginEditor", "Read", "Write", "DropToViewer", "Write", "Read", "Revoke", "Read"]
    driver = SessionDriver(script)
    final_state = await MODEL.actor("SignedOut", driver)
    assert final_state == "Revoked" and driver.effects == ["ReadOk", "WriteOk", "ReadOk"]
    print(f"Actor finished: {final_state} (effects={driver.effects})")


if __name__ == "__main__":
    asyncio.run(main())
