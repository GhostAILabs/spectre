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


def on_signed_out(s: str, ev: str) -> tuple[str, list[str]] | None:
    if ev == "LoginViewer":
        return "Viewer", []
    if ev == "LoginEditor":
        return "Editor", []
    return ("Revoked", []) if ev == "Revoke" else None


def on_viewer(s: str, ev: str) -> tuple[str, list[str]] | None:
    if ev == "Read":
        return s, ["ReadOk"]
    return ("Revoked", []) if ev == "Revoke" else None


def on_editor(s: str, ev: str) -> tuple[str, list[str]] | None:
    if ev == "Read":
        return s, ["ReadOk"]
    if ev == "Write":
        return s, ["WriteOk"]
    if ev == "DropToViewer":
        return "Viewer", []
    return ("Revoked", []) if ev == "Revoke" else None


def make_model(init: str = "SignedOut") -> spectre.Machine:
    return (
        spectre.Machine(
            init,
            transitions={"SignedOut": on_signed_out, "Viewer": on_viewer, "Editor": on_editor},
            events=lambda _s: EVENTS,
            phase=lambda s: s,
            phases=ALL_PHASES,
            terminal=lambda s: s == "Revoked",
        )
        .forbid_transition("Viewer", "Editor")
        .forbid_effect_in("Viewer", "viewers never emit WriteOk", lambda fx: fx == "WriteOk")
        .effect_requires(
            "WriteOk only in Editor on Write",
            lambda fx: fx == "WriteOk",
            lambda prev, ev, _nxt: prev == "Editor" and ev == "Write",
        )
        .terminal_immutable()
        .can_always_reach_terminal()
    )


MODEL = make_model("SignedOut").require_phases(ALL_PHASES)


class SessionDriver:
    def __init__(self, script: list[str]) -> None:
        self._events = iter(script)
        self.effects: list[str] = []

    def next_event(self, _state: str) -> str | None:
        return next(self._events, None)

    def handle(self, effect: str) -> None:
        self.effects.append(effect)


async def main() -> None:
    report = MODEL.verify(100).assert_ok()
    assert report.phases_reached == len(ALL_PHASES)
    print(f"PASS [Access Controls]: {report.format_compact()}")

    viewer_report = make_model("Viewer").verify(100).assert_ok()
    print(f"PASS [Viewer Isolation]: {viewer_report.format_compact()}")

    script = ["LoginEditor", "Read", "Write", "DropToViewer", "Write", "Read", "Revoke", "Read"]
    driver = SessionDriver(script)
    final_state = await MODEL.actor(driver)
    assert final_state == "Revoked" and driver.effects == ["ReadOk", "WriteOk", "ReadOk"]
    print(f"Actor finished: {final_state} (effects={driver.effects})")


if __name__ == "__main__":
    asyncio.run(main())
