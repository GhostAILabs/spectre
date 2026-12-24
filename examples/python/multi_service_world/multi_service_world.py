"""Multi-service distributed world state machine (Python).

Models Service A and Service B contending on a shared store protected by a
lease manager issuing monotonic fencing tokens under process pauses (GC /
network partitions), crashes, delayed in-flight writes, and duplicate deliveries.

Part 1 (Buggy — no fencing token check):
- Exhaustive BFS finds the exact 5-step split-brain / stale-overwrite counterexample:
  AcquireLease(A) -> Pause(A) -> AcquireLease(B) -> Write(B) -> Write(A).

Part 2 (Fixed — monotonic fencing token + convergence):
- Proves Safety: store.last_token is strictly monotonic; no stale write overwrites
  a higher-token commit; rejected stale writes never mutate the store.
- Proves Convergence Reachability (can_always_reach): from every reachable state — despite
  arbitrary pauses, crashes, lease expirations, delayed/duplicate deliveries, and retries —
  there is always a finite recovery path where both services' views converge to the same
  consistent committed store state (no deadlock or irrecoverable split-brain).
"""

from __future__ import annotations

import asyncio
import pathlib
import sys
from typing import Any

try:
    import spectre
except ImportError:
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "bindings/python/python"))
    import spectre

MAX_TOKEN = 2
ALL_PHASES = ("Idle", "Leased", "SplitBrainRisk", "Committed", "Converged")
EVENTS = (
    "AcquireLease(A)",
    "AcquireLease(B)",
    "Pause(A)",
    "Pause(B)",
    "Write(A)",
    "Write(B)",
    "DelayWrite(A)",
    "DelayWrite(B)",
    "DeliverDelayed(A)",
    "DeliverDelayed(B)",
    "DeliverDuplicate(A)",
    "DeliverDuplicate(B)",
    "ReleaseLease(A)",
    "ReleaseLease(B)",
    "Crash(A)",
    "Crash(B)",
    "SyncView(A)",
    "SyncView(B)",
)


def make_service() -> dict[str, Any]:
    return {"held_token": 0, "paused": False, "seen_version": 0, "seen_value": 0}


def make_world() -> dict[str, Any]:
    return {
        "svc_a": make_service(),
        "svc_b": make_service(),
        "lease_holder": None,
        "issued_tokens": 0,
        "store": {
            "version": 0,
            "last_writer": None,
            "last_token": 0,
            "committed_value": 0,
        },
        "inflight_a": None,
        "inflight_b": None,
    }


def _svc_key(svc: str) -> str:
    return "svc_a" if svc == "A" else "svc_b"


def _inflight_key(svc: str) -> str:
    return "inflight_a" if svc == "A" else "inflight_b"


def _write_value(svc: str) -> int:
    return 1 if svc == "A" else 2


def is_converged(state: dict[str, Any]) -> bool:
    store = state["store"]
    a = state["svc_a"]
    b = state["svc_b"]
    return (
        state["inflight_a"] is None
        and state["inflight_b"] is None
        and not a["paused"]
        and not b["paused"]
        and a["seen_version"] == store["version"]
        and a["seen_value"] == store["committed_value"]
        and b["seen_version"] == store["version"]
        and b["seen_value"] == store["committed_value"]
    )


def phase_of(state: dict[str, Any]) -> str:
    has_inflight = state["inflight_a"] is not None or state["inflight_b"] is not None
    has_paused = state["svc_a"]["paused"] or state["svc_b"]["paused"]
    holder = state["lease_holder"]
    if holder == "A":
        stale_holder = state["svc_b"]["held_token"] > 0
    elif holder == "B":
        stale_holder = state["svc_a"]["held_token"] > 0
    else:
        stale_holder = state["svc_a"]["held_token"] > 0 or state["svc_b"]["held_token"] > 0

    if has_inflight or has_paused or stale_holder:
        return "SplitBrainRisk"
    if holder is not None:
        return "Leased"
    if state["store"]["version"] == 0:
        return "Idle"
    if is_converged(state):
        return "Converged"
    return "Committed"


def _clone_world(state: dict[str, Any]) -> dict[str, Any]:
    return {
        "svc_a": dict(state["svc_a"]),
        "svc_b": dict(state["svc_b"]),
        "lease_holder": state["lease_holder"],
        "issued_tokens": state["issued_tokens"],
        "store": dict(state["store"]),
        "inflight_a": state["inflight_a"],
        "inflight_b": state["inflight_b"],
    }


def _apply_store_write(
    nxt: dict[str, Any],
    svc: str,
    token: int,
    *,
    enforce_fencing: bool,
) -> list[tuple[str, str, int]]:
    sk = _svc_key(svc)
    store = nxt["store"]
    if enforce_fencing:
        if token > store["last_token"]:
            store["version"] += 1
            store["last_token"] = token
            store["last_writer"] = svc
            store["committed_value"] = _write_value(svc)
            if not nxt[sk]["paused"] and nxt[sk]["held_token"] == token:
                nxt[sk]["held_token"] = 0
                if nxt["lease_holder"] == svc:
                    nxt["lease_holder"] = None
            return [("Committed", svc, token)]
        if not nxt[sk]["paused"] and nxt[sk]["held_token"] == token:
            nxt[sk]["held_token"] = 0
            if nxt["lease_holder"] == svc:
                nxt["lease_holder"] = None
        return [("RejectedStale", svc, token)]

    # Buggy store: deduplicates identical retries, but omits the monotonic fencing-token
    # check (`token > store.last_token`), allowing a stale writer to overwrite a newer commit.
    if store["last_token"] == token and store["last_writer"] == svc:
        if not nxt[sk]["paused"] and nxt[sk]["held_token"] == token:
            nxt[sk]["held_token"] = 0
            if nxt["lease_holder"] == svc:
                nxt["lease_holder"] = None
        return [("RejectedStale", svc, token)]

    store["version"] += 1
    store["last_token"] = token
    store["last_writer"] = svc
    store["committed_value"] = _write_value(svc)
    if not nxt[sk]["paused"] and nxt[sk]["held_token"] == token:
        nxt[sk]["held_token"] = 0
        if nxt["lease_holder"] == svc:
            nxt["lease_holder"] = None
    return [("Committed", svc, token)]


def transition(
    state: dict[str, Any],
    ev: str,
    *,
    enforce_fencing: bool = True,
) -> tuple[dict[str, Any], list[tuple[str, str, int]]] | None:
    kind, rest = ev.split("(")
    svc = rest[:-1]
    sk = _svc_key(svc)
    ik = _inflight_key(svc)

    if kind == "AcquireLease":
        if (
            state["lease_holder"] is None
            and not state[sk]["paused"]
            and state["issued_tokens"] < MAX_TOKEN
        ):
            nxt = _clone_world(state)
            nxt["issued_tokens"] += 1
            token = nxt["issued_tokens"]
            nxt["lease_holder"] = svc
            nxt[sk]["held_token"] = token
            return nxt, []
        return None

    if kind == "Pause":
        if state[sk]["held_token"] > 0 and not state[sk]["paused"]:
            nxt = _clone_world(state)
            nxt[sk]["paused"] = True
            if nxt["lease_holder"] == svc:
                nxt["lease_holder"] = None
            return nxt, []
        return None

    if kind == "Write":
        token = state[sk]["held_token"]
        if token > 0:
            nxt = _clone_world(state)
            nxt[sk]["paused"] = False
            fx = _apply_store_write(nxt, svc, token, enforce_fencing=enforce_fencing)
            return nxt, fx
        return None

    if kind == "DelayWrite":
        token = state[sk]["held_token"]
        if token > 0 and not state[sk]["paused"] and state[ik] is None:
            nxt = _clone_world(state)
            nxt[ik] = token
            return nxt, []
        return None

    if kind == "DeliverDelayed":
        token = state[ik]
        if token is not None:
            nxt = _clone_world(state)
            nxt[ik] = None
            fx = _apply_store_write(nxt, svc, token, enforce_fencing=enforce_fencing)
            return nxt, fx
        return None

    if kind == "DeliverDuplicate":
        token = state[ik]
        if token is not None:
            nxt = _clone_world(state)
            fx = _apply_store_write(nxt, svc, token, enforce_fencing=enforce_fencing)
            return nxt, fx
        return None

    if kind == "ReleaseLease":
        if state["lease_holder"] == svc and not state[sk]["paused"]:
            nxt = _clone_world(state)
            nxt["lease_holder"] = None
            nxt[sk]["held_token"] = 0
            return nxt, []
        return None

    if kind == "Crash":
        st = state[sk]
        if st["held_token"] > 0 or st["paused"] or st["seen_version"] != 0 or st["seen_value"] != 0:
            nxt = _clone_world(state)
            nxt[sk] = make_service()
            if nxt["lease_holder"] == svc:
                nxt["lease_holder"] = None
            return nxt, []
        return None

    if kind == "SyncView":
        st = state[sk]
        store = state["store"]
        if not st["paused"] and (
            st["seen_version"] != store["version"] or st["seen_value"] != store["committed_value"]
        ):
            nxt = _clone_world(state)
            nxt[sk]["seen_version"] = store["version"]
            nxt[sk]["seen_value"] = store["committed_value"]
            return nxt, []
        return None

    return None


def make_model(*, enforce_fencing: bool) -> spectre.Machine:
    return (
        spectre.Machine(
            make_world(),
            transition=lambda s, ev: transition(s, ev, enforce_fencing=enforce_fencing),
            events=lambda _s: EVENTS,
            phase=phase_of,
            phases=ALL_PHASES,
        )
        .invariant(
            "store token never exceeds issued tokens",
            lambda s: s["store"]["last_token"] <= s["issued_tokens"],
        )
        .invariant(
            "active lease holder is awake and holds a valid token",
            lambda s: (
                True
                if s["lease_holder"] is None
                else (
                    s[_svc_key(s["lease_holder"])]["held_token"] > 0
                    and not s[_svc_key(s["lease_holder"])]["paused"]
                )
            ),
        )
        .post(
            "store fencing token is strictly monotonic",
            lambda prev, _ev, nxt, _fx: nxt["store"]["last_token"] >= prev["store"]["last_token"],
        )
        .post(
            "no stale write overwrites a newer commit",
            lambda prev, _ev, nxt, _fx: (
                (
                    nxt["store"]["last_token"] > prev["store"]["last_token"]
                    and nxt["store"]["version"] == prev["store"]["version"] + 1
                )
                if nxt["store"]["version"] != prev["store"]["version"]
                else (
                    nxt["store"]["last_token"] == prev["store"]["last_token"]
                    and nxt["store"]["committed_value"] == prev["store"]["committed_value"]
                )
            ),
        )
        .effect_requires(
            "Committed only on strictly newer fencing token",
            lambda fx: fx[0] == "Committed",
            lambda prev, _ev, nxt: nxt["store"]["last_token"] > prev["store"]["last_token"],
        )
        .effect_requires(
            "RejectedStale never mutates committed store",
            lambda fx: fx[0] == "RejectedStale",
            lambda prev, _ev, nxt: nxt["store"] == prev["store"],
        )
        .can_always_reach(
            "services can always converge to a consistent committed state",
            is_converged,
        )
        .require_phases(ALL_PHASES)
    )


BUGGY_MODEL = make_model(enforce_fencing=False)
FENCED_MODEL = make_model(enforce_fencing=True)


class WorldDriver:
    def __init__(self, script: list[str]) -> None:
        self._events = iter(script)
        self.effects: list[tuple[str, str, int]] = []

    def next_event(self, _state: dict[str, Any]) -> str | None:
        return next(self._events, None)

    def handle(self, effect: tuple[str, str, int]) -> None:
        self.effects.append(effect)


async def main() -> None:
    buggy_report = BUGGY_MODEL.verify(50_000)
    assert not buggy_report.ok
    assert buggy_report.violation is not None
    assert buggy_report.violation.rule == "store fencing token is strictly monotonic"
    assert buggy_report.violation.trace == [
        "AcquireLease(A)",
        "Pause(A)",
        "AcquireLease(B)",
        "Write(B)",
        "Write(A)",
    ]
    print(f"EXPECTED FAIL [Buggy Store — No Fencing]: {buggy_report.format_compact()}")

    report = FENCED_MODEL.verify(50_000).assert_ok()
    assert report.exhaustive
    assert report.phases_reached == len(ALL_PHASES)
    print(f"PASS [Fenced Multi-Service World]: {report.format_compact()}")

    script = [
        "AcquireLease(A)",
        "Pause(A)",
        "AcquireLease(B)",
        "Write(B)",
        "Write(A)",
        "SyncView(A)",
        "SyncView(B)",
    ]
    driver = WorldDriver(script)
    final_state = await FENCED_MODEL.actor(driver)
    assert phase_of(final_state) == "Converged"
    assert final_state["store"] == {
        "version": 1,
        "last_writer": "B",
        "last_token": 2,
        "committed_value": 2,
    }
    assert driver.effects == [("Committed", "B", 2), ("RejectedStale", "A", 1)]
    print(f"Actor finished: {phase_of(final_state)} (effects={driver.effects})")


if __name__ == "__main__":
    asyncio.run(main())
