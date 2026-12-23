"""Distributed lock / lease state machine with monotonic fencing tokens
(Python mirror of examples/rust/distributed_lock/distributed_lock.rs).

Models lock acquisition, renewal, lease expiry, and fenced writes across workers,
proves mutual exclusion, strictly monotonic fencing tokens, and no stale writes,
and checks multi-resource lock acquisition ordering with `check_lock_order`.
"""

from __future__ import annotations

import asyncio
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


def make_lock_state(lease_ttl: int = 2) -> dict:
    return {
        "status": "Unlocked",
        "owner": None,
        "token": 0,
        "expires_at": 0,
        "now": 0,
        "last_token": 0,
        "lease_ttl": lease_ttl,
    }


def phase(state: dict) -> str:
    return state["status"]


def active_owner(state: dict) -> tuple[int, int] | None:
    if state["status"] == "Held" and state["now"] < state["expires_at"]:
        return (state["owner"], state["token"])
    return None


def _grant_lease(state: dict, owner: int) -> dict:
    nxt = dict(state)
    nxt["last_token"] += 1
    nxt["status"] = "Held"
    nxt["owner"] = owner
    nxt["token"] = nxt["last_token"]
    nxt["expires_at"] = nxt["now"] + state["lease_ttl"]
    return nxt


def on_unlocked(state: dict, event: dict) -> tuple[dict, list[dict]]:
    kind = event["type"]
    if kind == "Tick":
        nxt = dict(state)
        nxt["now"] += 1
        return nxt, []
    if kind == "Acquire" and state["lease_ttl"] > 0:
        return _grant_lease(state, event["owner"]), []
    return state, []


def on_held(state: dict, event: dict) -> tuple[dict, list[dict]]:
    kind = event["type"]
    if kind == "Tick":
        nxt = dict(state)
        nxt["now"] += 1
        return nxt, []
    if kind == "Acquire" and state["lease_ttl"] > 0 and active_owner(state) is None:
        return _grant_lease(state, event["owner"]), []
    if kind == "Renew" and active_owner(state) == (event["owner"], event["token"]):
        nxt = dict(state)
        nxt["expires_at"] = nxt["now"] + state["lease_ttl"]
        return nxt, []
    if (
        kind == "Release"
        and state["owner"] == event["owner"]
        and state["token"] == event["token"]
    ):
        nxt = dict(state)
        nxt["status"] = "Unlocked"
        nxt["owner"] = None
        nxt["token"] = 0
        nxt["expires_at"] = 0
        return nxt, []
    if kind == "Write" and active_owner(state) == (event["owner"], event["token"]):
        return state, [
            {
                "type": "ApplyWrite",
                "owner": event["owner"],
                "token": event["token"],
            }
        ]
    return state, []


TRANSITIONS = {
    "Unlocked": on_unlocked,
    "Held": on_held,
}


INVARIANTS = {
    "held_token_valid": lambda s: (
        s["status"] != "Held" or (s["token"] > 0 and s["token"] == s["last_token"])
    )
    or "held lease token must be positive and equal to last_token",
}


def _check_mutual_exclusion(old: dict, ev: dict, nxt: dict, _fx: list[dict]) -> bool | str:
    if (
        old["status"] == "Held"
        and old["now"] < old["expires_at"]
        and nxt["now"] < old["expires_at"]
        and ev != {"type": "Release", "owner": old["owner"], "token": old["token"]}
    ):
        if active_owner(nxt) != (old["owner"], old["token"]):
            return "active unexpired lease was stolen or cleared"
    return True


def _check_fencing_monotonic(old: dict, _ev: dict, nxt: dict, _fx: list[dict]) -> bool | str:
    if nxt["last_token"] < old["last_token"]:
        return "fencing token decreased"
    old_active = active_owner(old)
    nxt_active = active_owner(nxt)
    if nxt_active is not None and nxt_active != old_active and nxt["last_token"] <= old["last_token"]:
        return "new lease grant did not strictly increment fencing token"
    return True


def _check_no_stale_write(old: dict, _ev: dict, _nxt: dict, fx: list[dict]) -> bool | str:
    old_active = active_owner(old)
    for effect in fx:
        if effect["type"] == "ApplyWrite":
            if old_active != (effect["owner"], effect["token"]) or effect["token"] != old["last_token"]:
                return "ApplyWrite emitted for stale, expired, or non-owner worker"
    return True


POST_CONDITIONS = {
    "single_owner_mutual_exclusion": _check_mutual_exclusion,
    "fencing_token_strictly_monotonic": _check_fencing_monotonic,
    "no_stale_write_effect": _check_no_stale_write,
    "clock_monotonic": lambda old, _ev, nxt, _fx: (
        nxt["now"] >= old["now"] or "logical clock moved backwards"
    ),
}


def events_for(state: dict, workers: list[int], tick: bool, grant: bool) -> list[dict]:
    evs: list[dict] = [{"type": "Tick"}] if tick else []
    stale = max(0, state["last_token"] - 1)
    tokens = [stale, state["last_token"]]
    for owner in workers:
        if grant or active_owner(state) is not None:
            evs.append({"type": "Acquire", "owner": owner})
        for token in tokens:
            evs.append({"type": "Renew", "owner": owner, "token": token})
            evs.append({"type": "Release", "owner": owner, "token": token})
            evs.append({"type": "Write", "owner": owner, "token": token})
    return evs


def bfs_events(state: dict) -> list[dict]:
    return events_for(state, [1, 2], state["now"] < 6, state["last_token"] < 3)


def fuzz_events(state: dict) -> list[dict]:
    return events_for(state, [1, 2, 3], True, True)


def make_lock_order_machine(reverse_worker2: bool):
    """Two-worker, two-resource ('Lease', 'Storage') lock acquisition protocol."""
    init = {"w1": [], "w2": []}

    def lock_events(_s: dict) -> list[tuple[str, str]]:
        return [
            ("w1", "Lease"),
            ("w1", "Storage"),
            ("w2", "Lease"),
            ("w2", "Storage"),
            ("w1", "release"),
            ("w2", "release"),
        ]

    def can_acquire(worker: str, resource: str, held_locks: list[str]) -> bool:
        if resource in held_locks:
            return False
        if worker == "w2" and reverse_worker2:
            return (resource == "Storage" and not held_locks) or (
                resource == "Lease" and held_locks == ["Storage"]
            )
        return (resource == "Lease" and not held_locks) or (
            resource == "Storage" and held_locks == ["Lease"]
        )

    def lock_transition(state: dict, event: tuple[str, str]) -> tuple[dict, list]:
        worker, action = event
        nxt = {"w1": list(state["w1"]), "w2": list(state["w2"])}
        if action == "release":
            nxt[worker] = []
        elif can_acquire(worker, action, state[worker]):
            nxt[worker].append(action)
        return nxt, []

    def held(state: dict, event: tuple[str, str]) -> list[str]:
        worker, action = event
        return [] if action == "release" else list(state[worker])

    def requested(state: dict, event: tuple[str, str]) -> list[str]:
        worker, action = event
        if action != "release" and can_acquire(worker, action, state[worker]):
            return [action]
        return []

    return init, lock_transition, lock_events, lambda s: (len(s["w1"]), len(s["w2"])), held, requested


def main() -> None:
    print("=== Distributed Lock / Fencing Tokens (Python) ===")

    # 1. Exhaustive BFS verification using spectre.Model
    bfs_model = spectre.Model(
        events=bfs_events,
        phase=phase,
        transitions=TRANSITIONS,
        invariants=INVARIANTS,
        post=POST_CONDITIONS,
    )
    bfs = bfs_model.verify(
        make_lock_state(lease_ttl=2),
        max_states=20_000,
        fuzz=False,
    ).assert_ok(exhaustive=True)
    assert bfs.phases_reached == 2, bfs
    print(
        f"PASS [Exhaustive BFS]: {bfs.states_explored} states, "
        f"{bfs.transitions_explored} transitions, {bfs.phases_reached} phases, "
        f"exhaustive={bfs.exhaustive}"
    )

    # 2. Hybrid BFS + coverage-guided fuzzing
    fuzz_model = spectre.Model(
        events=fuzz_events,
        phase=phase,
        transitions=TRANSITIONS,
        invariants=INVARIANTS,
        post=POST_CONDITIONS,
    )
    hybrid = fuzz_model.verify(
        make_lock_state(lease_ttl=3),
        max_states=256,
        fuzz={"iterations": 500, "max_steps": 24, "rng_seed": 0x5EED_2002},
    ).assert_ok()
    assert not hybrid.exhaustive and hybrid.phases_reached == 2, hybrid
    print(
        f"PASS [Hybrid BFS+Fuzz]: {hybrid.states_explored} states, "
        f"{hybrid.transitions_explored} transitions, {hybrid.phases_reached} phases, "
        f"exhaustive={hybrid.exhaustive}"
    )

    # 3. Negative proof: deliberately broken post-condition is caught and shrunk to 2 steps
    broken_model = spectre.Model(
        events=fuzz_events,
        phase=phase,
        transitions=TRANSITIONS,
        invariants=INVARIANTS,
        post={
            **POST_CONDITIONS,
            "forbid_writes_bug": lambda _old, _ev, _nxt, fx: (
                not any(e["type"] == "ApplyWrite" for e in fx)
                or "ApplyWrite unexpectedly emitted"
            ),
        },
    )
    neg = broken_model.verify(
        make_lock_state(lease_ttl=2),
        max_states=32,
        fuzz={"iterations": 2_000, "max_steps": 24, "rng_seed": 42},
    )
    assert not neg.ok and neg.violation is not None, "broken post-condition must be caught"
    v = neg.violation
    assert v.kind == "post_condition" and v.rule == "forbid_writes_bug", v
    assert len(v.trace) == 2, f"expected minimal 2-step trace, got {v.trace}"
    print(
        f"PASS [Negative Proof]: caught {v.kind} `{v.rule}` and shrunk trace to "
        f"{len(v.trace)} steps: {v.trace}"
    )

    # 4. Lock acquisition ordering: acyclic passes, reversed order catches deadlock cycle
    acyclic = spectre.check_lock_order(
        *make_lock_order_machine(reverse_worker2=False),
        max_states=1_000,
    )
    assert acyclic.ok and acyclic.cycle is None and acyclic.is_exhaustive, (
        f"expected exhaustive acyclic lock order, got {acyclic}"
    )

    cyclic = spectre.check_lock_order(
        *make_lock_order_machine(reverse_worker2=True),
        max_states=1_000,
    )
    assert not cyclic.ok and cyclic.cycle == ["Lease", "Storage", "Lease"], (
        f"unexpected lock order report: {cyclic}"
    )
    print(
        f"PASS [Lock Order]: acyclic order verified ({acyclic.states_explored} states, "
        f"exhaustive={acyclic.is_exhaustive}); reversed order caught cycle {cyclic.cycle}"
    )

    # 5. AsyncioDriver with on_tick driving lease expiration
    asyncio.run(run_asyncio_driver_demo())


async def run_asyncio_driver_demo() -> None:
    queue: asyncio.Queue[dict | None] = asyncio.Queue()
    applied: list[dict] = []

    async def handle_effect(effect: dict) -> list[dict]:
        applied.append(effect)
        return []

    async def producer() -> None:
        # Worker 1 acquires lease (ttl = 2 ticks) and writes with token 1.
        await queue.put({"type": "Acquire", "owner": 1})
        await queue.put({"type": "Write", "owner": 1, "token": 1})
        # Let on_tick (15ms) advance logical clock past lease_ttl.
        await asyncio.sleep(0.065)
        # Stale write from worker 1 is rejected; worker 2 acquires token 2 and writes.
        await queue.put({"type": "Write", "owner": 1, "token": 1})
        await queue.put({"type": "Acquire", "owner": 2})
        await queue.put({"type": "Write", "owner": 2, "token": 2})
        await queue.put(None)

    driver = spectre.AsyncioDriver(
        make_lock_state(lease_ttl=2),
        transitions=TRANSITIONS,
        phase=phase,
    ).on_tick(0.015, lambda: {"type": "Tick"})

    producer_task = asyncio.create_task(producer())
    final_state = await driver.run(queue, handle_effect)
    await producer_task

    assert final_state["now"] >= 2, f"expected >= 2 ticks, got {final_state}"
    assert final_state["owner"] == 2 and final_state["token"] == 2, final_state
    assert applied == [
        {"type": "ApplyWrite", "owner": 1, "token": 1},
        {"type": "ApplyWrite", "owner": 2, "token": 2},
    ], applied
    print(
        f"PASS [AsyncioDriver]: now={final_state['now']} owner={final_state['owner']} "
        f"token={final_state['token']} applied={applied}"
    )


if __name__ == "__main__":
    main()
