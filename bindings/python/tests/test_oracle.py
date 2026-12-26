"""Independent naive BFS oracle differential test suite (Python).

Implements the exact same deliberately naive standalone BFS oracle and
deterministic seeded random small machine generator as
`crates/spectre/tests/independent_oracle.rs` and
`bindings/typescript/tests/oracle.test.ts`, and asserts exact agreement on
`ok`, `violation.kind`, `exhaustive`, and `states_explored` across 60 seeded
small random machines.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import unittest

from spectre import Machine, VerifyReport

# ---------------------------------------------------------------------------
# 1. Deliberately Naive Reference BFS Oracle (zero shared engine code)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OracleResult:
    ok: bool
    unique_states: int
    exhaustive: bool
    violation_kind: str | None


@dataclass
class MachineSpec:
    seed: int
    category: int
    num_states: int
    init: int
    phases: list[int]
    terminals: list[bool]
    offered_events: list[list[int]]
    transitions: list[list[int | None]]
    inv_forbidden: int | None
    phase_inv: tuple[int, int] | None
    pre_forbidden: tuple[int, int] | None
    post_forbidden: tuple[int, int, int] | None
    phase_on_enter_forbidden: tuple[int, int] | None
    reach_target: list[bool] | None
    reach_terminal: bool
    max_states: int
    max_depth: int | None

    def check_invariants(self, state: int) -> bool:
        if self.inv_forbidden == state:
            return False
        if (
            self.phase_inv is not None
            and self.phases[state] == self.phase_inv[0]
            and state == self.phase_inv[1]
        ):
            return False
        return True

    def check_pre(self, state: int, ev: int) -> bool:
        return self.pre_forbidden != (state, ev)

    def check_post(self, prev: int, ev: int, nxt: int) -> bool:
        if self.post_forbidden == (prev, ev, nxt):
            return False
        if (
            self.phase_on_enter_forbidden is not None
            and self.phases[prev] != self.phase_on_enter_forbidden[0]
            and self.phases[nxt] == self.phase_on_enter_forbidden[0]
            and ev == self.phase_on_enter_forbidden[1]
        ):
            return False
        return True


def naive_bfs_oracle(spec: MachineSpec) -> OracleResult:
    if not spec.check_invariants(spec.init):
        return OracleResult(False, 0, False, "invariant")
    if spec.max_states == 0:
        return OracleResult(True, 0, False, None)

    visited: set[int] = {spec.init}
    rev_edges: dict[int, list[int]] = {spec.init: []}
    queue: deque[tuple[int, int]] = deque([(spec.init, 0)])
    exhaustive = True
    unique_states = 0

    while queue:
        state, depth = queue.popleft()
        unique_states += 1
        events = spec.offered_events[state]

        if spec.max_depth is not None and depth >= spec.max_depth:
            if events:
                exhaustive = False
            continue

        for ev in events:
            if not spec.check_pre(state, ev):
                return OracleResult(False, unique_states, False, "pre")
            step = spec.transitions[state][ev]
            next_ref = state if step is None else step
            if not spec.check_post(state, ev, next_ref):
                return OracleResult(False, unique_states, False, "post")
            if step is None:
                continue
            if not spec.check_invariants(step):
                return OracleResult(False, unique_states, False, "invariant")
            if step in visited:
                rev_edges[step].append(state)
            elif len(visited) < spec.max_states:
                visited.add(step)
                rev_edges[step] = [state]
                queue.append((step, depth + 1))
            else:
                exhaustive = False

    if exhaustive:
        masks: list[list[bool]] = []
        if spec.reach_target is not None:
            masks.append(spec.reach_target)
        if spec.reach_terminal:
            masks.append(spec.terminals)

        for target_mask in masks:
            can_reach: set[int] = set()
            rq: deque[int] = deque()
            for s in visited:
                if target_mask[s]:
                    can_reach.add(s)
                    rq.append(s)
            while rq:
                dst = rq.popleft()
                for src in rev_edges.get(dst, ()):
                    if src not in can_reach:
                        can_reach.add(src)
                        rq.append(src)
            if len(can_reach) < len(visited):
                return OracleResult(False, unique_states, True, "reachability")

    return OracleResult(True, unique_states, exhaustive, None)


# ---------------------------------------------------------------------------
# 2. Deterministic Seeded Random Small Machine Generator (bit-identical to Rust)
# ---------------------------------------------------------------------------


class Rng:
    def __init__(self, seed: int) -> None:
        s = ((seed + 1) * 0x9E3779B1) & 0xFFFFFFFF
        self.state = 0x6D2B79F5 if s == 0 else s

    def next_u32(self) -> int:
        x = self.state
        x = (x ^ ((x << 13) & 0xFFFFFFFF)) & 0xFFFFFFFF
        x = (x ^ (x >> 17)) & 0xFFFFFFFF
        x = (x ^ ((x << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF
        self.state = x
        return x

    def range(self, lo: int, hi_inclusive: int) -> int:
        return lo + (self.next_u32() % (hi_inclusive - lo + 1))

    def chance(self, num: int, den: int) -> bool:
        return (self.next_u32() % den) < num


def generate_machine(seed: int) -> MachineSpec:
    rng = Rng(seed)
    category = seed % 10
    num_states = rng.range(4, 24)
    num_events = rng.range(2, 5)
    num_phases = rng.range(2, 4)
    init = 0

    phases = [rng.range(0, num_phases - 1) for _ in range(num_states)]

    terminals = [False] * num_states
    if category in (1, 8):
        terminals[num_states - 1] = True
    else:
        for s in range(1, num_states):
            terminals[s] = rng.chance(1, 6)

    reachable_pool = (
        num_states if category == 1 else rng.range(min(3, num_states), num_states)
    )

    trap_state = -1
    if category == 8:
        candidate = reachable_pool - 1
        trap_state = reachable_pool - 2 if candidate == num_states - 1 else candidate
        terminals[trap_state] = False

    transitions: list[list[int | None]] = [
        [None] * num_events for _ in range(num_states)
    ]

    for s in range(1, reachable_pool):
        if category == 8 and s == num_states - 1:
            continue
        parent = rng.range(0, s - 1)
        if parent == trap_state or terminals[parent]:
            parent = 0
        start_ev = rng.range(0, num_events - 1)
        ev = start_ev
        for offset in range(num_events):
            candidate = (start_ev + offset) % num_events
            if transitions[parent][candidate] is None:
                ev = candidate
                break
        transitions[parent][ev] = s

    if category == 1:
        for s in range(num_states - 1):
            transitions[s][0] = s + 1

    for s in range(num_states):
        if terminals[s]:
            transitions[s] = [None] * num_events
            continue
        if s == trap_state:
            transitions[s] = [None] * num_events
            if rng.chance(1, 2):
                transitions[s][0] = trap_state
            continue
        for e in range(num_events):
            if transitions[s][e] is None and rng.chance(1, 2):
                dst = rng.range(0, reachable_pool - 1)
                if category == 8 and terminals[dst]:
                    dst = trap_state
                transitions[s][e] = dst

    offered_events: list[list[int]] = [[] for _ in range(num_states)]
    for s in range(num_states):
        if terminals[s]:
            continue
        if s == trap_state:
            if transitions[s][0] is not None:
                offered_events[s].append(0)
            continue
        for e in range(num_events):
            if transitions[s][e] is not None or rng.chance(1, 3):
                offered_events[s].append(e)

    inv_forbidden: int | None = None
    phase_inv: tuple[int, int] | None = None
    pre_forbidden: tuple[int, int] | None = None
    post_forbidden: tuple[int, int, int] | None = None
    phase_on_enter_forbidden: tuple[int, int] | None = None
    reach_target: list[bool] | None = None
    reach_terminal = False
    max_states = 1000
    max_depth: int | None = None

    if category == 0:
        inv_forbidden = num_states
        phase_inv = (phases[0], num_states)
        pre_forbidden = (num_states, 0)
        post_forbidden = (num_states, 0, 0)
        phase_on_enter_forbidden = (phases[0], num_events)
    elif category == 1:
        reach_target = list(terminals)
        reach_terminal = True
    elif category == 2:
        inv_forbidden = rng.range(0, reachable_pool - 1)
    elif category == 3:
        bad = rng.range(0, reachable_pool - 1)
        phase_inv = (phases[bad], bad)
    elif category == 4:
        s = rng.range(0, reachable_pool - 1)
        if not offered_events[s]:
            s = 0
            if not offered_events[0]:
                offered_events[0].append(0)
        ev = offered_events[s][rng.range(0, len(offered_events[s]) - 1)]
        pre_forbidden = (s, ev)
    elif category == 5:
        s = rng.range(0, reachable_pool - 1)
        if not offered_events[s]:
            s = 0
            if not offered_events[0]:
                offered_events[0].append(0)
        ev = offered_events[s][rng.range(0, len(offered_events[s]) - 1)]
        nxt = transitions[s][ev]
        post_forbidden = (s, ev, s if nxt is None else nxt)
    elif category == 6:
        found: tuple[int, int] | None = None
        for s in range(reachable_pool):
            for ev in offered_events[s]:
                nxt = transitions[s][ev]
                if nxt is not None and phases[s] != phases[nxt]:
                    found = (phases[nxt], ev)
                    break
            if found is not None:
                break
        if found is not None:
            phase_on_enter_forbidden = found
        else:
            phases[0] = 0
            phases[1] = 1
            terminals[0] = False
            transitions[0][0] = 1
            if 0 not in offered_events[0]:
                offered_events[0].append(0)
            phase_on_enter_forbidden = (1, 0)
    elif category == 7:
        reach_target = [s >= reachable_pool for s in range(num_states)]
    elif category == 8:
        reach_terminal = True
    elif category == 9:
        reach_terminal = True
        if (seed // 10) % 2 == 0:
            max_depth = rng.range(1, 3)
            if rng.chance(1, 2):
                inv_forbidden = reachable_pool - 1
        else:
            max_states = rng.range(1, max(1, reachable_pool - 1))

    return MachineSpec(
        seed=seed,
        category=category,
        num_states=num_states,
        init=init,
        phases=phases,
        terminals=terminals,
        offered_events=offered_events,
        transitions=transitions,
        inv_forbidden=inv_forbidden,
        phase_inv=phase_inv,
        pre_forbidden=pre_forbidden,
        post_forbidden=post_forbidden,
        phase_on_enter_forbidden=phase_on_enter_forbidden,
        reach_target=reach_target,
        reach_terminal=reach_terminal,
        max_states=max_states,
        max_depth=max_depth,
    )


# ---------------------------------------------------------------------------
# 3. Differential Check: Naive BFS Oracle vs Python Machine.verify()
# ---------------------------------------------------------------------------


def run_spectre(spec: MachineSpec) -> VerifyReport[int, int, object]:
    def transition(s: int, ev: int):
        nxt = spec.transitions[s][ev]
        return None if nxt is None else (nxt, [])

    model = Machine(
        spec.init,
        transition=transition,
        events=lambda s: spec.offered_events[s],
        phase=lambda s: spec.phases[s],
        terminal=lambda s: spec.terminals[s],
    )

    if spec.inv_forbidden is not None:
        bad = spec.inv_forbidden
        model = model.invariant("inv_not_forbidden", lambda s, _b=bad: s != _b)
    if spec.phase_inv is not None:
        phase, bad = spec.phase_inv
        model = model.in_phase(
            phase, "phase_inv_not_bad", lambda s, _b=bad: s != _b
        )
    if spec.pre_forbidden is not None:
        bs, be = spec.pre_forbidden
        model = model.pre(
            "pre_not_forbidden",
            lambda s, ev, _bs=bs, _be=be: not (s == _bs and ev == _be),
        )
    if spec.post_forbidden is not None:
        bp, be, bn = spec.post_forbidden
        model = model.post(
            "post_not_forbidden",
            lambda prev, ev, nxt, _fx, _bp=bp, _be=be, _bn=bn: not (
                prev == _bp and ev == _be and nxt == _bn
            ),
        )
    if spec.phase_on_enter_forbidden is not None:
        target_phase, bad_ev = spec.phase_on_enter_forbidden
        model = model.on_enter(
            target_phase,
            "on_enter_no_bad_event",
            lambda _prev, ev, _nxt, _fx, _be=bad_ev: ev != _be,
        )
    if spec.reach_target is not None:
        mask = spec.reach_target
        model = model.can_always_reach("reach_target", lambda s, _m=mask: _m[s])
    if spec.reach_terminal:
        model = model.can_always_reach_terminal()

    return model.verify(max_states=spec.max_states, max_depth=spec.max_depth)


class TestIndependentBfsOracle(unittest.TestCase):
    def test_differential_naive_bfs_oracle(self) -> None:
        num_cases = 60
        pass_exhaustive = 0
        pass_bounded = 0
        fail_invariant = 0
        fail_pre = 0
        fail_post = 0
        fail_reachability = 0

        for seed in range(num_cases):
            spec = generate_machine(seed)
            expected = naive_bfs_oracle(spec)
            report = run_spectre(spec)

            self.assertEqual(
                report.ok,
                expected.ok,
                f"seed {seed} (cat {spec.category}): ok mismatch",
            )
            actual_kind = None if report.violation is None else report.violation.kind
            self.assertEqual(
                actual_kind,
                expected.violation_kind,
                f"seed {seed} (cat {spec.category}): violation kind mismatch",
            )

            if report.ok:
                self.assertEqual(
                    report.exhaustive,
                    expected.exhaustive,
                    f"seed {seed} (cat {spec.category}): exhaustive mismatch",
                )
                self.assertEqual(
                    report.states_explored,
                    expected.unique_states,
                    f"seed {seed} (cat {spec.category}): unique_states mismatch",
                )
                if expected.exhaustive:
                    pass_exhaustive += 1
                else:
                    pass_bounded += 1
            else:
                if expected.violation_kind == "invariant":
                    fail_invariant += 1
                elif expected.violation_kind == "pre":
                    fail_pre += 1
                elif expected.violation_kind == "post":
                    fail_post += 1
                elif expected.violation_kind == "reachability":
                    fail_reachability += 1

        self.assertGreaterEqual(pass_exhaustive, 10)
        self.assertGreaterEqual(pass_bounded, 3)
        self.assertGreaterEqual(fail_invariant, 10)
        self.assertGreaterEqual(fail_pre, 5)
        self.assertGreaterEqual(fail_post, 10)
        self.assertGreaterEqual(fail_reachability, 10)


if __name__ == "__main__":
    unittest.main()
