import unittest

import spectre


def make_ledger_machine(*, dynamic_events: bool, use_state_key: bool) -> spectre.Machine:
    init = ("idle", 0, 0, False, 0)
    all_events = ["start", "commit", "cancel", "noop"]

    def transition(s, e):
        phase, balance, version, active_tx, log_id = s
        next_log = (log_id + 1) & 0xFFFF
        if phase == "idle" and e == "start" and version < 2:
            return (("pending", balance, version + 1, True, next_log), ["started"])
        if phase == "pending" and e == "commit":
            return (("settled", balance + 10, version + 1, False, next_log), ["committed"])
        if phase == "pending" and e == "cancel" and version < 2:
            return (("idle", balance, version, False, next_log), [])
        return None

    m = spectre.Machine(
        init=init,
        phase=lambda s: s[0],
        terminal=lambda s: s[0] == "settled",
        events=(lambda _s: all_events) if dynamic_events else all_events,
        state_key=(lambda s: (s[0], s[1], s[2], s[3])) if use_state_key else None,
        transition=transition,
    )
    return (
        m.assume("single_writer", lambda _s, e: e != "noop")
        .invariant("non_negative_balance", lambda s: s[1] >= 0)
        .invariant("no_double_spend", lambda s: s[1] <= 100)
        .can_always_reach("settled", lambda s: s[0] == "settled")
        .post("monotone_version", lambda prev, _ev, nxt, _fx: nxt[2] >= prev[2])
        .in_phase("idle", "no_active_tx", lambda s: not s[3])
    )


class TestScopeSummary(unittest.TestCase):
    def test_finite_events_and_custom_state_key(self):
        report = make_ledger_machine(dynamic_events=False, use_state_key=True).verify(10_000).assert_ok()
        expected = "\n".join(
            [
                "spectre proof-scope v1",
                "bounds: max_states=10000 max_depth=none exhaustive=true",
                "state_key: custom",
                "events: [cancel, commit, noop, start]",
                "invariants: [no_double_spend, non_negative_balance]",
                "reachability: [settled]",
                "transitions: [monotone_version]",
                "phase_rules: [idle:no_active_tx]",
                "assumptions: [single_writer]",
            ]
        )
        self.assertEqual(report.scope_summary(), expected)

    def test_dynamic_events_matches_rust_and_ts_byte_for_byte(self):
        report = make_ledger_machine(dynamic_events=True, use_state_key=True).verify(10_000).assert_ok()
        expected = "\n".join(
            [
                "spectre proof-scope v1",
                "bounds: max_states=10000 max_depth=none exhaustive=true",
                "state_key: custom",
                "events: dynamic",
                "invariants: [no_double_spend, non_negative_balance]",
                "reachability: [settled]",
                "transitions: [monotone_version]",
                "phase_rules: [idle:no_active_tx]",
                "assumptions: [single_writer]",
            ]
        )
        self.assertEqual(report.scope_summary(), expected)

    def test_identity_state_key_max_depth_and_failing_report(self):
        m = make_ledger_machine(dynamic_events=False, use_state_key=False).invariant(
            "never_settled", lambda s: s[0] != "settled"
        )
        report = m.verify(50, max_depth=4)
        self.assertFalse(report.ok)
        expected = "\n".join(
            [
                "spectre proof-scope v1",
                "bounds: max_states=50 max_depth=4 exhaustive=false",
                "state_key: identity",
                "events: [cancel, commit, noop, start]",
                "invariants: [never_settled, no_double_spend, non_negative_balance]",
                "reachability: [settled]",
                "transitions: [monotone_version]",
                "phase_rules: [idle:no_active_tx]",
                "assumptions: [single_writer]",
            ]
        )
        self.assertEqual(report.scope_summary(), expected)

    def test_fuzz_only_zero_states_reachability_failure_and_custom_phase_objects(self):
        # 1. Fuzz-only with state_key and max_depth reports max_steps (not ignored max_depth) and state_key=identity.
        fuzz_report = make_ledger_machine(dynamic_events=False, use_state_key=True).verify(
            0, max_depth=1, fuzz=spectre.FuzzOptions(iterations=2, max_steps=8, rng_seed=1)
        )
        self.assertIn(
            "bounds: max_states=0 max_steps=8 exhaustive=false\nstate_key: identity",
            fuzz_report.scope_summary(),
        )
        self.assertNotIn("max_depth=", fuzz_report.scope_summary())

        # 1b. max_states=0 without fuzz also never reports state_key: custom.
        zero_report = make_ledger_machine(dynamic_events=False, use_state_key=True).verify(0)
        self.assertIn(
            "bounds: max_states=0 max_depth=none exhaustive=false\nstate_key: identity",
            zero_report.scope_summary(),
        )

        # 1c. Keyed BFS + fuzz fallback failure preserves state_key: custom and reports max_steps.
        fallback_m = (
            spectre.Machine(
                init=0,
                phase=lambda s: "ok" if s < 5 else "boom",
                events=["inc"],
                state_key=lambda s: s,
                transition=lambda s, _e: (s + 1, []),
            )
            .invariant("below_5", lambda s: s < 5)
        )
        fallback_fail = fallback_m.verify(
            2, fuzz=spectre.FuzzOptions(iterations=10, max_steps=10, rng_seed=1)
        )
        self.assertFalse(fallback_fail.ok)
        self.assertIn(
            "bounds: max_states=2 max_depth=none max_steps=10 exhaustive=false\nstate_key: custom",
            fallback_fail.scope_summary(),
        )

        # 2. Reachability failure reports exhaustive=true.
        reach_fail = (
            make_ledger_machine(dynamic_events=False, use_state_key=False)
            .can_always_reach("impossible", lambda s: s[1] > 999)
            .verify(10_000)
        )
        self.assertFalse(reach_fail.ok)
        self.assertFalse(reach_fail.exhaustive)
        self.assertIn(
            "bounds: max_states=10000 max_depth=none exhaustive=true",
            reach_fail.scope_summary(),
        )

        # 3. Tuple phase formatting preserves element quoting & singleton arity; event/rule escaping avoids collisions.
        m_tuple_a = spectre.Machine(
            init=0,
            phase=lambda _s: ("a, b",),
            terminal=lambda _s: True,
            events=["a, b", "line1\nline2"],
            transition=lambda _s, _e: None,
        ).in_phase(("a, b",), "rule", lambda _s: True)
        m_tuple_b = spectre.Machine(
            init=0,
            phase=lambda _s: ("a", "b"),
            terminal=lambda _s: True,
            events=["a", "b"],
            transition=lambda _s, _e: None,
        ).in_phase(("a", "b"), "rule", lambda _s: True)
        summary_a = m_tuple_a.verify(100).scope_summary()
        summary_b = m_tuple_b.verify(100).scope_summary()
        self.assertNotEqual(summary_a, summary_b)
        self.assertIn('events: ["a, b", "line1\\nline2"]', summary_a)

        # 4. Custom phase objects with default repr (memory address) or raising repr stay stable.
        from dataclasses import dataclass

        @dataclass(frozen=True, repr=False)
        class DefaultReprPhase:
            tag: str

        @dataclass(frozen=True)
        class RaisingReprPhase:
            tag: str

            def __repr__(self):
                raise RuntimeError("boom")

        p1 = DefaultReprPhase("start")
        p2 = RaisingReprPhase("end")
        m = (
            spectre.Machine(
                init=0,
                phase=lambda s: p1 if s == 0 else p2,
                terminal=lambda s: s == 1,
                events=["step"],
                transition=lambda s, e: (1, []) if s == 0 else None,
            )
            .in_phase(p1, "at_start", lambda s: s == 0)
            .in_phase(p2, "at_end", lambda s: s == 1)
        )
        summary = m.verify(100).assert_ok().scope_summary()
        self.assertNotIn("0x", summary)
        self.assertIn("DefaultReprPhase:at_start", summary)
        self.assertIn("RaisingReprPhase:at_end", summary)

        # 5. Cyclic dict events and deeply nested containers never overflow stack or blow up memory.
        cyclic = {}
        cyclic["self"] = cyclic
        cyclic_m = spectre.Machine(
            init=0,
            phase=lambda _s: "done",
            terminal=lambda _s: True,
            events=[cyclic],
            transition=lambda _s, _e: None,
        )
        cyclic_summary = cyclic_m.verify(0).scope_summary()
        self.assertIn("<cycle>", cyclic_summary)

        nested = "leaf"
        for _ in range(36):
            nested = (nested,)
        nested_m = spectre.Machine(
            init=0,
            phase=lambda _s: "done",
            terminal=lambda _s: True,
            events=[nested],
            transition=lambda _s, _e: None,
        )
        nested_summary = nested_m.verify(0).scope_summary()
        self.assertIn("<max_depth>", nested_summary)

        # 5b. DAG-shaped shared acyclic sublists (2^30 logical nodes) finish instantaneously within budget.
        dag = ["leaf"]
        for _ in range(30):
            dag = [dag, dag]
        dag_m = spectre.Machine(
            init=0,
            phase=lambda _s: "done",
            terminal=lambda _s: True,
            events=[dag],
            transition=lambda _s, _e: None,
        )
        dag_summary = dag_m.verify(0).scope_summary()
        self.assertIn("...", dag_summary)

        # 5c. Oversized dicts built in different insertion orders produce byte-identical scope_summary().
        big_dict_a = {f"k{i:03d}": "x" * 64 for i in range(200)}
        big_dict_b = {f"k{i:03d}": "x" * 64 for i in reversed(range(200))}
        summary_dict_a = spectre.Machine(
            init=0,
            phase=lambda _s: "done",
            terminal=lambda _s: True,
            events=[big_dict_a],
            transition=lambda _s, _e: None,
        ).verify(0).scope_summary()
        summary_dict_b = spectre.Machine(
            init=0,
            phase=lambda _s: "done",
            terminal=lambda _s: True,
            events=[big_dict_b],
            transition=lambda _s, _e: None,
        ).verify(0).scope_summary()
        self.assertEqual(summary_dict_a, summary_dict_b)
        self.assertIn("{<dict len=200>}", summary_dict_a)

        # 6. Tuple element type distinctions: (None,) != ("None",).
        m_none = spectre.Machine(
            init=0,
            phase=lambda _s: "done",
            terminal=lambda _s: True,
            events=[(None,)],
            transition=lambda _s, _e: None,
        )
        m_none_str = spectre.Machine(
            init=0,
            phase=lambda _s: "done",
            terminal=lambda _s: True,
            events=[("None",)],
            transition=lambda _s, _e: None,
        )
        self.assertNotEqual(
            m_none.verify(10).scope_summary(),
            m_none_str.verify(10).scope_summary(),
        )


if __name__ == "__main__":
    unittest.main()
