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
                "events: finite(4)",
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
                "events: finite(4)",
                "invariants: [never_settled, no_double_spend, non_negative_balance]",
                "reachability: [settled]",
                "transitions: [monotone_version]",
                "phase_rules: [idle:no_active_tx]",
                "assumptions: [single_writer]",
            ]
        )
        self.assertEqual(report.scope_summary(), expected)

    def test_fuzz_only_zero_states_reachability_failure_and_custom_phase_objects(self):
        # 1. Fuzz-only with state_key and max_depth normalizes max_depth=none and state_key=identity.
        fuzz_report = make_ledger_machine(dynamic_events=False, use_state_key=True).verify(
            0, max_depth=1, fuzz=spectre.FuzzOptions(iterations=2, max_steps=8, seed=1)
        )
        self.assertIn(
            "bounds: max_states=0 max_depth=none exhaustive=false\nstate_key: identity",
            fuzz_report.scope_summary(),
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

        # 3. Custom phase objects with default repr (memory address) or raising repr stay stable.
        class DefaultReprPhase:
            pass

        class RaisingReprPhase:
            def __repr__(self):
                raise RuntimeError("boom")

        p1 = DefaultReprPhase()
        p2 = RaisingReprPhase()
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


if __name__ == "__main__":
    unittest.main()
