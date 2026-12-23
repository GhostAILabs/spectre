"""Rigorous tests for Model rule utility wrappers:
- never
- forbid_phase
- forbid_transition
- no_effects_in
- forbid_effect_in
"""

from __future__ import annotations

import unittest

import spectre


EVENTS = (
    "Start",
    "Step",
    "SelfLoop",
    "EmitAllowed",
    "EmitForbidden",
    "EmitMixed",
    "GoDanger",
    "Finish",
    "PokeDone",
)


def make_model(**flags: bool) -> spectre.Model:
    allow_danger = flags.get("allow_danger", False)
    allow_active_self_loop = flags.get("allow_active_self_loop", False)
    allow_init_to_done = flags.get("allow_init_to_done", False)
    emit_in_init = flags.get("emit_in_init", False)
    emit_in_done = flags.get("emit_in_done", False)
    emit_forbidden_in_active = flags.get("emit_forbidden_in_active", False)
    emit_mixed_in_active = flags.get("emit_mixed_in_active", False)
    emit_forbidden_in_init = flags.get("emit_forbidden_in_init", False)
    allow_step_past_limit = flags.get("allow_step_past_limit", False)
    emit_on_enter_done = flags.get("emit_on_enter_done", False)
    emit_on_exit_init = flags.get("emit_on_exit_init", False)

    def transition(s: tuple[str, int], ev: str) -> tuple[tuple[str, int], list[str]]:
        phase, n = s
        if phase == "Init":
            if ev == "Start":
                return ("Active", n), (["Allowed"] if emit_on_exit_init else [])
            if ev == "EmitAllowed" and emit_in_init:
                return s, ["Allowed"]
            if ev == "EmitForbidden" and emit_forbidden_in_init:
                return s, ["Forbidden"]
            if ev == "Finish" and allow_init_to_done:
                return ("Done", 0), (["Allowed"] if emit_on_enter_done else [])
            return s, []
        if phase == "Active":
            if ev == "Step" and (n < 2 or (allow_step_past_limit and n < 4)):
                return ("Active", n + 1), []
            if ev == "SelfLoop" and allow_active_self_loop:
                return ("Active", n), []
            if ev == "EmitAllowed":
                return s, ["Allowed"]
            if ev == "EmitForbidden" and emit_forbidden_in_active:
                return s, ["Forbidden"]
            if ev == "EmitMixed" and emit_mixed_in_active:
                return s, ["Allowed", "Forbidden", "Allowed"]
            if ev == "GoDanger" and allow_danger and n >= 2:
                return ("Danger", n), []
            if ev == "Finish":
                return ("Done", 0), (["Allowed"] if emit_on_enter_done else [])
            return s, []
        if phase == "Danger":
            if ev == "Finish":
                return ("Done", 0), []
            return s, []
        if phase == "Done":
            if ev == "PokeDone" and emit_in_done:
                return s, ["Allowed"]
            return s, []
        return s, []

    return spectre.Model(
        transition=transition,
        events=EVENTS,
        phase=lambda s: s[0],
        is_terminal=lambda s: s[0] == "Done",
    )


class TestRuleUtilities(unittest.TestCase):
    def test_never_pass_init_violation_and_multistep(self) -> None:
        # 1. Passing case
        m_ok = make_model().never("counter_over_2", lambda s: s[1] > 2)
        rep = m_ok.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertTrue(rep.ok)
        self.assertTrue(rep.exhaustive)

        # 2. Init-state violation (empty trace)
        m_init = make_model().never("counter_over_2", lambda s: s[1] > 2)
        rep_init = m_init.verify(("Init", 3), max_states=1_000, fuzz=False)
        self.assertFalse(rep_init.ok)
        assert rep_init.violation is not None
        self.assertEqual(rep_init.violation.kind, "invariant")
        self.assertEqual(rep_init.violation.rule, "counter_over_2")
        self.assertEqual(rep_init.violation.trace, [])

        # 3. Multi-step counterexample
        m_bad = make_model(allow_step_past_limit=True).never(
            "counter_over_2", lambda s: s[1] > 2
        )
        rep_bad = m_bad.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertFalse(rep_bad.ok)
        assert rep_bad.violation is not None
        self.assertEqual(rep_bad.violation.kind, "invariant")
        self.assertEqual(rep_bad.violation.rule, "counter_over_2")
        self.assertEqual(rep_bad.violation.trace, ["Start", "Step", "Step", "Step"])

        # 4. Non-callable predicate raises TypeError
        with self.assertRaises(TypeError):
            make_model().never("bad", "not_callable")  # type: ignore[arg-type]

    def test_forbid_phase_pass_no_vacuous_init_and_multistep(self) -> None:
        # 1. Passing case + no vacuous-rule lint when Danger is unreachable
        m_ok = make_model().forbid_phase("Danger").warn_vacuous_rules()
        rep = m_ok.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertTrue(rep.ok)
        self.assertFalse(rep.has_lints(), f"unexpected lints: {rep.lints}")

        # 2. Init-state violation
        rep_init = m_ok.verify(("Danger", 0), max_states=1_000, fuzz=False)
        self.assertFalse(rep_init.ok)
        assert rep_init.violation is not None
        self.assertEqual(rep_init.violation.kind, "invariant")
        self.assertEqual(rep_init.violation.rule, "forbid_phase(Danger)")
        self.assertIn("Danger", rep_init.violation.message)
        self.assertEqual(rep_init.violation.trace, [])

        # 3. Multi-step violation
        m_bad = make_model(allow_danger=True).forbid_phase("Danger")
        rep_bad = m_bad.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertFalse(rep_bad.ok)
        assert rep_bad.violation is not None
        self.assertEqual(rep_bad.violation.kind, "invariant")
        self.assertEqual(rep_bad.violation.rule, "forbid_phase(Danger)")
        self.assertEqual(rep_bad.violation.trace, ["Start", "Step", "Step", "GoDanger"])

    def test_forbid_transition_pass_direction_direct_and_self_loop(self) -> None:
        # 1. Passing case + no vacuous-rule lint + directionality (Active -> Init never occurs)
        m_ok = (
            make_model()
            .forbid_transition("Init", "Done")
            .forbid_transition("Active", "Init")
            .warn_vacuous_rules()
        )
        rep = m_ok.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertTrue(rep.ok)
        self.assertFalse(rep.has_lints(), f"unexpected lints: {rep.lints}")

        # 2. Direct forbidden transition Init -> Done
        m_direct = make_model(allow_init_to_done=True).forbid_transition("Init", "Done")
        rep_direct = m_direct.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertFalse(rep_direct.ok)
        assert rep_direct.violation is not None
        self.assertEqual(rep_direct.violation.kind, "post_condition")
        self.assertEqual(rep_direct.violation.rule, "forbid_transition(Init -> Done)")
        self.assertEqual(rep_direct.violation.trace, ["Finish"])

        # 3. Self-loop Active -> Active (triggered by SelfLoop or Step)
        m_loop = make_model(allow_active_self_loop=True).forbid_transition(
            "Active", "Active"
        )
        rep_loop = m_loop.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertFalse(rep_loop.ok)
        assert rep_loop.violation is not None
        self.assertEqual(rep_loop.violation.kind, "post_condition")
        self.assertEqual(rep_loop.violation.rule, "forbid_transition(Active -> Active)")
        self.assertEqual(len(rep_loop.violation.trace), 2)
        self.assertEqual(rep_loop.violation.trace[0], "Start")

    def test_no_effects_in_pass_violation_and_pre_phase_semantics(self) -> None:
        # 1. Passing: Active emits Allowed, but Init and Done emit nothing
        m_ok = make_model().no_effects_in("Init").no_effects_in("Done")
        rep = m_ok.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertTrue(rep.ok)

        # 2. Violation in Done when PokeDone emits an effect
        m_done = make_model(emit_in_done=True).no_effects_in("Done")
        rep_done = m_done.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertFalse(rep_done.ok)
        assert rep_done.violation is not None
        self.assertEqual(rep_done.violation.kind, "post_condition")
        self.assertEqual(rep_done.violation.rule, "no_effects_in(Done)")
        self.assertEqual(rep_done.violation.trace, ["Start", "Finish", "PokeDone"])

        # 3. Pre-phase semantics: emitting while exiting Init -> Active violates no_effects_in("Init")
        m_exit = make_model(emit_on_exit_init=True).no_effects_in("Init")
        rep_exit = m_exit.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertFalse(rep_exit.ok)
        assert rep_exit.violation is not None
        self.assertEqual(rep_exit.violation.rule, "no_effects_in(Init)")
        self.assertEqual(rep_exit.violation.trace, ["Start"])

        # 4. Pre-phase semantics: emitting while entering Done from Active does NOT violate no_effects_in("Done")
        m_enter = make_model(emit_on_enter_done=True).no_effects_in("Done")
        rep_enter = m_enter.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertTrue(rep_enter.ok)

    def test_forbid_effect_in_pass_single_mixed_and_runner(self) -> None:
        # 1. Passing: Active emits Allowed; Init emits Forbidden (different phase)
        m_ok = make_model(emit_forbidden_in_init=True).forbid_effect_in(
            "Active", "no_forbidden_in_active", lambda fx: fx == "Forbidden"
        )
        rep = m_ok.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertTrue(rep.ok)

        # 2. Violation when Active emits Forbidden
        m_single = make_model(emit_forbidden_in_active=True).forbid_effect_in(
            "Active", "no_forbidden_in_active", lambda fx: fx == "Forbidden"
        )
        rep_single = m_single.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertFalse(rep_single.ok)
        assert rep_single.violation is not None
        self.assertEqual(rep_single.violation.kind, "post_condition")
        self.assertEqual(rep_single.violation.rule, "no_forbidden_in_active")
        self.assertEqual(rep_single.violation.trace, ["Start", "EmitForbidden"])

        # 3. Violation when Active emits mixed [Allowed, Forbidden, Allowed]
        m_mixed = make_model(emit_mixed_in_active=True).forbid_effect_in(
            "Active", "no_forbidden_in_active", lambda fx: fx == "Forbidden"
        )
        rep_mixed = m_mixed.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertFalse(rep_mixed.ok)
        assert rep_mixed.violation is not None
        self.assertEqual(rep_mixed.violation.kind, "post_condition")
        self.assertEqual(rep_mixed.violation.rule, "no_forbidden_in_active")
        self.assertEqual(rep_mixed.violation.trace, ["Start", "EmitMixed"])

        # 4. Works on runner() as well
        runner = m_mixed.runner(("Init", 0))
        runner.step("Start")
        runner.step("EmitAllowed")
        with self.assertRaisesRegex(AssertionError, "no_forbidden_in_active"):
            runner.step("EmitMixed")

        # 5. Non-callable predicate raises TypeError
        with self.assertRaises(TypeError):
            make_model().forbid_effect_in("Active", "bad", 123)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
