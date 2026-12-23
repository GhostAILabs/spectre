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
        self.assertEqual(rep_direct.violation.rule, "forbid_transition('Init' -> 'Done')")
        self.assertEqual(rep_direct.violation.trace, ["Finish"])

        # 3. Self-loop Active -> Active (triggered by SelfLoop or Step)
        m_loop = make_model(allow_active_self_loop=True).forbid_transition(
            "Active", "Active"
        )
        rep_loop = m_loop.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertFalse(rep_loop.ok)
        assert rep_loop.violation is not None
        self.assertEqual(rep_loop.violation.kind, "post_condition")
        self.assertEqual(rep_loop.violation.rule, "forbid_transition('Active' -> 'Active')")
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
        self.assertEqual(rep_done.violation.rule, "no_effects_in('Done')")
        self.assertEqual(rep_done.violation.trace, ["Start", "Finish", "PokeDone"])

        # 3. Pre-phase semantics: emitting while exiting Init -> Active violates no_effects_in("Init")
        m_exit = make_model(emit_on_exit_init=True).no_effects_in("Init")
        rep_exit = m_exit.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertFalse(rep_exit.ok)
        assert rep_exit.violation is not None
        self.assertEqual(rep_exit.violation.rule, "no_effects_in('Init')")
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

    def test_can_always_reach_terminating_and_cyclic(self) -> None:
        # 1. Terminating machine: pass when all states can reach Done
        m_pass = make_model().can_always_reach("reach_done", lambda s: s[0] == "Done")
        rep_pass = m_pass.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertTrue(rep_pass.ok)
        self.assertTrue(rep_pass.exhaustive)

        # 2. Terminating machine: fail when a trap state cannot reach Done
        def trap_transition(s: dict, ev: str) -> tuple[dict, list[str]]:
            p = s["phase"]
            if p == "Init" and ev == "Go":
                return {"phase": "Done"}, []
            if p == "Init" and ev == "Trap":
                return {"phase": "Trapped"}, []
            return s, []

        m_trap = spectre.Model(
            transition=trap_transition,
            events=["Go", "Trap"],
            phase=lambda s: s["phase"],
            is_terminal=lambda s: s["phase"] == "Done",
        ).can_always_reach("reach_done", lambda s: s["phase"] == "Done")
        rep_trap = m_trap.verify({"phase": "Init"}, max_states=1_000, fuzz=False)
        self.assertFalse(rep_trap.ok)
        self.assertIsNotNone(rep_trap.violation)
        assert rep_trap.violation is not None
        self.assertEqual(rep_trap.violation.kind, "liveness")
        self.assertEqual(rep_trap.violation.rule, "reach_done")
        self.assertEqual(rep_trap.violation.trace, ["Trap"])

        # 3. Cyclic non-terminating machine: pass when every state can return to Idle
        def cyclic_transition(s: dict, ev: str) -> tuple[dict, list[str]]:
            p = s["phase"]
            if p == "Idle" and ev == "Work":
                return {"phase": "Busy"}, []
            if p == "Busy" and ev == "Reset":
                return {"phase": "Idle"}, []
            return s, []

        m_cycle_ok = spectre.Model(
            transition=cyclic_transition,
            events=["Work", "Reset"],
            phase=lambda s: s["phase"],
        ).can_always_reach("return_idle", lambda s: s["phase"] == "Idle")
        rep_cycle_ok = m_cycle_ok.verify({"phase": "Idle"}, max_states=1_000, fuzz=False)
        self.assertTrue(rep_cycle_ok.ok)
        self.assertTrue(rep_cycle_ok.exhaustive)

        # 4. Cyclic non-terminating machine: fail when a cycle traps outside Idle
        def leaky_cycle_transition(s: dict, ev: str) -> tuple[dict, list[str]]:
            p = s["phase"]
            if p == "Idle" and ev == "Work":
                return {"phase": "Busy"}, []
            if p == "Busy" and ev == "Reset":
                return {"phase": "Idle"}, []
            if p == "Busy" and ev == "Leak":
                return {"phase": "StuckA"}, []
            if p == "StuckA" and ev == "Work":
                return {"phase": "StuckB"}, []
            if p == "StuckB" and ev == "Reset":
                return {"phase": "StuckA"}, []
            return s, []

        m_cycle_fail = spectre.Model(
            transition=leaky_cycle_transition,
            events=["Work", "Reset", "Leak"],
            phase=lambda s: s["phase"],
        ).can_always_reach("return_idle", lambda s: s["phase"] == "Idle")
        rep_cycle_fail = m_cycle_fail.verify({"phase": "Idle"}, max_states=1_000, fuzz=False)
        self.assertFalse(rep_cycle_fail.ok)
        self.assertIsNotNone(rep_cycle_fail.violation)
        assert rep_cycle_fail.violation is not None
        self.assertEqual(rep_cycle_fail.violation.kind, "liveness")
        self.assertEqual(rep_cycle_fail.violation.rule, "return_idle")
        self.assertEqual(rep_cycle_fail.violation.trace, ["Work", "Leak"])

    def test_count_transitions_and_track_max(self) -> None:
        m = (
            make_model()
            .count_transitions("inc_steps", lambda prev, ev, nxt, fx: ev == "Step" and nxt[1] > prev[1])
            .count_transitions("never_matches", lambda prev, ev, nxt, fx: False)
            .track_max("max_n", lambda s: s[1])
        )
        seen_in_lint: dict[str, dict[str, int]] = {}

        def capture_stats(rep: spectre.VerifyReport) -> bool:
            seen_in_lint["counters"] = dict(rep.counters)
            seen_in_lint["maxima"] = dict(rep.maxima)
            return True

        rep = m.verify(
            ("Init", 0),
            max_states=1_000,
            fuzz=False,
            lints={"capture_stats": capture_stats},
        )
        self.assertTrue(rep.ok)
        self.assertEqual(rep.counters, {"inc_steps": 2, "never_matches": 0})
        self.assertEqual(rep.maxima, {"max_n": 2})
        self.assertEqual(seen_in_lint["counters"], {"inc_steps": 2, "never_matches": 0})
        self.assertEqual(seen_in_lint["maxima"], {"max_n": 2})

        # Duplicate names raise ValueError
        with self.assertRaises(ValueError):
            make_model().count_transitions("dup", lambda *_: True).count_transitions("dup", lambda *_: False)
        with self.assertRaises(ValueError):
            make_model().track_max("dup", lambda s: s[1]).track_max("dup", lambda s: 0)

        # Negative integer or non-int in track_max raises ValueError
        m_neg = make_model().track_max("neg", lambda s: -1)
        with self.assertRaises(ValueError):
            m_neg.verify(("Init", 0), max_states=1_000, fuzz=False)

        m_bool = make_model().track_max("bool_val", lambda s: True)
        with self.assertRaises(ValueError):
            m_bool.verify(("Init", 0), max_states=1_000, fuzz=False)

    def test_empty_counters_and_maxima_normalization(self) -> None:
        # Passing run without trackers -> {} (never None)
        rep_ok = make_model().verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertTrue(rep_ok.ok)
        self.assertIsInstance(rep_ok.counters, dict)
        self.assertIsInstance(rep_ok.maxima, dict)
        self.assertEqual(rep_ok.counters, {})
        self.assertEqual(rep_ok.maxima, {})

        # Failing run -> {} (never None)
        rep_fail = (
            make_model()
            .forbid_phase("Done")
            .verify(("Init", 0), max_states=1_000, fuzz=False)
        )
        self.assertFalse(rep_fail.ok)
        self.assertIsInstance(rep_fail.counters, dict)
        self.assertIsInstance(rep_fail.maxima, dict)
        self.assertEqual(rep_fail.counters, {})
        self.assertEqual(rep_fail.maxima, {})

    def test_fail_closed_phase_validation(self) -> None:
        phases = ("SignedOut", "Viewer", "Editor", "Revoked")

        def make_rbac() -> spectre.Model:
            return spectre.Model(
                transition=lambda s, _e: (s, []),
                events=("Noop",),
                phase=lambda s: s,
                phases=phases,
                is_terminal=lambda s: s == "Revoked",
            )

        with self.assertRaisesRegex(ValueError, "unknown phase 'Veiwer'"):
            make_rbac().in_phase("Veiwer", "r", lambda _s: True)

        with self.assertRaisesRegex(ValueError, "unknown phase 'Veiwer'"):
            make_rbac().on_enter("Veiwer", "r", lambda *_: True)

        with self.assertRaisesRegex(ValueError, "unknown phase 'Veiwer'"):
            make_rbac().on_exit("Veiwer", "r", lambda *_: True)

        with self.assertRaisesRegex(ValueError, "unknown phase 'Veiwer'"):
            make_rbac().on_transition("Veiwer", "Editor", "r", lambda *_: True)

        with self.assertRaisesRegex(ValueError, "unknown phase 'Veiwer'"):
            make_rbac().forbid_phase("Veiwer")

        with self.assertRaisesRegex(ValueError, "unknown phase 'Veiwer'"):
            make_rbac().forbid_transition("Veiwer", "Editor")

        with self.assertRaisesRegex(ValueError, "unknown phase 'Veiwer'"):
            make_rbac().no_effects_in("Veiwer")

        with self.assertRaisesRegex(ValueError, "unknown phase 'Veiwer'"):
            make_rbac().forbid_effect_in("Veiwer", "r", lambda _fx: False)

        with self.assertRaisesRegex(ValueError, "unknown phase 'Veiwer'"):
            make_rbac().require_phases(["SignedOut", "Veiwer"])

        with self.assertRaisesRegex(ValueError, "unknown phase 'Veiwer'"):
            make_rbac().verify("SignedOut", require_phases=["Veiwer"], fuzz=False)

        with self.assertRaisesRegex(ValueError, "unknown phase 'Veiwer'"):
            spectre.Model(
                transition=lambda s, _e: (s, []),
                events=("Noop",),
                phase=lambda s: s,
                phases=phases,
                in_phase={"Veiwer": {"r": lambda _s: True}},
            )

    def test_fail_closed_rule_returning_none(self) -> None:
        def forgot_return(_s: tuple[str, int]):
            pass

        # Batched BFS path
        m_fast = spectre.Model(
            transition=lambda s, _e: (s, []),
            events=("Noop",),
            phase=lambda s: s[0],
            invariants={"forgot": forgot_return},
        )
        with self.assertRaises(TypeError):
            m_fast.verify(("Init", 0), max_states=100, fuzz=False)

        # Rust BFS path (via in_phase)
        m_rust = make_model().in_phase("Init", "forgot", forgot_return)
        with self.assertRaises(TypeError):
            m_rust.verify(("Init", 0), max_states=100, fuzz=False)

        # Runner path
        with self.assertRaises(TypeError):
            m_fast.runner(("Init", 0))

    def test_terminal_immutable(self) -> None:
        # 1. Clean terminal passes
        rep_ok = make_model().terminal_immutable().check(("Init", 0), max_states=1_000)
        self.assertTrue(rep_ok.ok)

        # 2. Terminal emitting effects fails
        m_fx = make_model(emit_in_done=True).terminal_immutable()
        rep_fx = m_fx.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertFalse(rep_fx.ok)
        assert rep_fx.violation is not None
        self.assertEqual(rep_fx.violation.kind, "post_condition")
        self.assertEqual(rep_fx.violation.rule, "terminal_immutable")
        self.assertEqual(rep_fx.violation.trace, ["Start", "Finish", "PokeDone"])

        # 3. Terminal mutating state fails
        def mutating_terminal(s: tuple[str, int], ev: str) -> tuple[tuple[str, int], list[str]]:
            if s[0] == "Done" and ev == "PokeDone":
                return ("Done", s[1] + 1), []
            if s[0] == "Init" and ev == "Finish":
                return ("Done", 0), []
            return s, []

        m_mut = spectre.Model(
            transition=mutating_terminal,
            events=("Finish", "PokeDone"),
            phase=lambda s: s[0],
            is_terminal=lambda s: s[0] == "Done",
        ).terminal_immutable()
        rep_mut = m_mut.verify(("Init", 0), max_states=100, fuzz=False)
        self.assertFalse(rep_mut.ok)
        assert rep_mut.violation is not None
        self.assertEqual(rep_mut.violation.rule, "terminal_immutable")
        self.assertEqual(rep_mut.violation.trace, ["Finish", "PokeDone"])

        # Runner also enforces terminal_immutable
        r = m_mut.runner(("Init", 0))
        r.step("Finish")
        with self.assertRaisesRegex(AssertionError, "terminal_immutable"):
            r.step("PokeDone")

    def test_effect_requires(self) -> None:
        # 1. Passing: Allowed is only emitted in Active on EmitAllowed
        m_ok = make_model().effect_requires(
            "allowed_only_in_active",
            lambda fx: fx == "Allowed",
            lambda prev, ev, _nxt: prev[0] == "Active" and ev == "EmitAllowed",
        )
        rep_ok = m_ok.check(("Init", 0), max_states=1_000)
        self.assertTrue(rep_ok.ok)

        # 2. Violation: Allowed emitted in Init fails
        m_bad = make_model(emit_in_init=True).effect_requires(
            "allowed_only_in_active",
            lambda fx: fx == "Allowed",
            lambda prev, ev, _nxt: (prev[0] == "Active" and ev == "EmitAllowed")
            or "Allowed emitted outside Active",
        )
        rep_bad = m_bad.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertFalse(rep_bad.ok)
        assert rep_bad.violation is not None
        self.assertEqual(rep_bad.violation.kind, "post_condition")
        self.assertEqual(rep_bad.violation.rule, "allowed_only_in_active")
        self.assertIn("Allowed emitted outside Active", rep_bad.violation.message)
        self.assertEqual(rep_bad.violation.trace, ["EmitAllowed"])

        # Runner enforces effect_requires
        r = m_bad.runner(("Init", 0))
        with self.assertRaisesRegex(AssertionError, "allowed_only_in_active"):
            r.step("EmitAllowed")

    def test_warn_vacuous_rules_for_forbid_and_no_effects(self) -> None:
        # Danger is unreachable in default make_model(), so all 3 should trigger vacuous_rule lints
        m_ft = make_model().forbid_transition("Danger", "Done").warn_vacuous_rules()
        rep_ft = m_ft.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertTrue(rep_ft.ok)
        self.assertTrue(any(w.rule == "vacuous_rule" for w in rep_ft.lints), rep_ft.lints)

        m_ne = make_model().no_effects_in("Danger").warn_vacuous_rules()
        rep_ne = m_ne.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertTrue(rep_ne.ok)
        self.assertTrue(any(w.rule == "vacuous_rule" for w in rep_ne.lints), rep_ne.lints)

        m_fe = (
            make_model()
            .forbid_effect_in("Danger", "no_fx_danger", lambda fx: fx == "Forbidden")
            .warn_vacuous_rules()
        )
        rep_fe = m_fe.verify(("Init", 0), max_states=1_000, fuzz=False)
        self.assertTrue(rep_fe.ok)
        self.assertTrue(any(w.rule == "vacuous_rule" for w in rep_fe.lints), rep_fe.lints)

        # Model.check() fails loudly on lints, violations, and truncation
        with self.assertRaisesRegex(AssertionError, "lint warning"):
            m_ft.check(("Init", 0), max_states=1_000)

        with self.assertRaisesRegex(AssertionError, "violation"):
            make_model(allow_init_to_done=True).forbid_transition("Init", "Done").check(
                ("Init", 0), max_states=1_000
            )

        with self.assertRaisesRegex(AssertionError, "did not exhaust"):
            make_model().check(("Init", 0), max_states=1)


if __name__ == "__main__":
    unittest.main()
