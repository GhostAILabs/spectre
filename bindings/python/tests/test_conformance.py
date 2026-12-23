"""Cross-language conformance suite (Python binding).

Mirrors `crates/spectre/tests/conformance.rs` and
`bindings/typescript/tests/conformance.test.ts` with an identical 3-case
machine so core verification metrics and shrunk counterexample traces stay
locked across Rust, Python, and TypeScript.
"""

import json
import unittest
import spectre

LIMIT = 5
INIT = {"count": 0, "done": False}


def phase(state: dict) -> str:
    if state["done"]:
        return "done"
    if state["count"] == 0:
        return "init"
    return "running"


def is_terminal(state: dict) -> bool:
    return bool(state["done"])


def events(state: dict) -> list[str]:
    if state["done"]:
        return []
    return ["inc", "finish"]


def transition(state: dict, event: str) -> tuple[dict, list]:
    if state["done"]:
        return state, []
    if event == "inc":
        if state["count"] < LIMIT:
            return {"count": state["count"] + 1, "done": False}, []
        return state, []
    if event == "finish":
        return {"count": state["count"], "done": True}, []
    return state, []


class TestCrossLanguageConformance(unittest.TestCase):
    def test_case_a_exhaustive_pass(self):
        report = spectre.verify(
            init=INIT,
            transition=transition,
            events=events,
            phase=phase,
            is_terminal=is_terminal,
            invariants={"within_limit": lambda s: s["count"] <= LIMIT},
            max_states=100,
            fuzz=False,
        )
        self.assertTrue(report.ok)
        self.assertTrue(report.exhaustive)
        self.assertEqual(report.states_explored, 12)
        self.assertEqual(report.transitions_explored, 12)
        self.assertEqual(report.phases_reached, 3)
        self.assertIsNone(report.violation)

    def test_case_b_bounded_non_exhaustive_cap(self):
        report = spectre.verify(
            init=INIT,
            transition=transition,
            events=events,
            phase=phase,
            is_terminal=is_terminal,
            invariants={"within_limit": lambda s: s["count"] <= LIMIT},
            max_states=4,
            fuzz=False,
        )
        self.assertTrue(report.ok)
        self.assertFalse(report.exhaustive)
        self.assertEqual(report.states_explored, 4)
        self.assertEqual(report.transitions_explored, 6)
        self.assertEqual(report.phases_reached, 3)
        self.assertIsNone(report.violation)

    def test_case_c_invariant_violation_shrunk_counterexample(self):
        report = spectre.verify(
            init=INIT,
            transition=transition,
            events=events,
            phase=phase,
            is_terminal=is_terminal,
            invariants={
                "max_count": lambda s: True if s["count"] <= 2 else "count exceeded 2"
            },
            max_states=100,
            fuzz=False,
        )
        self.assertFalse(report.ok)
        self.assertFalse(report.exhaustive)
        self.assertIsNotNone(report.violation)
        self.assertEqual(report.violation.kind, "invariant")
        self.assertEqual(report.violation.rule, "max_count")
        self.assertEqual(len(report.violation.trace), 3)
        self.assertEqual(report.violation.trace, ["inc", "inc", "inc"])
        # Python BFS failure preserves actual exploration stats instead of zeroing.
        self.assertGreater(report.states_explored, 0)
        self.assertGreater(report.transitions_explored, 0)

    def test_auto_mode_phase_union_across_bfs_and_fuzz(self):
        # BFS with max_states=2 explores state 0 ("init") and state 1 ("bfs_only"),
        # hitting the cap before expanding state 2 ("deep"). Fuzzing reaches state 2
        # and state 3 ("fuzz_only"). The union of phases is 4 (> max(bfs, fuzz)).
        def auto_phase(s: int) -> str:
            if s == 0:
                return "init"
            if s == 1:
                return "bfs_branch"
            if s == 2:
                return "mid"
            return "fuzz_deep"

        def auto_events(s: int) -> list[str]:
            if s == 0:
                return ["left", "right"]
            if s == 1:
                return []
            if s == 2:
                return ["go"]
            return []

        def auto_transition(s: int, ev: str) -> tuple[int, list]:
            if s == 0 and ev == "left":
                return 1, []
            if s == 0 and ev == "right":
                return 2, []
            if s == 2 and ev == "go":
                return 3, []
            return s, []

        report = spectre.verify(
            init=0,
            transition=auto_transition,
            events=auto_events,
            phase=auto_phase,
            max_states=2,
            fuzz={"iterations": 40, "max_steps": 8, "rng_seed": 7},
        )
        self.assertTrue(report.ok)
        self.assertFalse(report.exhaustive)
        self.assertEqual(report.phases_reached, 4)

    def test_violation_steps_shrunk_from_fuzz_repro_and_formatters(self):
        # BFS invariant failure populates TraceStep records with effects and formatters.
        def step_transition(state: dict, event: str) -> tuple[dict, list[str]]:
            if state["done"]:
                return state, []
            if event == "inc":
                return {"count": state["count"] + 1, "done": False}, [f"inc:{state['count'] + 1}"]
            if event == "noop":
                return state, []
            if event == "finish":
                return {"count": state["count"], "done": True}, ["done"]
            return state, []

        bfs_report = spectre.verify(
            init=INIT,
            transition=step_transition,
            events=lambda s: [] if s["done"] else ["inc", "finish"],
            phase=phase,
            is_terminal=is_terminal,
            invariants={"max_count": lambda s: True if s["count"] <= 2 else "count exceeded 2"},
            max_states=100,
            fuzz=False,
        )
        self.assertFalse(bfs_report.ok)
        v = bfs_report.violation
        self.assertIsNotNone(v)
        self.assertIsNone(v.fuzz_repro)
        self.assertIsNone(v.shrunk_from)
        self.assertEqual(len(v.steps), 3)
        for idx, step in enumerate(v.steps, start=1):
            self.assertIsInstance(step, spectre.TraceStep)
            self.assertEqual(step.step, idx)
            self.assertEqual(step.event, "inc")
            self.assertEqual(step.prev_state, {"count": idx - 1, "done": False})
            self.assertEqual(step.next_state, {"count": idx, "done": False})
            self.assertEqual(step.effects, [f"inc:{idx}"])

        # __str__ delegates to format_pretty()
        pretty = bfs_report.format_pretty()
        self.assertEqual(str(bfs_report), pretty)
        self.assertIn("FAIL [invariant] max_count: count exceeded 2", pretty)
        self.assertIn("init: ", pretty)
        self.assertIn("<-- violated `max_count`", pretty)

        compact = bfs_report.format_compact()
        self.assertNotIn("\n", compact)
        self.assertIn("FAIL [invariant] max_count: count exceeded 2 (3 steps)", compact)

        parsed = json.loads(bfs_report.format_json())
        self.assertFalse(parsed["ok"])
        self.assertFalse(parsed["exhaustive"])
        self.assertEqual(parsed["violation"]["kind"], "invariant")
        self.assertEqual(parsed["violation"]["rule"], "max_count")
        self.assertIsNone(parsed["violation"]["fuzz_repro"])
        self.assertEqual(len(parsed["violation"]["steps"]), 3)
        self.assertEqual(parsed["violation"]["steps"][0]["step"], 1)
        self.assertEqual(parsed["violation"]["steps"][0]["effects"], ["'inc:1'"])

        # Pure fuzz failure populates fuzz_repro and shrinks noisy traces (setting shrunk_from).
        fuzz_report = spectre.verify(
            init=INIT,
            transition=step_transition,
            events=lambda s: [] if s["done"] else ["noop", "noop", "noop", "inc"],
            phase=phase,
            is_terminal=is_terminal,
            invariants={"max_count": lambda s: True if s["count"] <= 2 else "count exceeded 2"},
            max_states=0,
            fuzz={"iterations": 200, "max_steps": 32, "rng_seed": 0x1234},
        )
        self.assertFalse(fuzz_report.ok)
        fv = fuzz_report.violation
        self.assertIsNotNone(fv)
        self.assertEqual(fv.trace, ["inc", "inc", "inc"])
        self.assertEqual(fv.fuzz_repro, (200, 32, 0x1234))
        self.assertIsNotNone(fv.shrunk_from)
        self.assertGreater(fv.shrunk_from, 3)
        self.assertEqual(len(fv.steps), 3)
        self.assertIn("reproduce: VerifyConfig::fuzz(200, 32, 0x1234)", fuzz_report.format_pretty())
        self.assertIn("shrunk from", fuzz_report.format_compact())
        self.assertIn("seed 0x1234", fuzz_report.format_compact())
        fuzz_json = json.loads(fuzz_report.format_json())
        self.assertEqual(
            fuzz_json["violation"]["fuzz_repro"],
            {"iterations": 200, "max_steps": 32, "seed": "0x1234"},
        )
        self.assertEqual(fuzz_json["violation"]["shrunk_from"], fv.shrunk_from)

    def test_require_phases_warn_dead_ends_missing_phases_and_custom_lints(self):
        # Machine with a non-terminal dead-end state ("stalled") and an unreachable phase ("aborted").
        def job_phase(s: str) -> str:
            return s

        def job_is_terminal(s: str) -> bool:
            return s in ("done", "aborted")

        def job_events(s: str) -> list[str]:
            if s == "running":
                return ["stall", "finish"]
            if s == "stalled":
                return ["noop"]  # self-loop only -> non-terminal dead-end
            return []

        def job_transition(s: str, ev: str) -> tuple[str, list]:
            if s == "running" and ev == "stall":
                return "stalled", []
            if s == "running" and ev == "finish":
                return "done", []
            return s, []

        report = spectre.verify(
            init="running",
            transition=job_transition,
            events=job_events,
            phase=job_phase,
            is_terminal=job_is_terminal,
            max_states=100,
            fuzz=False,
            require_phases=["running", "stalled", "done", "aborted"],
            warn_dead_ends=True,
            lints={
                "min_states": lambda r: (
                    f"only {r.states_explored} states explored"
                    if r.states_explored < 10
                    else None
                )
            },
        )
        self.assertTrue(report.ok)
        self.assertTrue(report.exhaustive)
        self.assertEqual(report.dead_end_states, 1)
        self.assertEqual(set(report.reached_phases), {"running", "stalled", "done"})
        self.assertEqual(
            report.missing_phases(["running", "stalled", "done", "aborted", "aborted"]),
            ["aborted"],
        )
        self.assertTrue(report.has_lints())
        self.assertEqual(len(report.lints), 3)
        for lint in report.lints:
            self.assertIsInstance(lint, spectre.LintWarning)
        self.assertEqual([w.rule for w in report.lints], ["require_phases", "warn_dead_ends", "min_states"])
        self.assertIn("aborted", report.lints[0].message)
        self.assertIn("1 non-terminal dead-end state(s)", report.lints[1].message)
        self.assertIn("only 3 states explored", report.lints[2].message)

        pretty = report.format_pretty()
        self.assertEqual(str(report), pretty)
        self.assertTrue(pretty.startswith("PASS (exhaustive): "))
        self.assertIn("warning [lint] require_phases:", pretty)
        self.assertIn("warning [lint] warn_dead_ends:", pretty)
        self.assertIn("warning [lint] min_states:", pretty)

        compact = report.format_compact()
        self.assertNotIn("\n", compact)
        self.assertIn("3 lint warning(s)", compact)

        parsed = json.loads(report.format_json())
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["dead_end_states"], 1)
        self.assertIsNone(parsed["violation"])
        self.assertEqual(len(parsed["lints"]), 3)
        self.assertEqual(parsed["lints"][0]["rule"], "require_phases")

        # Also verify Model.verify() supports require_phases, warn_dead_ends, and lints.
        model = spectre.Model(
            job_transition,
            job_events,
            job_phase,
            is_terminal=job_is_terminal,
        )
        m_report = model.verify(
            "running",
            fuzz=False,
            require_phases=["running", "done"],
            warn_dead_ends=False,
            lints={"always_ok": lambda _r: True},
        )
        self.assertTrue(m_report.ok)
        self.assertFalse(m_report.has_lints())
        self.assertEqual(m_report.lints, [])

    def test_zero_fuzz_validation_raises_value_error(self):
        self.assertEqual(spectre.FuzzOptions().iterations, 500)

        with self.assertRaises(ValueError):
            spectre.FuzzOptions(iterations=0)

        with self.assertRaises(ValueError):
            spectre.FuzzOptions(max_steps=0)

        with self.assertRaises(ValueError):
            spectre.verify(
                init=INIT,
                transition=transition,
                events=events,
                phase=phase,
                is_terminal=is_terminal,
                max_states=0,
                fuzz={"iterations": 0},
            )

        with self.assertRaises(ValueError):
            spectre.verify(
                init=INIT,
                transition=transition,
                events=events,
                phase=phase,
                is_terminal=is_terminal,
                max_states=0,
                fuzz={"max_steps": 0},
            )

        mutated = spectre.FuzzOptions()
        mutated.iterations = 0
        with self.assertRaises(ValueError):
            spectre.verify(
                init=INIT,
                transition=transition,
                events=events,
                phase=phase,
                is_terminal=is_terminal,
                max_states=0,
                fuzz=mutated,
            )

    def test_phase_scoped_rules_in_phase_on_enter_on_exit_on_transition(self):
        # State: {"phase": "idle" | "active" | "done", "token": str | None, "count": int}
        def p_phase(s: dict) -> str:
            return s["phase"]

        def p_events(s: dict) -> list[str]:
            if s["phase"] == "idle":
                return ["start"]
            if s["phase"] == "active":
                return ["tick", "finish"]
            return []

        def p_transition(s: dict, ev: str) -> tuple[dict, list[str]]:
            if s["phase"] == "idle" and ev == "start":
                return {"phase": "active", "token": "tok", "count": 1}, ["started"]
            if s["phase"] == "active" and ev == "tick" and s["count"] < 2:
                return {"phase": "active", "token": s["token"], "count": s["count"] + 1}, []
            if s["phase"] == "active" and ev == "finish":
                return {"phase": "done", "token": None, "count": s["count"]}, ["finished"]
            return s, []

        init_state = {"phase": "idle", "token": None, "count": 0}

        # All 4 phase-scoped helpers pass via Model fluent builder.
        model = (
            spectre.Model(
                p_transition,
                p_events,
                p_phase,
                is_terminal=lambda s: s["phase"] == "done",
            )
            .in_phase("active", "has_token", lambda s: s["token"] is not None)
            .on_enter("active", "emits_started", lambda _p, _ev, _n, fx: "started" in fx)
            .on_exit("active", "clears_token", lambda _p, _ev, n, _fx: n["token"] is None)
            .on_transition(
                "active",
                "done",
                "emits_finished",
                lambda _p, _ev, _n, fx: "finished" in fx,
            )
        )
        ok_report = model.verify(init_state, fuzz=False)
        self.assertTrue(ok_report.ok)
        self.assertTrue(ok_report.exhaustive)

        # Violation detection for in_phase (via verify() kwargs).
        bad_in_phase = spectre.verify(
            init=init_state,
            transition=p_transition,
            events=p_events,
            phase=p_phase,
            in_phase=[("active", "count_must_be_1", lambda s: s["count"] == 1)],
            fuzz=False,
        )
        self.assertFalse(bad_in_phase.ok)
        self.assertEqual(bad_in_phase.violation.kind, "invariant")
        self.assertEqual(bad_in_phase.violation.rule, "count_must_be_1")
        self.assertEqual(bad_in_phase.violation.trace, ["start", "tick"])

        # Violation detection for on_enter (fires on idle -> active, not active -> active).
        bad_on_enter = spectre.verify(
            init=init_state,
            transition=p_transition,
            events=p_events,
            phase=p_phase,
            on_enter=[("active", "must_emit_wrong", lambda _p, _ev, _n, fx: "missing" in fx)],
            fuzz=False,
        )
        self.assertFalse(bad_on_enter.ok)
        self.assertEqual(bad_on_enter.violation.kind, "post_condition")
        self.assertEqual(bad_on_enter.violation.rule, "must_emit_wrong")
        self.assertEqual(bad_on_enter.violation.trace, ["start"])

        # Violation detection for on_exit (fires on active -> done).
        bad_on_exit = spectre.verify(
            init=init_state,
            transition=p_transition,
            events=p_events,
            phase=p_phase,
            on_exit=[("active", "keep_token_on_exit", lambda _p, _ev, n, _fx: n["token"] is not None)],
            fuzz=False,
        )
        self.assertFalse(bad_on_exit.ok)
        self.assertEqual(bad_on_exit.violation.kind, "post_condition")
        self.assertEqual(bad_on_exit.violation.rule, "keep_token_on_exit")
        self.assertEqual(bad_on_exit.violation.trace, ["start", "finish"])

        # Violation detection for on_transition (fires on active -> done).
        bad_on_trans = spectre.verify(
            init=init_state,
            transition=p_transition,
            events=p_events,
            phase=p_phase,
            on_transition=[
                ("active", "done", "must_reach_count_2", lambda p, _ev, _n, _fx: p["count"] >= 2)
            ],
            fuzz=False,
        )
        self.assertFalse(bad_on_trans.ok)
        self.assertEqual(bad_on_trans.violation.kind, "post_condition")
        self.assertEqual(bad_on_trans.violation.rule, "must_reach_count_2")
        self.assertEqual(bad_on_trans.violation.trace, ["start", "finish"])

    def test_can_always_reach_terminal_dag_livelock_and_bounded_lint(self):
        # 1. Passing on a DAG (conformance machine always reaches done=True).
        dag_report = spectre.verify(
            init=INIT,
            transition=transition,
            events=events,
            phase=phase,
            is_terminal=is_terminal,
            can_always_reach_terminal=True,
            max_states=100,
            fuzz=False,
        )
        self.assertTrue(dag_report.ok)
        self.assertTrue(dag_report.exhaustive)
        self.assertFalse(dag_report.has_lints())

        # 2. Catching a 2-state livelock cycle (A <-> B) reachable from init.
        def live_phase(s: str) -> str:
            return s

        def live_is_terminal(s: str) -> bool:
            return s == "done"

        def live_events(s: str) -> list[str]:
            if s == "init":
                return ["finish", "enter_cycle"]
            if s == "A":
                return ["to_B"]
            if s == "B":
                return ["to_A"]
            return []

        def live_transition(s: str, ev: str) -> tuple[str, list]:
            if s == "init" and ev == "finish":
                return "done", []
            if s == "init" and ev == "enter_cycle":
                return "A", []
            if s == "A" and ev == "to_B":
                return "B", []
            if s == "B" and ev == "to_A":
                return "A", []
            return s, []

        livelock_model = spectre.Model(
            live_transition,
            live_events,
            live_phase,
            is_terminal=live_is_terminal,
        ).can_always_reach_terminal()
        live_report = livelock_model.verify("init", max_states=100, fuzz=False)
        self.assertFalse(live_report.ok)
        self.assertIsNotNone(live_report.violation)
        self.assertEqual(live_report.violation.kind, "liveness")
        self.assertEqual(live_report.violation.rule, "can_always_reach_terminal")
        self.assertGreater(len(live_report.violation.steps), 0)
        self.assertEqual(live_report.violation.trace, ["enter_cycle"])
        parsed_live = json.loads(live_report.format_json())
        self.assertFalse(parsed_live["ok"])
        self.assertEqual(parsed_live["violation"]["kind"], "liveness")

        # Explicit False in Model.verify(...) overrides model-level can_always_reach_terminal=True.
        overridden_report = livelock_model.verify(
            "init",
            max_states=100,
            fuzz=False,
            can_always_reach_terminal=False,
        )
        self.assertTrue(overridden_report.ok)
        self.assertIsNone(overridden_report.violation)

        # 3. Emitting advisory lint when exploration is bounded (max_states cap hit).
        bounded_report = spectre.verify(
            init=INIT,
            transition=transition,
            events=events,
            phase=phase,
            is_terminal=is_terminal,
            can_always_reach_terminal=True,
            max_states=4,
            fuzz=False,
        )
        self.assertTrue(bounded_report.ok)
        self.assertFalse(bounded_report.exhaustive)
        self.assertTrue(bounded_report.has_lints())
        self.assertEqual([w.rule for w in bounded_report.lints], ["can_always_reach_terminal"])
        self.assertIn("not exhaustive", bounded_report.lints[0].message)

    def test_per_phase_transitions_dispatch_and_validation(self):
        def on_draft(s: dict, ev: str) -> tuple[dict, list[str]]:
            if ev == "start":
                return {"phase": "Active", "n": s["n"] + 1}, ["started"]
            if ev == "cancel":
                return {"phase": "Cancelled", "n": s["n"]}, ["cancelled"]
            return s, []

        def on_active(s: dict, ev: str) -> tuple[dict, list[str]]:
            if ev == "finish":
                return {"phase": "Done", "n": s["n"] + 1}, ["finished"]
            return s, []

        handlers = {"Draft": on_draft, "Active": on_active}
        p_phase = lambda s: s["phase"]
        p_term = lambda s: s["phase"] in ("Done", "Cancelled")
        p_events = lambda _s: ["start", "finish", "cancel"]
        init_state = {"phase": "Draft", "n": 0}

        # 1. verify() with per-phase transitions (terminal phases auto-return (s, [])).
        rep = spectre.verify(
            init=init_state,
            transitions=handlers,
            events=p_events,
            phase=p_phase,
            is_terminal=p_term,
            invariants={"non_negative": lambda s: s["n"] >= 0},
            can_always_reach_terminal=True,
            max_states=100,
            fuzz=False,
        )
        self.assertTrue(rep.ok)
        self.assertTrue(rep.exhaustive)
        self.assertEqual(rep.phases_reached, 4)

        # 2. Model(transitions=...) with verify(), runner(), and replay().
        model = spectre.Model(
            transitions=handlers,
            events=p_events,
            phase=p_phase,
            is_terminal=p_term,
        )
        m_rep = model.verify(init_state, max_states=100, fuzz=False)
        self.assertTrue(m_rep.ok)
        self.assertTrue(m_rep.exhaustive)

        runner = model.runner(init_state)
        st, fx = runner.step("start")
        self.assertEqual(st, {"phase": "Active", "n": 1})
        self.assertEqual(fx, ["started"])
        st, fx = runner.step("finish")
        self.assertEqual(st, {"phase": "Done", "n": 2})
        self.assertEqual(fx, ["finished"])
        # Terminal phase not in `transitions` stays immutable with no effects.
        st, fx = runner.step("cancel")
        self.assertEqual(st, {"phase": "Done", "n": 2})
        self.assertEqual(fx, [])

        final_state, all_fx = model.replay(init_state, ["start", "finish", "cancel"])
        self.assertEqual(final_state, {"phase": "Done", "n": 2})
        self.assertEqual(all_fx, ["started", "finished"])

        # 3. AsyncioDriver with per-phase transitions.
        drv = spectre.AsyncioDriver(
            init_state,
            transitions=handlers,
            phase=p_phase,
            is_terminal=p_term,
        )
        self.assertEqual(drv.dispatch("start"), ["started"])
        self.assertEqual(drv.dispatch("finish"), ["finished"])
        self.assertTrue(drv.is_terminal)
        self.assertEqual(drv.dispatch("start"), [])

        # 4. Explicit override on a terminal phase is respected.
        override_model = spectre.Model(
            transitions={**handlers, "Done": lambda s, _ev: (s, ["ping_done"])},
            events=p_events,
            phase=p_phase,
            is_terminal=p_term,
        )
        _, ov_fx = override_model.replay(init_state, ["start", "finish", "start"])
        self.assertEqual(ov_fx, ["started", "finished", "ping_done"])

        # 5. Missing non-terminal phase raises KeyError.
        incomplete = spectre.Model(
            transitions={"Draft": on_draft},
            events=p_events,
            phase=p_phase,
            is_terminal=p_term,
        )
        with self.assertRaises(KeyError):
            incomplete.replay(init_state, ["start", "finish"])

        # 6. Neither or both `transition` and `transitions` raises ValueError.
        with self.assertRaises(ValueError):
            spectre.verify(init=init_state, events=p_events, phase=p_phase, fuzz=False)
        with self.assertRaises(ValueError):
            spectre.verify(
                init=init_state,
                transition=on_draft,
                transitions=handlers,
                events=p_events,
                phase=p_phase,
                fuzz=False,
            )
        with self.assertRaises(ValueError):
            spectre.Model(events=p_events, phase=p_phase)
        with self.assertRaises(ValueError):
            spectre.Model(on_draft, p_events, p_phase, transitions=handlers)
        with self.assertRaises(ValueError):
            spectre.AsyncioDriver(init_state)
        with self.assertRaises(ValueError):
            spectre.AsyncioDriver(init_state, on_draft, transitions=handlers, phase=p_phase)

    def test_builtin_lints_vacuous_high_branching_and_dead_events(self):
        def l_phase(s: str) -> str:
            return s

        def l_events(s: str) -> list[str]:
            if s == "start":
                return ["go", "ping", "noop"]
            return ["noop"]

        def l_transition(s: str, ev: str) -> tuple[str, list[str]]:
            if s == "start" and ev == "go":
                return "done", ["went"]
            if s == "start" and ev == "ping":
                return s, ["pong"]  # effect-only -> NOT dead
            return s, []

        # 1. All 3 lints firing via fluent Model builder.
        model = (
            spectre.Model(
                l_transition,
                l_events,
                l_phase,
                is_terminal=lambda s: s == "done",
            )
            .in_phase("start", "start_ok", lambda _s: True)
            .in_phase("ghost", "ghost_never_reached", lambda _s: True)
            .on_enter("ghost", "enter_ghost", lambda _p, _e, _n, _fx: True)
            .warn_vacuous_rules()
            .warn_high_branching(2)
            .warn_dead_events()
        )
        rep = model.verify("start", fuzz=False)
        self.assertTrue(rep.ok)
        self.assertTrue(rep.exhaustive)
        self.assertEqual(rep.max_branching, 3)
        self.assertTrue(rep.has_lints())

        rules = [w.rule for w in rep.lints]
        self.assertIn("high_branching", rules)
        self.assertIn("vacuous_rule", rules)
        self.assertIn("dead_events", rules)

        vacuous_msgs = [w.message for w in rep.lints if w.rule == "vacuous_rule"]
        self.assertEqual(len(vacuous_msgs), 2)
        self.assertTrue(any("ghost_never_reached" in m for m in vacuous_msgs))
        self.assertTrue(any("enter_ghost" in m for m in vacuous_msgs))

        dead_msg = next(w.message for w in rep.lints if w.rule == "dead_events")
        self.assertIn("noop", dead_msg)
        self.assertNotIn("ping", dead_msg)
        self.assertNotIn("go", dead_msg)

        parsed = json.loads(rep.format_json())
        self.assertEqual(parsed["max_branching"], 3)

        # 2. Clean-passing case via top-level verify() + constructor kwargs.
        clean = spectre.verify(
            init="start",
            transition=l_transition,
            events=lambda s: ["go", "ping"] if s == "start" else [],
            phase=l_phase,
            is_terminal=lambda s: s == "done",
            in_phase=[("start", "start_ok", lambda _s: True)],
            warn_vacuous_rules=True,
            warn_high_branching=2,
            warn_dead_events=True,
            fuzz=False,
        )
        self.assertTrue(clean.ok)
        self.assertEqual(clean.max_branching, 2)
        self.assertFalse(clean.has_lints())

        # 3. Default fast batched BFS also populates max_branching accurately.
        fast_rep = spectre.verify(
            init="start",
            transition=l_transition,
            events=l_events,
            phase=l_phase,
            is_terminal=lambda s: s == "done",
            fuzz=False,
        )
        self.assertEqual(fast_rep.max_branching, 3)
        self.assertFalse(fast_rep.has_lints())

    def test_actor_sync_async_drivers_await_model_and_max_effect_steps(self):
        import asyncio
        from collections import deque

        def phase(s: dict) -> str:
            return s["phase"]

        def is_terminal(s: dict) -> bool:
            return s["phase"] == "done"

        def on_idle(s: dict, ev: str) -> tuple[dict, list[str]]:
            if ev == "start":
                return {"phase": "running", "count": s["count"] + 1}, ["next_step"]
            return s, []

        def on_running(s: dict, ev: str) -> tuple[dict, list[str]]:
            if ev == "step":
                count = s["count"] + 1
                if count >= 3:
                    return {"phase": "done", "count": count}, ["notify_done"]
                return {"phase": "running", "count": count}, ["next_step"]
            return s, []

        model = spectre.Model(
            transitions={"idle": on_idle, "running": on_running},
            events=["start", "step"],
            phase=phase,
            is_terminal=is_terminal,
        )

        class SyncDriver:
            def __init__(self, events: list[str]) -> None:
                self.events = deque(events)
                self.seen: list[str] = []

            def next_event(self, _state: dict):
                return self.events.popleft() if self.events else None

            def handle(self, effect: str):
                self.seen.append(effect)
                if effect == "next_step":
                    return ["step"]
                if effect == "notify_done":
                    return ["step"]  # ignored once terminal
                return None

        class AsyncDriverObj:
            def __init__(self, events: list[str]) -> None:
                self.events = deque(events)
                self.seen: list[str] = []

            async def next_event(self, _state: dict):
                await asyncio.sleep(0)
                return self.events.popleft() if self.events else None

            async def handle(self, effect: str):
                await asyncio.sleep(0)
                self.seen.append(effect)
                if effect == "next_step":
                    return ["step"]
                return []

        async def run_all():
            # 1. model.actor(init, driver) with `await actor` (__await__) and sync driver.
            d1 = SyncDriver(["start"])
            actor1 = model.actor({"phase": "idle", "count": 0}, d1)
            final1 = await actor1
            self.assertEqual(final1, {"phase": "done", "count": 3})
            self.assertTrue(actor1.is_terminal)
            self.assertEqual(actor1.phase, "done")
            self.assertEqual(d1.seen, ["next_step", "next_step", "notify_done"])

            # 2. spectre.Actor(model, init, driver) with `await actor.run()` and async driver.
            d2 = AsyncDriverObj(["start"])
            actor2 = spectre.Actor(model, {"phase": "idle", "count": 0}, d2)
            final2 = await actor2.run()
            self.assertEqual(final2, {"phase": "done", "count": 3})
            self.assertEqual(d2.seen, ["next_step", "next_step", "notify_done"])

            # 3. Direct spectre.Actor(init, driver, transitions=...) exits cleanly on None.
            d3 = SyncDriver([])
            actor3 = spectre.Actor(
                {"phase": "idle", "count": 0},
                d3,
                transitions={"idle": on_idle, "running": on_running},
                phase=phase,
                is_terminal=is_terminal,
            )
            final3 = await actor3
            self.assertEqual(final3, {"phase": "idle", "count": 0})
            self.assertFalse(actor3.is_terminal)

            # 4. max_effect_steps guard catches runaway effect cycles.
            class RunawayDriver:
                def next_event(self, _s):
                    return "loop"

                def handle(self, _fx):
                    return ["loop"]

            runaway = spectre.Actor(
                0,
                RunawayDriver(),
                transition=lambda s, _e: (s + 1, ["again"]),
                max_effect_steps=3,
            )
            with self.assertRaisesRegex(RuntimeError, r"max_effect_steps \(3\) exceeded"):
                await runaway

        asyncio.run(run_all())

    def test_state_key_and_ignore(self):
        from dataclasses import dataclass

        # 1. state_key: verify body length while ignoring body bytes & monotonic request_id.
        def transition(s: dict, ev: tuple) -> tuple[dict, list]:
            kind = ev[0]
            nxt = {
                "phase": s["phase"],
                "request_id": s["request_id"] + 1,
                "body": s["body"],
            }
            if s["phase"] == "idle" and kind == "start":
                nxt["phase"] = "receiving"
            elif s["phase"] == "receiving" and kind == "chunk":
                payload = ev[1]
                if len(s["body"]) + len(payload) <= 3:
                    nxt["body"] = s["body"] + payload
                else:
                    nxt["phase"] = "failed"
            elif s["phase"] == "receiving" and kind == "finish":
                nxt["phase"] = "done"
            elif s["phase"] in ("done", "failed"):
                return s, []
            return nxt, []

        def events(s: dict):
            if s["phase"] == "idle":
                return [("start",), ("tick",)]
            if s["phase"] == "receiving":
                return [("chunk", "a"), ("chunk", "bc"), ("finish",), ("tick",)]
            return [("tick",)]

        init = {"phase": "idle", "request_id": 0, "body": ""}
        rep = spectre.verify(
            init=init,
            transition=transition,
            events=events,
            phase=lambda s: s["phase"],
            is_terminal=lambda s: s["phase"] in ("done", "failed"),
            invariants={"body_bound": lambda s: len(s["body"]) <= 3},
            can_always_reach_terminal=True,
            state_key=lambda s: (s["phase"], len(s["body"])),
            max_states=100,
            fuzz=False,
        )
        self.assertTrue(rep.ok)
        self.assertTrue(rep.exhaustive)
        self.assertLessEqual(rep.states_explored, 13)

        # Invariant violation is still caught and shrunk on full state with state_key.
        bad_rep = spectre.verify(
            init=init,
            transition=transition,
            events=events,
            phase=lambda s: s["phase"],
            is_terminal=lambda s: s["phase"] in ("done", "failed"),
            invariants={"max_one": lambda s: len(s["body"]) <= 1},
            state_key=lambda s: (s["phase"], len(s["body"])),
            max_states=100,
            fuzz=False,
        )
        self.assertFalse(bad_rep.ok)
        assert bad_rep.violation is not None
        self.assertEqual(bad_rep.violation.rule, "max_one")
        self.assertEqual(bad_rep.violation.trace, [("start",), ("chunk", "bc")])

        # 2. ignore=["request_id"] on dict state via Model and verify().
        def id_transition(s: dict, ev: str) -> tuple[dict, list]:
            if s["phase"] == "done":
                return s, []
            if ev == "finish":
                return {"phase": "done", "request_id": s["request_id"] + 1}, []
            return {"phase": s["phase"], "request_id": s["request_id"] + 1}, []

        model = spectre.Model(
            id_transition,
            ["tick", "finish"],
            lambda s: s["phase"],
            is_terminal=lambda s: s["phase"] == "done",
            can_always_reach_terminal=True,
            ignore=["request_id"],
        )
        m_rep = model.verify({"phase": "open", "request_id": 0}, max_states=50, fuzz=False)
        self.assertTrue(m_rep.ok)
        self.assertTrue(m_rep.exhaustive)
        self.assertEqual(m_rep.states_explored, 2)

        # 3. ignore=["request_id"] on dataclass state.
        @dataclass(frozen=True)
        class ReqState:
            phase: str
            request_id: int

        dc_rep = spectre.verify(
            init=ReqState("open", 0),
            transition=lambda s, e: (
                s
                if s.phase == "done"
                else ReqState("done" if e == "finish" else "open", s.request_id + 1),
                [],
            ),
            events=lambda _s: ["tick", "finish"],
            phase=lambda s: s.phase,
            is_terminal=lambda s: s.phase == "done",
            ignore=["request_id"],
            max_states=50,
            fuzz=False,
        )
        self.assertTrue(dc_rep.ok)
        self.assertTrue(dc_rep.exhaustive)
        self.assertEqual(dc_rep.states_explored, 2)

        # 4. Passing both state_key and ignore raises ValueError.
        with self.assertRaises(ValueError):
            spectre.verify(
                init=init,
                transition=transition,
                events=events,
                phase=lambda s: s["phase"],
                state_key=lambda s: s["phase"],
                ignore=["request_id"],
            )


if __name__ == "__main__":
    unittest.main()
