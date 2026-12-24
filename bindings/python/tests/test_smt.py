from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
from types import MappingProxyType
import unittest

from spectre import (
    BuiltIn,
    Cvc5,
    SmtConfig,
    SmtProof,
    SmtReport,
    SymBool,
    SymInt,
    Z3,
    smt,
)


def _has_local_solver(env_var: str, exe_name: str, cached_path: str | None) -> bool:
    if os.environ.get(env_var):
        return True
    if shutil.which(exe_name) is not None:
        return True
    if cached_path is not None and Path(cached_path).is_file():
        return True
    return False


def _conservation_proof() -> SmtProof:
    a = SymInt.var("a")
    b = SymInt.var("b")
    total = 1_000_000_000
    return (
        SmtProof()
        .var("a", 0, total)
        .var("b", 0, total)
        .init((a == total) & (b == 0))
        .invariant("conservation", (a + b) == total)
        .transition("transfer_ab", a > 0, {"a": a - 1, "b": b + 1})
        .transition("transfer_ba", b > 0, {"a": a + 1, "b": b - 1})
    )


def _buggy_conservation_proof() -> SmtProof:
    a = SymInt.var("a")
    b = SymInt.var("b")
    return (
        SmtProof()
        .var("a", 0, 1_000)
        .var("b", 0, 1_000)
        .init(a.eq(500).and_(b.eq(500)))
        .invariant("conservation", (a + b).eq(1_000))
        .transition("mint_bug", a.gt(0) & b.le(998), {"a": a - 1, "b": b + 2})
    )


class TestSmtBuiltIn(unittest.TestCase):
    def test_namespace_exports(self) -> None:
        self.assertIs(smt.SymInt, SymInt)
        self.assertIs(smt.SymBool, SymBool)
        self.assertIs(smt.SmtProof, SmtProof)
        self.assertIs(smt.SmtReport, SmtReport)
        self.assertIs(smt.SmtConfig, SmtConfig)
        self.assertIs(smt.BuiltIn, BuiltIn)
        self.assertIs(smt.Z3, Z3)
        self.assertIs(smt.Cvc5, Cvc5)
        self.assertEqual(BuiltIn().name, "built-in")
        self.assertEqual(Z3.with_binary("z3").name, "z3")
        self.assertEqual(Cvc5.with_binary("cvc5").name, "cvc5")

    def test_builtin_proves_large_bounded_counter(self) -> None:
        count = SymInt.var("count")
        limit = 1_000_000_000
        report = (
            SmtProof()
            .var("count", 0, limit)
            .init(count == 0)
            .invariant("non_negative", count >= 0)
            .invariant("within_limit", count <= limit)
            .transition("inc", count < limit, {"count": count + 1})
            .transition("dec", count > 0, [("count", count - 1)])
            .verify(BuiltIn())
            .assert_ok()
        )
        self.assertTrue(report.is_proved)
        self.assertFalse(report.is_counterexample)
        self.assertFalse(report.is_vacuous)
        self.assertFalse(report.is_unknown)
        self.assertEqual(report.status, "proved")
        self.assertEqual(report.method, "interval-refinement")
        self.assertIsNone(report.counterexample)
        self.assertGreater(report.obligations_checked, 0)
        self.assertIn("proved", report.format_pretty())
        self.assertIn("PASS", report.format_compact())
        parsed = json.loads(report.format_json())
        self.assertEqual(parsed["status"], "proved")

    def test_builtin_default_and_string_backend(self) -> None:
        x = SymInt.var("x")
        proof = (
            SmtProof()
            .var("x", 0, 100)
            .init(x.eq(0))
            .invariant("bounded", x.ge(0).and_(x.le(100)))
            .transition("step", x.lt(100), {"x": x + 1})
        )
        self.assertTrue(proof.verify().is_proved)
        self.assertTrue(proof.verify("builtin").is_proved)
        self.assertTrue(proof.verify("built-in").is_proved)

    def test_bool_var_and_boolean_operators(self) -> None:
        active = SymBool.var("active")
        count = SymInt.var("count")
        report = (
            SmtProof()
            .bool_var("active")
            .var("count", 0, 10)
            .init((~active) & (count == 0))
            .invariant("inactive_implies_zero", (~active).implies(count == 0))
            .transition("activate", ~active, {"active": True})
            .transition("inc", active & (count < 10), {"count": count + 1})
            .transition("reset", active, {"active": False, "count": 0})
            .verify(BuiltIn())
            .assert_ok()
        )
        self.assertTrue(report.is_proved)

    def test_ite_min_max_and_reverse_arithmetic(self) -> None:
        x = SymInt.var("x")
        step_expr = SymInt.min(1 + x, 10)
        clamped = SymInt.ite(x < 10, step_expr, SymInt.max(0, 10 - (1 * 0)))
        report = (
            SmtProof()
            .var("x", 0, 10)
            .init(x == SymInt.const(0))
            .invariant("in_range", (x >= 0) & (x <= 10))
            .transition_always("clamp_inc", {"x": clamped})
            .verify(BuiltIn())
            .assert_ok()
        )
        self.assertTrue(report.is_proved)

    def test_builtin_refutes_counterexample(self) -> None:
        count = SymInt.var("count")
        report = (
            SmtProof()
            .var("count", 0, 10)
            .init(count == 0)
            .invariant("non_negative", count >= 0)
            .transition("bad_dec", SymBool.const(True), {"count": count - 1})
            .verify(BuiltIn())
        )
        self.assertFalse(report.is_proved)
        self.assertTrue(report.is_counterexample)
        self.assertEqual(report.status, "counterexample")
        self.assertEqual(report.phase, "step:bad_dec")
        self.assertIsNotNone(report.counterexample)
        assert report.counterexample is not None
        self.assertEqual(report.counterexample["count"], 0)
        with self.assertRaises(AssertionError):
            report.assert_ok()

    def test_vacuous_init_detected(self) -> None:
        x = SymInt.var("x")
        report = (
            SmtProof()
            .var("x", 0, 10)
            .init((x == 1) & (x == 2))
            .invariant("always_ok", x >= 0)
            .verify(BuiltIn())
        )
        self.assertTrue(report.is_vacuous)
        self.assertEqual(report.status, "vacuous")
        self.assertIsNotNone(report.reason)
        with self.assertRaises(AssertionError):
            report.assert_ok()

    def test_relational_invariant_unknown_under_builtin(self) -> None:
        report = _conservation_proof().verify(BuiltIn())
        self.assertTrue(report.is_unknown)
        self.assertEqual(report.status, "unknown")
        self.assertIsNotNone(report.reason)

    def test_smtlib2_emission_and_bounds(self) -> None:
        proof = _conservation_proof()
        base_script = proof.to_smtlib2_base()
        step_script = proof.to_smtlib2_step(0)
        self.assertIn("(check-sat)", base_script)
        self.assertIn("(check-sat)", step_script)
        with self.assertRaises(IndexError):
            proof.to_smtlib2_step(99)
        with self.assertRaises(IndexError):
            proof.to_smtlib2_step(-1)

    def test_config_and_validation_errors(self) -> None:
        cfg = SmtConfig(timeout_ms=2_000, heuristic_probes=64, rng_seed=42)
        self.assertEqual(cfg.timeout_ms, 2_000)
        x = SymInt.var("x")
        proof = SmtProof().var("x", 0, 10).init(x == 0).invariant("ok", x >= 0)
        self.assertTrue(proof.verify(BuiltIn(), config=cfg, timeout_ms=1_500).is_proved)

        with self.assertRaises(TypeError):
            bool(x == 0)
        with self.assertRaises(TypeError):
            bool(x)
        with self.assertRaises(TypeError):
            SymInt.const(True)
        with self.assertRaises(ValueError):
            proof.verify("bogus")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            proof.verify(123)  # type: ignore[arg-type]

    def test_non_dict_mapping_updates_and_symbolic_equality(self) -> None:
        x = SymInt.var("x")
        active = SymBool.var("active")
        proxy = MappingProxyType({"x": x + 1, "active": True})
        report = (
            SmtProof()
            .var("x", 0, 10)
            .bool_var("active")
            .init((x == 0) & (active == False))
            .invariant("ok", (x >= 0) & (x <= 10))
            .transition("step", (active != True) & (x < 10), proxy)
            .verify(BuiltIn())
            .assert_ok()
        )
        self.assertTrue(report.is_proved)

        with self.assertRaises(TypeError):
            _ = x == True  # type: ignore[operator]
        with self.assertRaises(TypeError):
            _ = x != "foo"  # type: ignore[operator]
        with self.assertRaises(TypeError):
            _ = active == 1  # type: ignore[operator]

    def test_deep_expression_repr_and_smtlib2_depth_guard(self) -> None:
        expr = SymInt.var("x")
        for _ in range(300):
            expr = expr + 1
        self.assertIn("deep expression", repr(expr))
        deep_bool = expr == 0
        self.assertIn("deep expression", repr(deep_bool))
        proof = (
            SmtProof()
            .var("x", 0, 10)
            .init(SymInt.var("x") == 0)
            .invariant("deep", deep_bool)
            .transition("t", SymBool.const(True), {"x": expr})
        )
        with self.assertRaises(ValueError):
            proof.to_smtlib2_base()
        with self.assertRaises(ValueError):
            proof.to_smtlib2_step(0)


class TestSmtExternalBackends(unittest.TestCase):
    def test_z3_proves_conservation_and_refutes_bug(self) -> None:
        require = os.environ.get("SPECTRE_REQUIRE_Z3") == "1"
        if require:
            backend = Z3.ensure_installed()
        elif _has_local_solver("SPECTRE_Z3_BIN", "z3", Z3.cached_binary_path()):
            backend = Z3()
        else:
            self.skipTest("Z3 not installed locally (set SPECTRE_REQUIRE_Z3=1 to auto-install)")

        proved = _conservation_proof().verify(backend).assert_ok()
        self.assertTrue(proved.is_proved)
        self.assertEqual(proved.method, "z3")

        refuted = _buggy_conservation_proof().verify(backend)
        self.assertTrue(refuted.is_counterexample)
        self.assertEqual(refuted.phase, "step:mint_bug")
        self.assertEqual(refuted.invariant, "conservation")
        assert refuted.counterexample is not None
        self.assertEqual(refuted.counterexample["a"] + refuted.counterexample["b"], 1_000)

    def test_cvc5_proves_conservation_and_refutes_bug(self) -> None:
        require = os.environ.get("SPECTRE_REQUIRE_CVC5") == "1"
        if require:
            backend = Cvc5.ensure_installed()
        elif _has_local_solver("SPECTRE_CVC5_BIN", "cvc5", Cvc5.cached_binary_path()):
            backend = Cvc5()
        else:
            self.skipTest("cvc5 not installed locally (set SPECTRE_REQUIRE_CVC5=1 to auto-install)")

        proved = _conservation_proof().verify(backend).assert_ok()
        self.assertTrue(proved.is_proved)
        self.assertEqual(proved.method, "cvc5")

        refuted = _buggy_conservation_proof().verify(backend)
        self.assertTrue(refuted.is_counterexample)
        self.assertTrue(refuted.is_inductive_step)
        self.assertIn("inductive step failed", refuted.format_pretty())
        self.assertEqual(refuted.phase, "step:mint_bug")
        self.assertEqual(refuted.invariant, "conservation")
        assert refuted.counterexample is not None
        self.assertEqual(refuted.counterexample["a"] + refuted.counterexample["b"], 1_000)

    def test_div_mod_and_transition_params_z3_and_cvc5(self) -> None:
        sender = SymInt.var("sender")
        recipient = SymInt.var("recipient")
        treasury = SymInt.var("treasury")
        amt = SymInt.var("amt")
        fee = (amt * 30) // 10_000
        net = amt - fee

        proof = (
            SmtProof()
            .var("sender", 0, 1_000_000)
            .var("recipient", 0, 1_000_000)
            .var("treasury", 0, 1_000_000)
            .init((sender == 1_000_000) & (recipient == 0) & (treasury == 0))
            .invariant("conserved", (sender + recipient + treasury) == 1_000_000)
            .transition(
                "pay_with_fee",
                sender >= amt,
                {
                    "sender": sender - amt,
                    "recipient": recipient + net,
                    "treasury": treasury + fee,
                },
                params={"amt": (1, 1_000_000)},
            )
        )

        # Base query does not declare transition parameter `amt`, step query does.
        self.assertNotIn("|amt|", proof.to_smtlib2_base())
        self.assertIn("(declare-const |amt| Int)", proof.to_smtlib2_step(0))
        self.assertIn("(div ", proof.to_smtlib2_step(0))

        # Modulo bucket proof with BuiltIn using both `%` and `.mod()` / `.div()`.
        bucket = SymInt.var("bucket")
        bucket_proof = (
            SmtProof()
            .var("bucket", 0, 7)
            .init(bucket == 0)
            .invariant("in_range", (bucket >= 0) & (bucket < 8))
            .invariant("div_zero", (bucket.div(8) == 0) & (bucket.mod(8) < 8))
            .transition(
                "advance",
                SymBool.const(True),
                {"bucket": (bucket + 3) % 8},
            )
        )
        bucket_proof.verify(BuiltIn()).assert_ok()

        # Verify with Z3 & cvc5 if available.
        for env_var, bin_name, cls in [
            ("SPECTRE_Z3_BIN", "z3", Z3),
            ("SPECTRE_CVC5_BIN", "cvc5", Cvc5),
        ]:
            if _has_local_solver(env_var, bin_name, cls.cached_binary_path()):
                rep = proof.verify(cls()).assert_ok()
                self.assertFalse(rep.is_inductive_step)

    def test_assume_constrains_init_and_steps_and_reports_vacuous(self) -> None:
        x = SymInt.var("x")
        step = SymInt.var("step")

        without_assume = (
            SmtProof()
            .var("x", 0, 10)
            .var("step", 0, 100)
            .init(x == 0)
            .invariant("x_in_range", (x >= 0) & (x <= 10))
            .transition("bump", x <= 8, {"x": x + step})
        )
        self.assertTrue(without_assume.verify(BuiltIn()).is_counterexample)

        with_assume = (
            SmtProof()
            .var("x", 0, 10)
            .var("step", 0, 100)
            .init(x == 0)
            .assume("step_small", (step >= 0) & (step <= 2))
            .invariant("x_in_range", (x >= 0) & (x <= 10))
            .transition("bump", x <= 8, {"x": x + step})
            .transition("reset", x > 0, {"x": 0})
        )
        rep = with_assume.verify(BuiltIn()).assert_ok()
        self.assertEqual(rep.assumptions, ["step_small"])
        self.assertIn("Assumptions: step_small", rep.format_pretty())
        self.assertIn('"assumptions":["step_small"]', rep.format_json())

        vacuous_rep = (
            SmtProof()
            .var("x", 0, 10)
            .init(x == 5)
            .assume("contradicts_init", x > 7)
            .invariant("non_neg", x >= 0)
            .verify(BuiltIn())
        )
        self.assertTrue(vacuous_rep.is_vacuous)
        self.assertEqual(vacuous_rep.assumptions, ["contradicts_init"])
        self.assertIn("Assumptions: contradicts_init", vacuous_rep.format_pretty())

    def test_for_machine_order_actor_bfs_and_smt(self) -> None:
        import enum
        from spectre import Machine

        class OrderPhase(enum.Enum):
            OPEN = "open"
            FILLED = "filled"
            CANCELLED = "cancelled"

        cap = 1_000_000

        def order_transition(s: dict[str, object], ev: tuple[str, object]):
            kind, qty = ev
            if kind == "fill":
                assert isinstance(qty, smt.U64)
                can_fill = (
                    s["phase"].is_variant(OrderPhase.OPEN)  # type: ignore[union-attr]
                    & (qty > 0)
                    & (s["filled"] + qty <= s["target"])  # type: ignore[operator]
                )
                done = (s["filled"] + qty).eq(s["target"])  # type: ignore[operator]
                return smt.run(
                    smt.when_with(
                        can_fill & done,
                        {
                            **s,
                            "phase": smt.Enum(OrderPhase.FILLED),
                            "filled": s["filled"] + qty,  # type: ignore[operator]
                        },
                        ["order_filled"],
                    ).or_else(
                        smt.when_with(
                            can_fill & (~done),
                            {
                                **s,
                                "filled": s["filled"] + qty,  # type: ignore[operator]
                            },
                            ["partial_fill"],
                        )
                    )
                )
            if kind == "cancel":
                return smt.run(
                    smt.when_with(
                        s["phase"].is_variant(OrderPhase.OPEN),  # type: ignore[union-attr]
                        {**s, "phase": smt.Enum(OrderPhase.CANCELLED)},
                        ["order_cancelled"],
                    )
                )
            return smt.run(smt.Step.reject())

        init_state = {
            "phase": smt.Enum(OrderPhase.OPEN),
            "target": smt.U64(10),
            "filled": smt.U64(0),
            "order_id": "ord-42",  # opaque non-SMT metadata
        }

        machine = (
            Machine(
                init=init_state,
                transition=order_transition,
                events=[("fill", smt.U64(4)), ("fill", smt.U64(6)), ("cancel", None)],
                phase=lambda s: s["phase"].get(),  # type: ignore[union-attr]
                terminal=lambda s: s["phase"].get() != OrderPhase.OPEN,  # type: ignore[union-attr]
            )
            .invariant("filled_le_target", lambda s: bool(s["filled"] <= s["target"]))  # type: ignore[operator]
        )

        # 1. Run concretely via Actor
        actor = machine.actor()
        out1 = actor.step(("fill", smt.U64(4)))
        self.assertTrue(out1.accepted)
        self.assertEqual(out1.effects, ["partial_fill"])
        self.assertEqual(out1.state["filled"].get(), 4)  # type: ignore[union-attr]
        out2 = actor.step(("fill", smt.U64(6)))
        self.assertTrue(out2.accepted)
        self.assertEqual(out2.effects, ["order_filled"])
        self.assertEqual(out2.state["phase"].get(), OrderPhase.FILLED)  # type: ignore[union-attr]
        self.assertTrue(actor.is_terminal)

        # 2. Verify concretely via BFS Proof
        bfs_rep = machine.verify(max_states=1_000).assert_ok()
        self.assertTrue(bfs_rep.exhaustive)
        self.assertGreaterEqual(bfs_rep.states_explored, 3)

        # 3. Verify symbolically via SmtProof.for_machine (same transition!)
        smt_builder = (
            SmtProof.for_machine(
                machine,
                events=[
                    ("fill", ("fill", smt.U64)),
                    ("cancel", ("cancel", None)),
                ],
            )
            .assume("target_bounded", lambda s: s["target"] <= cap)
            .invariant("filled_le_target", lambda s: s["filled"] <= s["target"])
            .invariant(
                "filled_phase_complete",
                lambda s: s["phase"].is_variant(OrderPhase.FILLED).implies(
                    s["filled"].eq(s["target"])
                ),
            )
        )
        self.assertIn("(check-sat)", smt_builder.to_smtlib2_base())
        self.assertIn("(check-sat)", smt_builder.to_smtlib2_step(0))

        # Check with Z3 or cvc5 if available, and also verify simpler non-relational proof with BuiltIn.
        for env_var, bin_name, cls in [
            ("SPECTRE_Z3_BIN", "z3", Z3),
            ("SPECTRE_CVC5_BIN", "cvc5", Cvc5),
        ]:
            if _has_local_solver(env_var, bin_name, cls.cached_binary_path()):
                smt_builder.verify(cls()).assert_ok()

        # Non-relational bounded counter via SmtProof.for_machine proves under BuiltIn!
        def counter_tx(s: dict[str, smt.U64], ev: str):
            if ev == "inc":
                return smt.run(smt.when(s["n"] < 1_000_000, {"n": s["n"] + 1}))
            return smt.run(smt.when(s["n"] > 0, {"n": s["n"] - 1}))

        counter_m = Machine(
            init={"n": smt.U64(0)},
            transition=counter_tx,
            events=["inc", "dec"],
        )
        counter_rep = (
            SmtProof.for_machine(counter_m, events={"inc": "inc", "dec": "dec"})
            .invariant("bounded", lambda s: s["n"] <= 1_000_000)
            .verify(BuiltIn())
            .assert_ok()
        )
        self.assertTrue(counter_rep.is_proved)

    def test_for_machine_opaque_sentinel_rejects_non_smt_field_access(self) -> None:
        from dataclasses import dataclass
        from spectre import Machine

        # 1. Dict state: accessing opaque non-SMT field raises TypeError immediately
        def leaky_dict_tx(s: dict[str, object], _ev: str):
            _ = s["secret_tag"]  # non-SMT string field!
            return smt.run(smt.when(True, {**s, "n": s["n"] + 1}))  # type: ignore[operator]

        m_dict = Machine(
            init={"n": smt.U64(0), "secret_tag": "abc"},
            transition=leaky_dict_tx,
            events=["step"],
        )
        with self.assertRaises(TypeError) as ctx:
            SmtProof.for_machine(m_dict, events={"step": "step"})
        self.assertIn("Non-SMT field 'secret_tag'", str(ctx.exception))

        # 2. Dataclass state: dataclasses.replace works, while reading opaque attribute raises TypeError
        @dataclass
        class LeakyState:
            n: smt.U64
            label: str

        def leaky_dc_tx(s: LeakyState, _ev: str):
            if s.label == "init":
                return smt.run(smt.when(True, LeakyState(n=s.n + 1, label="ok")))
            return smt.run(smt.Step.reject())

        m_dc = Machine(
            init=LeakyState(n=smt.U64(0), label="init"),
            transition=leaky_dc_tx,
            events=["step"],
        )
        with self.assertRaises(TypeError) as ctx2:
            SmtProof.for_machine(m_dc, events={"step": "step"})
        self.assertIn("Non-SMT field 'label'", str(ctx2.exception))

        from dataclasses import replace

        def clean_dc_tx(s: LeakyState, _ev: str):
            return smt.run(smt.when(s.n < 10, replace(s, n=s.n + 1)))

        m_clean_dc = Machine(
            init=LeakyState(n=smt.U64(0), label="init"),
            transition=clean_dc_tx,
            events=["step"],
        )
        SmtProof.for_machine(m_clean_dc, events={"step": "step"}).invariant(
            "bounded", lambda s: s.n <= 10
        ).verify(BuiltIn()).assert_ok()

    def test_for_machine_catches_u64_overflow(self) -> None:
        from spectre import Machine

        # Unguarded increment on U64 overflows at u64::MAX (2^64 - 1) -> implicit bounds:n violation
        def buggy_inc(s: dict[str, smt.U64], _ev: str):
            return smt.run(smt.when(True, {"n": s["n"] + 1}))

        m = Machine(init={"n": smt.U64(0)}, transition=buggy_inc, events=["inc"])
        rep = (
            SmtProof.for_machine(m, events={"inc": "inc"})
            .invariant("non_neg", lambda s: s["n"] >= 0)
            .verify(BuiltIn())
        )
        self.assertTrue(rep.is_counterexample)
        self.assertEqual(rep.phase, "step:inc")
        self.assertEqual(rep.invariant, "bounds:n")
        assert rep.counterexample is not None
        self.assertEqual(rep.counterexample["n"], (1 << 64) - 1)

        # Concrete U64 overflow also raises OverflowError on .get()
        overflowed = smt.U64((1 << 64) - 1) + 1
        with self.assertRaises(OverflowError):
            overflowed.get()


if __name__ == "__main__":
    unittest.main()
