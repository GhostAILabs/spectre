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


if __name__ == "__main__":
    unittest.main()
