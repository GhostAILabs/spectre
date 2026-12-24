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

    def test_check_conformance_passes_and_catches_bugs(self) -> None:
        from spectre import ConformanceReport, Machine

        balance = SymInt.var("balance")
        fees = SymInt.var("fees")
        active = SymBool.var("active")
        amt = SymInt.var("amt")

        proof = (
            SmtProof()
            .var("balance", 0, 10)
            .var("fees", 0, 10)
            .bool_var("active")
            .init((balance == 0) & (fees == 0) & (~active))
            .assume("fees_non_neg", fees >= 0)
            .invariant("balance_non_neg", balance >= 0)
            .transition("activate", ~active, {"active": True})
            .transition(
                "deposit",
                active & (balance <= 5),
                {"balance": balance + amt},
                params={"amt": (1, 5)},
            )
            .transition(
                "withdraw",
                active & (balance >= 6) & (fees <= 9),
                {"balance": balance - amt - 1, "fees": fees + 1},
                params={"amt": (1, 5)},
            )
        )
        proof.verify(BuiltIn()).assert_ok()

        def good_tx(s: dict[str, int | bool], ev: tuple[str, int], fee: int):
            kind, a = ev
            if kind == "activate" and not s["active"]:
                return ({**s, "active": True}, [])
            if kind == "deposit" and s["active"] and 1 <= a <= 5 and int(s["balance"]) <= 5:
                return ({**s, "balance": int(s["balance"]) + a}, [])
            if (
                kind == "withdraw"
                and s["active"]
                and 1 <= a <= 5
                and int(s["balance"]) >= 6
                and int(s["fees"]) <= 9
            ):
                return (
                    {**s, "balance": int(s["balance"]) - a - fee, "fees": int(s["fees"]) + fee},
                    [],
                )
            return None

        events = [("activate", 0), ("deposit", 3), ("deposit", 5), ("withdraw", 2), ("noop", 0)]
        init_state = {"balance": 0, "fees": 0, "active": False}

        def extract(s: dict[str, int | bool]) -> dict[str, int]:
            return {
                "balance": int(s["balance"]),
                "fees": int(s["fees"]),
                "active": 1 if s["active"] else 0,
            }

        def map_event(ev: tuple[str, int]):
            kind, a = ev
            if kind == "activate":
                return ("activate", {})
            if kind in ("deposit", "withdraw"):
                return (kind, {"amt": a})
            return None

        # 1. Passing conformance proof
        good_machine = Machine(init=init_state, transition=good_tx, events=events, ctx=1)
        rep = proof.check_conformance(
            good_machine, extract=extract, map_event=map_event, max_states=1_000
        )
        self.assertIsInstance(rep, ConformanceReport)
        rep.assert_ok()
        self.assertTrue(rep.ok)
        self.assertTrue(rep.exhaustive)
        self.assertGreater(rep.states_checked, 1)
        self.assertGreater(rep.transitions_checked, 0)
        self.assertIsNone(rep.mismatch)
        self.assertIn("ok[smt-conformance]", rep.format_pretty())

        # 2. Concrete off-by-1 fee bug caught
        fee_bug_machine = Machine(init=init_state, transition=good_tx, events=events, ctx=2)
        fee_rep = proof.check_conformance(fee_bug_machine, extract=extract, map_event=map_event)
        self.assertFalse(fee_rep.ok)
        self.assertIsNotNone(fee_rep.mismatch)
        assert fee_rep.mismatch is not None
        self.assertEqual(fee_rep.mismatch.transition, "withdraw")
        self.assertIn("expected SMT value", fee_rep.mismatch.reason)

        # 3. Frame condition bug caught
        def frame_bug_tx(s: dict[str, int | bool], ev: tuple[str, int]):
            kind, a = ev
            if kind == "activate" and not s["active"]:
                return ({**s, "active": True}, [])
            if kind == "deposit" and s["active"] and int(s["balance"]) + a <= 10:
                return ({**s, "balance": int(s["balance"]) + a, "fees": int(s["fees"]) + 1}, [])
            return None

        frame_machine = Machine(init=init_state, transition=frame_bug_tx, events=events)
        frame_rep = proof.check_conformance(frame_machine, extract=extract, map_event=map_event)
        self.assertFalse(frame_rep.ok)
        assert frame_rep.mismatch is not None
        self.assertEqual(frame_rep.mismatch.transition, "deposit")
        self.assertIn("frame condition violated", frame_rep.mismatch.reason)

        # 4. Concrete-accepts-when-SMT-guard-false bug caught
        def guard_bug_tx(s: dict[str, int | bool], ev: tuple[str, int]):
            kind, a = ev
            if kind == "deposit" and int(s["balance"]) + a <= 10:
                return ({**s, "balance": int(s["balance"]) + a}, [])
            return None

        guard_machine = Machine(init=init_state, transition=guard_bug_tx, events=events)
        guard_rep = proof.check_conformance(guard_machine, extract=extract, map_event=map_event)
        self.assertFalse(guard_rep.ok)
        assert guard_rep.mismatch is not None
        self.assertEqual(guard_rep.mismatch.transition, "deposit")
        self.assertIn("SMT guard is false", guard_rep.mismatch.reason)

        # 5. Vacuous 0-transition conformance fails both assert_ok() and assert_ok_bounded()
        vacuous_machine = Machine(init=init_state, transition=good_tx, events=[("noop", 0)], ctx=1)
        vacuous_rep = proof.check_conformance(
            vacuous_machine, extract=extract, map_event=map_event
        )
        self.assertTrue(vacuous_rep.ok)
        self.assertEqual(vacuous_rep.transitions_checked, 0)
        with self.assertRaises(AssertionError):
            vacuous_rep.assert_ok()
        with self.assertRaises(AssertionError):
            vacuous_rep.assert_ok_bounded()

        # 6. Truncated (!exhaustive) conformance fails assert_ok() but passes assert_ok_bounded()
        truncated_rep = proof.check_conformance(
            good_machine, extract=extract, map_event=map_event, max_states=2
        )
        self.assertTrue(truncated_rep.ok)
        self.assertFalse(truncated_rep.exhaustive)
        self.assertGreater(truncated_rep.transitions_checked, 0)
        with self.assertRaises(AssertionError):
            truncated_rep.assert_ok()
        truncated_rep.assert_ok_bounded()

        # assert_ok_bounded() still fails on mismatch
        with self.assertRaises(AssertionError):
            fee_rep.assert_ok_bounded()


if __name__ == "__main__":
    unittest.main()
