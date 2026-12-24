"""Tests for Spectre's Python SMT inductive prover (`SmtProof.for_machine` + `smt.*`)."""

from __future__ import annotations

import enum
import json
import os
import shutil
import unittest
from dataclasses import dataclass, replace
from pathlib import Path

import spectre
from spectre import (
    BuiltIn,
    Cvc5,
    Machine,
    SmtConfig,
    SmtProof,
    SmtProofBuilder,
    SmtReport,
    Z3,
    smt,
)


def _has_local_solver(env_var: str, bin_name: str, cached_path: str | None) -> bool:
    override = os.environ.get(env_var)
    if override and Path(override).is_file():
        return True
    if shutil.which(bin_name) is not None:
        return True
    return cached_path is not None and Path(cached_path).is_file()


def _make_counter_machine(cap: int = 1_000_000_000, *, off_by_one: bool = False) -> Machine:
    def tx(s: dict[str, smt.U64], ev: str):
        if ev == "inc":
            guard = s["count"] <= cap if off_by_one else s["count"] < cap
            return smt.run(smt.when(guard, {"count": s["count"] + 1}))
        if ev == "dec":
            return smt.run(smt.when(s["count"] > 0, {"count": s["count"] - 1}))
        return smt.run(smt.Step.reject())

    return Machine(init={"count": smt.U64(0)}, transition=tx, events=["inc", "dec"])


def _make_ledger_machine(total: int = 1_000_000, *, buggy: bool = False) -> Machine:
    def tx(s: dict[str, smt.U64], ev: tuple[str, smt.U64]):
        kind, amt = ev
        if kind == "reserve":
            if buggy:
                return smt.run(
                    smt.when(
                        (amt > 0) & (s["available"] >= amt) & (s["reserved"] + amt + 1 <= total),
                        {"available": s["available"] - amt, "reserved": s["reserved"] + amt + 1},
                    )
                )
            return smt.run(
                smt.when(
                    (amt > 0) & (s["available"] >= amt) & (s["reserved"] + amt <= total),
                    {"available": s["available"] - amt, "reserved": s["reserved"] + amt},
                )
            )
        if kind == "release":
            return smt.run(
                smt.when(
                    (amt > 0) & (s["reserved"] >= amt) & (s["available"] + amt <= total),
                    {"available": s["available"] + amt, "reserved": s["reserved"] - amt},
                )
            )
        return smt.run(smt.Step.reject())

    return Machine(
        init={"available": smt.U64(total), "reserved": smt.U64(0)},
        transition=tx,
        events=[("reserve", smt.U64(1)), ("release", smt.U64(1))],
    )


class TestSmtForMachine(unittest.TestCase):
    def test_namespace_exports_and_single_entrypoint(self) -> None:
        self.assertIs(smt.SmtProof, SmtProof)
        self.assertIs(smt.SmtProofBuilder, SmtProofBuilder)
        self.assertIs(smt.SmtReport, SmtReport)
        self.assertIs(smt.SmtConfig, SmtConfig)
        self.assertIs(smt.BuiltIn, BuiltIn)
        self.assertIs(smt.Z3, Z3)
        self.assertIs(smt.Cvc5, Cvc5)
        self.assertFalse(hasattr(spectre, "SymInt"))
        self.assertFalse(hasattr(spectre, "SymBool"))
        self.assertFalse(hasattr(smt, "SymInt"))
        self.assertFalse(hasattr(smt, "SymBool"))
        with self.assertRaises(TypeError):
            SmtProof()  # type: ignore[call-arg]

    def test_builtin_proves_large_bounded_counter(self) -> None:
        m = _make_counter_machine(1_000_000_000)
        report = (
            SmtProof.for_machine(m, events={"inc": "inc", "dec": "dec"})
            .invariant("within_cap", lambda s: s["count"] <= 1_000_000_000)
            .verify(BuiltIn())
            .assert_ok()
        )
        self.assertTrue(report.is_proved)
        self.assertEqual(report.status, "proved")
        self.assertGreaterEqual(report.obligations_checked, 2)
        self.assertIn("proved", report.format_pretty().lower())
        self.assertIn("PASS [smt]", report.format_compact())
        parsed = json.loads(report.format_json())
        self.assertEqual(parsed["status"], "proved")

    def test_builtin_default_and_string_backend(self) -> None:
        m = _make_counter_machine(100)
        builder = SmtProof.for_machine(m, events={"inc": "inc", "dec": "dec"}).invariant(
            "cap", lambda s: s["count"] <= 100
        )
        self.assertTrue(builder.verify().is_proved)
        self.assertTrue(builder.verify("builtin").is_proved)
        self.assertTrue(builder.verify(BuiltIn(), config=SmtConfig(timeout_ms=2_000)).is_proved)

    def test_builtin_refutes_counterexample_and_assert_ok_raises(self) -> None:
        m = _make_counter_machine(1_000_000_000, off_by_one=True)
        report = (
            SmtProof.for_machine(m, events={"inc": "inc", "dec": "dec"})
            .invariant("within_cap", lambda s: s["count"] <= 1_000_000_000)
            .verify(BuiltIn())
        )
        self.assertTrue(report.is_counterexample)
        self.assertTrue(report.is_inductive_step)
        self.assertEqual(report.phase, "step:inc")
        self.assertEqual(report.invariant, "within_cap")
        assert report.counterexample is not None
        self.assertEqual(report.counterexample["count"], 1_000_000_000)
        with self.assertRaises(AssertionError):
            report.assert_ok()

    def test_bool_field_and_ite(self) -> None:
        def tx(s: dict[str, object], ev: str):
            if ev == "activate":
                return smt.run(
                    smt.when(~s["active"], {**s, "active": smt.Bool(True)})  # type: ignore[operator]
                )
            if ev == "bump":
                nxt = smt.U64.ite(s["active"], s["count"] + 1, s["count"])  # type: ignore[arg-type, operator]
                return smt.run(smt.when(s["count"] < 10, {**s, "count": nxt}))  # type: ignore[operator]
            return smt.run(smt.Step.reject())

        m = Machine(
            init={"active": smt.Bool(False), "count": smt.U64(0)},
            transition=tx,
            events=["activate", "bump"],
        )
        rep = (
            SmtProof.for_machine(m, events={"activate": "activate", "bump": "bump"})
            .invariant("bounded", lambda s: s["count"] <= 10)
            .verify(BuiltIn())
            .assert_ok()
        )
        self.assertTrue(rep.is_proved)

    def test_assume_constrains_and_detects_vacuous(self) -> None:
        m = _make_counter_machine(1_000)
        proved = (
            SmtProof.for_machine(m, events={"inc": "inc", "dec": "dec"})
            .assume("cap_hint", lambda s: s["count"] <= 1_000)
            .invariant("within_cap", lambda s: s["count"] <= 1_000)
            .verify(BuiltIn())
            .assert_ok()
        )
        self.assertEqual(proved.assumptions, ["cap_hint"])

        vacuous = (
            SmtProof.for_machine(m, events={"inc": "inc", "dec": "dec"})
            .assume("impossible", lambda s: s["count"] > 5)
            .invariant("within_cap", lambda s: s["count"] <= 1_000)
            .verify(BuiltIn())
        )
        self.assertTrue(vacuous.is_vacuous)
        with self.assertRaises(AssertionError):
            vacuous.assert_ok()

    def test_relational_invariant_builtin_unknown_and_z3_cvc5_proved_refuted(self) -> None:
        good = _make_ledger_machine(1_000_000, buggy=False)
        bad = _make_ledger_machine(1_000_000, buggy=True)
        events = [("reserve", ("reserve", smt.U64)), ("release", ("release", smt.U64))]

        good_builder = SmtProof.for_machine(good, events=events).invariant(
            "conservation", lambda s: (s["available"] + s["reserved"]).eq(1_000_000)
        )
        bad_builder = SmtProof.for_machine(bad, events=events).invariant(
            "conservation", lambda s: (s["available"] + s["reserved"]).eq(1_000_000)
        )

        self.assertTrue(good_builder.verify(BuiltIn()).is_unknown)
        self.assertIn("(check-sat)", good_builder.to_smtlib2_base())
        self.assertIn("(check-sat)", good_builder.to_smtlib2_step(0))

        for env_var, bin_name, cls in [
            ("SPECTRE_Z3_BIN", "z3", Z3),
            ("SPECTRE_CVC5_BIN", "cvc5", Cvc5),
        ]:
            if _has_local_solver(env_var, bin_name, cls.cached_binary_path()):
                self.assertTrue(good_builder.verify(cls()).assert_ok().is_proved)
                self.assertTrue(bad_builder.verify(cls()).is_counterexample)

    def test_div_mod_and_transition_params_z3_and_cvc5(self) -> None:
        def tx(s: dict[str, smt.U64], ev: tuple[str, smt.U64]):
            _, amt = ev
            nxt_credits = s["credits"] + amt
            return smt.run(
                smt.when(
                    (amt > 0) & (amt <= 1_000) & (s["credits"] <= 1_000_000),
                    {"credits": nxt_credits, "buckets": nxt_credits // 10},
                )
            )

        m = Machine(
            init={"credits": smt.U64(0), "buckets": smt.U64(0)},
            transition=tx,
            events=[("add", smt.U64(10))],
        )
        builder = (
            SmtProof.for_machine(m, events=[("add", ("add", smt.U64))])
            .invariant("buckets_exact", lambda s: s["buckets"].eq(s["credits"] // 10))
            .invariant("mod_bounded", lambda s: (s["credits"] % 10) < 10)
        )
        step_smt = builder.to_smtlib2_step(0)
        self.assertIn("div", step_smt)
        self.assertIn("mod", step_smt)

        for env_var, bin_name, cls in [
            ("SPECTRE_Z3_BIN", "z3", Z3),
            ("SPECTRE_CVC5_BIN", "cvc5", Cvc5),
        ]:
            if _has_local_solver(env_var, bin_name, cls.cached_binary_path()):
                self.assertTrue(builder.verify(cls()).assert_ok().is_proved)

    def test_for_machine_order_actor_bfs_and_smt(self) -> None:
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
            "order_id": "ord-42",
        }

        machine = Machine(
            init=init_state,
            transition=order_transition,
            events=[("fill", smt.U64(4)), ("fill", smt.U64(6)), ("cancel", None)],
            phase=lambda s: s["phase"].get(),  # type: ignore[union-attr]
            terminal=lambda s: s["phase"].get() != OrderPhase.OPEN,  # type: ignore[union-attr]
        ).invariant("filled_le_target", lambda s: bool(s["filled"] <= s["target"]))  # type: ignore[operator]

        actor = machine.actor()
        out1 = actor.step(("fill", smt.U64(4)))
        self.assertTrue(out1.accepted)
        self.assertEqual(out1.effects, ["partial_fill"])
        self.assertEqual(out1.state["filled"].get(), 4)  # type: ignore[union-attr]
        out2 = actor.step(("fill", smt.U64(6)))
        self.assertTrue(out2.accepted)
        self.assertEqual(out2.effects, ["order_filled"])
        self.assertTrue(actor.is_terminal)

        bfs_rep = machine.verify(max_states=1_000).assert_ok()
        self.assertTrue(bfs_rep.exhaustive)

        smt_builder = (
            SmtProof.for_machine(
                machine,
                events=[("fill", ("fill", smt.U64)), ("cancel", ("cancel", None))],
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
        for env_var, bin_name, cls in [
            ("SPECTRE_Z3_BIN", "z3", Z3),
            ("SPECTRE_CVC5_BIN", "cvc5", Cvc5),
        ]:
            if _has_local_solver(env_var, bin_name, cls.cached_binary_path()):
                smt_builder.verify(cls()).assert_ok()

    def test_for_machine_opaque_sentinel_rejects_non_smt_field_access(self) -> None:
        def leaky_dict_tx(s: dict[str, object], _ev: str):
            _ = s["secret_tag"]
            return smt.run(smt.when(True, {**s, "n": s["n"] + 1}))  # type: ignore[operator]

        m_dict = Machine(
            init={"n": smt.U64(0), "secret_tag": "abc"},
            transition=leaky_dict_tx,
            events=["step"],
        )
        with self.assertRaises(TypeError) as ctx:
            SmtProof.for_machine(m_dict, events={"step": "step"})
        self.assertIn("Non-SMT field 'secret_tag'", str(ctx.exception))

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

        overflowed = smt.U64((1 << 64) - 1) + 1
        with self.assertRaises(OverflowError):
            overflowed.get()


if __name__ == "__main__":
    unittest.main()
