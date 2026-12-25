"""Shared cross-language conformance spec runner (Python).

Loads `conformance/spec.json` and verifies every test vector against the Python
binding (`Machine` BFS + `assume` + `assert_ok`, `System` + `Network`, and
`SmtProof.for_machine` with `BuiltIn`), guaranteeing identical results with Rust
and TypeScript.
"""

from __future__ import annotations

import json
import pathlib
import unittest
from typing import Any

import spectre
from spectre import BuiltIn, Machine, Network, SmtProof, System, smt

SPEC_PATH = pathlib.Path(__file__).resolve().parents[3] / "conformance" / "spec.json"
UNSUPPORTED_PATH = (
    pathlib.Path(__file__).resolve().parents[3] / "conformance" / "unsupported.json"
)


def _load_spec_and_unsupported() -> tuple[dict[str, Any], dict[str, str]]:
    spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
    unsupported_all = json.loads(UNSUPPORTED_PATH.read_text(encoding="utf-8"))
    unsupported_py: dict[str, str] = unsupported_all["python"]
    declared = set(spec["capabilities"].keys())
    unknown = set(unsupported_py.keys()) - declared
    assert not unknown, f"unsupported.json[python] has unknown capabilities: {sorted(unknown)}"
    return spec, unsupported_py


def _build_model(case: dict[str, Any]) -> Machine:
    m = case["machine"]
    limit: int = m["limit"]
    allow_stuck: bool = m["allow_stuck"]
    allow_ping: bool = m["allow_ping"]
    allow_reject: bool = m["allow_reject"]
    allow_corrupt_terminal: bool = m["allow_corrupt_terminal"]
    allow_jump_bad: bool = m["allow_jump_bad"]

    def transition(state: dict[str, Any], event: str) -> tuple[dict[str, Any], list[str]] | None:
        phase = state["phase"]
        count = state["count"]

        if event == "noop_reject":
            return None
        if event == "reopen":
            if phase == "done" and allow_corrupt_terminal:
                return {"phase": "running", "count": count}, []
            return None
        if event == "inc":
            if phase in ("init", "running"):
                return {"phase": "running", "count": min(count + 1, limit)}, []
            return None
        if event == "finish":
            if phase in ("init", "running"):
                return {"phase": "done", "count": count}, []
            return None
        if event == "ping":
            if phase == "running" and allow_ping:
                return state, ["ping"]
            return None
        if event == "stall":
            if phase == "running" and allow_stuck and count == 1:
                return {"phase": "stuck", "count": count}, []
            return None
        if event == "jump_bad":
            if phase in ("init", "running") and allow_jump_bad:
                return {"phase": "running", "count": limit + 1}, []
            return None
        return None

    def events(state: dict[str, Any]) -> list[str]:
        phase = state["phase"]
        count = state["count"]
        if phase == "done":
            return ["reopen"] if allow_corrupt_terminal else []
        if phase == "stuck":
            return []
        if phase == "init":
            out = ["inc", "finish"]
            if allow_reject:
                out.append("noop_reject")
            return out
        out = ["inc", "finish"]
        if allow_ping:
            out.append("ping")
        if allow_reject:
            out.append("noop_reject")
        if allow_stuck and count == 1:
            out.append("stall")
        if allow_jump_bad and count >= 2:
            out.append("jump_bad")
        return out

    model = Machine(
        {"phase": "init", "count": 0},
        transition=transition,
        events=events,
        phase=lambda s: s["phase"],
        terminal=lambda s: s["phase"] == "done",
    )

    rules = case["rules"]
    for assumption in rules.get("assumptions", []):
        if assumption == "no_jump_bad":
            model.assume("no_jump_bad", lambda _s, ev: ev != "jump_bad")
        else:
            raise ValueError(f"unknown assumption {assumption!r}")
    if rules["invariant_max_count"] is not None:
        cap = rules["invariant_max_count"]
        model.invariant(
            "max_count",
            lambda s, _cap=cap: True if s["count"] <= _cap else "count exceeded max_count",
        )
    if rules["allowed_phase_transitions"] is not None:
        allowed = [tuple(pair) for pair in rules["allowed_phase_transitions"]]
        model.allow_phase_transitions(allowed)
    if rules["terminal_immutable"]:
        model.terminal_immutable()
    if rules["can_always_reach_terminal"]:
        model.can_always_reach_terminal()

    return model


def _build_network(net_cfg: dict[str, Any]) -> Network:
    net = (
        Network()
        .drop(net_cfg["drop"])
        .duplicate(net_cfg["duplicate"])
        .reorder(net_cfg["reorder"])
        .max_in_flight(net_cfg["max_in_flight"])
    )
    if net_cfg["max_faults"] is not None:
        net = net.max_faults(net_cfg["max_faults"])
    return net


def _build_order_payment_system(net: Network) -> System:
    def order_tx(state: str, event: str):
        if state == "idle" and event == "submit":
            return ("charging", ["send_charge"])
        if state == "charging" and event == "charge_ok":
            return ("paid", [])
        return None

    def payment_tx(state: dict[str, int], event: str):
        if event == "charge" and state["charges"] < 3:
            return ({"charges": state["charges"] + 1}, ["send_charge_ok"])
        return None

    order = Machine(
        init="idle",
        transition=order_tx,
        events=[],
        phase=lambda s: s,
        terminal=lambda s: s == "paid",
    )
    payment = Machine(
        init={"charges": 0},
        transition=payment_tx,
        events=[],
        phase=lambda s: "idle" if s["charges"] == 0 else "charged",
        terminal=lambda s: s["charges"] > 0,
    )
    return (
        System(net)
        .node("order", order)
        .node("payment", payment)
        .route("order", lambda eff: [("payment", "charge")] if eff == "send_charge" else [])
        .route("payment", lambda eff: [("order", "charge_ok")] if eff == "send_charge_ok" else [])
        .external("order", ["submit"])
        .invariant(
            "no_double_charge",
            lambda s: (
                True
                if s["nodes"]["payment"]["state"]["charges"] <= 1
                else f"payment charged {s['nodes']['payment']['state']['charges']} times"
            ),
        )
    )


def _build_fan_in_system(net: Network) -> System:
    def sender_tx(sent: bool, event: str):
        if not sent and event == "go":
            return (True, ["sent"])
        return None

    def sink_tx(state: dict[str, bool], event: str):
        if event == "from_a" and not state["got_a"]:
            return ({"got_a": True, "got_b": state["got_b"]}, [])
        if event == "from_b" and not state["got_b"]:
            return ({"got_a": state["got_a"], "got_b": True}, [])
        return None

    sender_a = Machine(
        init=False,
        transition=sender_tx,
        events=[],
        phase=lambda s: "sent" if s else "ready",
        terminal=lambda s: s,
    )
    sender_b = Machine(
        init=False,
        transition=sender_tx,
        events=[],
        phase=lambda s: "sent" if s else "ready",
        terminal=lambda s: s,
    )
    sink = Machine(
        init={"got_a": False, "got_b": False},
        transition=sink_tx,
        events=[],
        phase=lambda s: "done" if (s["got_a"] and s["got_b"]) else "waiting",
        terminal=lambda s: s["got_a"] and s["got_b"],
    )
    return (
        System(net)
        .node("a", sender_a)
        .node("b", sender_b)
        .node("sink", sink)
        .route("a", lambda _eff: [("sink", "from_a")])
        .route("b", lambda _eff: [("sink", "from_b")])
        .external("a", ["go"])
        .external("b", ["go"])
    )


def _make_smt_counter(cap: int, *, off_by_one: bool) -> Machine:
    def tx(s: dict[str, Any], ev: str):
        if ev == "inc":
            guard = s["count"] <= cap if off_by_one else s["count"] < cap
            return smt.run(smt.when(guard, {"count": s["count"] + 1}))
        if ev == "dec":
            return smt.run(smt.when(s["count"] > 0, {"count": s["count"] - 1}))
        return smt.run(smt.Step.reject())

    return Machine(init={"count": smt.U64(0)}, transition=tx, events=["inc", "dec"])


class TestSharedConformanceSpec(unittest.TestCase):
    def test_conformance_spec_vectors(self) -> None:
        spec, unsupported = _load_spec_and_unsupported()
        self.assertEqual(spec["schema_version"], 1)
        declared = set(spec["capabilities"].keys())
        cases = spec["cases"]
        self.assertGreater(len(cases), 0)

        for case in cases:
            case_id = case["id"]
            cap = case["capability"]
            self.assertIn(cap, declared, f"{case_id}: undeclared capability {cap!r}")
            if cap in unsupported:
                continue
            with self.subTest(case=case_id):
                model = _build_model(case)
                cfg = case["config"]
                report = model.verify(
                    cfg["max_states"],
                    max_depth=cfg["max_depth"],
                    fuzz=False,
                )
                exp = case["expected"]

                self.assertEqual(report.ok, exp["ok"], f"{case_id}: ok mismatch")
                self.assertEqual(
                    report.exhaustive, exp["exhaustive"], f"{case_id}: exhaustive mismatch"
                )
                self.assertEqual(
                    report.assumptions,
                    exp["assumptions"],
                    f"{case_id}: assumptions mismatch",
                )

                if exp["ok"]:
                    self.assertIsNone(report.violation, f"{case_id}: unexpected violation")
                    if exp["states_explored"] is not None:
                        self.assertEqual(
                            report.states_explored,
                            exp["states_explored"],
                            f"{case_id}: states_explored mismatch",
                        )
                    if exp["dead_end_states"] is not None:
                        self.assertEqual(
                            report.dead_end_states,
                            exp["dead_end_states"],
                            f"{case_id}: dead_end_states mismatch",
                        )
                    if exp["exhaustive"]:
                        report.assert_ok()
                    else:
                        with self.assertRaises(AssertionError):
                            report.assert_ok()
                        report.assert_ok(exhaustive=False)
                else:
                    with self.assertRaises(AssertionError):
                        report.assert_ok()
                    self.assertIsNotNone(report.violation, f"{case_id}: expected violation")
                    assert report.violation is not None
                    self.assertEqual(
                        report.violation.kind,
                        exp["violation_kind"],
                        f"{case_id}: violation_kind mismatch",
                    )
                    self.assertEqual(
                        report.violation.rule,
                        exp["rule"],
                        f"{case_id}: rule mismatch",
                    )
                    self.assertEqual(
                        report.violation.trace,
                        exp["trace"],
                        f"{case_id}: trace mismatch",
                    )

    def test_system_conformance_spec_vectors(self) -> None:
        spec, unsupported = _load_spec_and_unsupported()
        declared = set(spec["capabilities"].keys())
        cases = spec["system_cases"]
        self.assertGreater(len(cases), 0)

        fifo_states: int | None = None
        reorder_states: int | None = None

        for case in cases:
            case_id = case["id"]
            cap = case["capability"]
            self.assertIn(cap, declared, f"{case_id}: undeclared capability {cap!r}")
            if cap in unsupported:
                continue
            with self.subTest(case=case_id):
                net = _build_network(case["network"])
                topology = case["topology"]
                if topology == "order_payment":
                    sys_model = _build_order_payment_system(net)
                elif topology == "fan_in_sink":
                    sys_model = _build_fan_in_system(net)
                else:
                    raise ValueError(f"unknown system topology {topology!r}")

                report = sys_model.verify(case["config"]["max_states"], fuzz=False)
                exp = case["expected"]

                self.assertEqual(report.ok, exp["ok"], f"{case_id}: ok mismatch")
                self.assertEqual(
                    report.exhaustive, exp["exhaustive"], f"{case_id}: exhaustive mismatch"
                )
                if exp["ok"]:
                    report.assert_ok()
                    if exp["states_explored"] is not None:
                        self.assertEqual(
                            report.states_explored,
                            exp["states_explored"],
                            f"{case_id}: states_explored mismatch",
                        )
                    if case_id == "system_reorder_fifo_baseline":
                        fifo_states = report.states_explored
                    elif case_id == "system_reorder_canonical_dedup":
                        reorder_states = report.states_explored
                else:
                    with self.assertRaises(AssertionError):
                        report.assert_ok()
                    assert report.violation is not None
                    self.assertEqual(report.violation.kind, exp["violation_kind"])
                    self.assertEqual(report.violation.rule, exp["rule"])

        if "system.reorder_dedup" not in unsupported:
            assert fifo_states is not None and reorder_states is not None
            self.assertLess(reorder_states, fifo_states)

    def test_smt_conformance_spec_vectors(self) -> None:
        spec, unsupported = _load_spec_and_unsupported()
        declared = set(spec["capabilities"].keys())
        cases = spec["smt_cases"]
        self.assertGreater(len(cases), 0)

        for case in cases:
            case_id = case["id"]
            cap = case["capability"]
            self.assertIn(cap, declared, f"{case_id}: undeclared capability {cap!r}")
            if cap in unsupported:
                continue
            with self.subTest(case=case_id):
                cap: int = case["machine"]["cap"]
                off_by_one: bool = case["machine"]["off_by_one"]
                m = _make_smt_counter(cap, off_by_one=off_by_one)
                builder = SmtProof.for_machine(m, events={"inc": "inc", "dec": "dec"})
                for assumption in case["assumptions"]:
                    if assumption == "below_cap":
                        builder = builder.assume("below_cap", lambda s, _cap=cap: s["count"] < _cap)
                    else:
                        raise ValueError(f"unknown SMT assumption {assumption!r}")
                report = builder.invariant(
                    "within_cap", lambda s, _cap=cap: s["count"] <= _cap
                ).verify(BuiltIn())

                exp = case["expected"]
                self.assertEqual(report.status, exp["status"], f"{case_id}: status mismatch")
                self.assertGreaterEqual(
                    report.obligations_checked,
                    exp["min_obligations_checked"],
                    f"{case_id}: obligations_checked too low",
                )
                self.assertEqual(
                    report.assumptions,
                    exp["assumptions"],
                    f"{case_id}: assumptions mismatch",
                )
                if exp["ok"]:
                    self.assertTrue(report.is_proved)
                    report.assert_ok()
                else:
                    self.assertTrue(report.is_counterexample)
                    if exp["invariant"] is not None:
                        self.assertEqual(report.invariant, exp["invariant"])
                    with self.assertRaises(AssertionError):
                        report.assert_ok()


if __name__ == "__main__":
    unittest.main()
