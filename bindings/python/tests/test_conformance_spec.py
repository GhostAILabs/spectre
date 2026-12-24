"""Shared cross-language conformance spec runner (Python).

Loads `conformance/spec.json` and verifies every test vector against the Python
binding (`spectre.Machine`), guaranteeing identical results with Rust and TypeScript.
"""

from __future__ import annotations

import json
import pathlib
import unittest
from typing import Any

import spectre

SPEC_PATH = pathlib.Path(__file__).resolve().parents[3] / "conformance" / "spec.json"


def _build_model(case: dict[str, Any]) -> spectre.Machine:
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

    model = spectre.Machine(
        {"phase": "init", "count": 0},
        transition=transition,
        events=events,
        phase=lambda s: s["phase"],
        terminal=lambda s: s["phase"] == "done",
    )

    rules = case["rules"]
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


class TestSharedConformanceSpec(unittest.TestCase):
    def test_conformance_spec_vectors(self) -> None:
        spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
        self.assertEqual(spec["schema_version"], 1)
        cases = spec["cases"]
        self.assertGreater(len(cases), 0)

        for case in cases:
            case_id = case["id"]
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


if __name__ == "__main__":
    unittest.main()
