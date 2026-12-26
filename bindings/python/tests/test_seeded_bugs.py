"""Cross-language seeded-bug test suite (Python).

Loads `conformance/seeded_bugs.json` and verifies that every known-broken
machine fails with the exact expected `ViolationKind`, rule name, minimum
counterexample trace length, and raising `assert_ok()`.

Mirrors `crates/spectre/tests/seeded_bugs.rs` and
`bindings/typescript/tests/seeded_bugs.test.ts`.
"""

from __future__ import annotations

import json
import pathlib
import unittest
from typing import Any, Callable

from spectre import Machine, VerifyReport

CATALOG_PATH = (
    pathlib.Path(__file__).resolve().parents[3] / "conformance" / "seeded_bugs.json"
)


def _load_catalog() -> list[dict[str, Any]]:
    data = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    return data["bugs"]


def _run_invariant_breach_direct() -> VerifyReport[Any, Any, Any]:
    def transition(s: dict[str, int], ev: str):
        if ev == "withdraw_6" and s["balance"] >= 6:
            return {"balance": s["balance"] - 6}, []
        if ev == "overdraw":
            return {"balance": s["balance"] - 15}, []
        return None

    model = Machine(
        {"balance": 10},
        transition=transition,
        events=lambda _s: ["withdraw_6", "overdraw"],
        phase=lambda _s: "open",
    ).invariant("non_negative_balance", lambda s: s["balance"] >= 0)
    return model.verify(100)


def _run_invariant_breach_deep() -> VerifyReport[Any, Any, Any]:
    def transition(s: dict[str, int], ev: str):
        if s["stage"] == 0 and ev == "step_1":
            return {"stage": 1, "credits": s["credits"] - 1}, []
        if s["stage"] == 1 and ev == "step_2":
            return {"stage": 2, "credits": s["credits"] - 1}, []
        if s["stage"] == 2 and ev == "step_3":
            return {"stage": 3, "credits": s["credits"] - 1}, []
        if s["stage"] == 3 and ev == "finalize_bug":
            return {"stage": 4, "credits": s["credits"] - 1}, []
        return None

    def events(s: dict[str, int]) -> list[str]:
        return {
            0: ["step_1"],
            1: ["step_2"],
            2: ["step_3"],
            3: ["finalize_bug"],
        }.get(s["stage"], [])

    model = Machine(
        {"stage": 0, "credits": 3},
        transition=transition,
        events=events,
        phase=lambda s: f"stage_{s['stage']}",
    ).invariant("credits_non_negative", lambda s: s["credits"] >= 0)
    return model.verify(100)


def _run_unreachable_target() -> VerifyReport[Any, Any, Any]:
    def transition(s: str, ev: str):
        if s == "init" and ev == "start":
            return "processing", []
        if s == "processing" and ev == "reset":
            return "init", []
        return None

    def events(s: str) -> list[str]:
        if s == "init":
            return ["start"]
        if s == "processing":
            return ["reset"]
        return []

    model = Machine(
        "init",
        transition=transition,
        events=events,
        phase=lambda s: s,
        terminal=lambda s: s == "archived",
    ).can_always_reach("target_archived", lambda s: s == "archived")
    return model.verify(100)


def _run_deadlock_stuck_phase() -> VerifyReport[Any, Any, Any]:
    def transition(s: str, ev: str):
        if s == "queued" and ev == "start":
            return "running", []
        if s == "running" and ev == "complete":
            return "done", []
        if s == "running" and ev == "timeout":
            return "stuck", []
        return None

    def events(s: str) -> list[str]:
        if s == "queued":
            return ["start"]
        if s == "running":
            return ["complete", "timeout"]
        return []

    model = Machine(
        "queued",
        transition=transition,
        events=events,
        phase=lambda s: s,
        terminal=lambda s: s == "done",
    ).can_always_reach_terminal()
    return model.verify(100)


def _run_transition_rule_breach() -> VerifyReport[Any, Any, Any]:
    def transition(s: dict[str, int], ev: str):
        if ev == "bump" and s["version"] < 3:
            return {"version": s["version"] + 1}, []
        if ev == "rollback_bug" and s["version"] >= 2:
            return {"version": s["version"] - 1}, []
        return None

    def events(s: dict[str, int]) -> list[str]:
        out: list[str] = []
        if s["version"] < 3:
            out.append("bump")
        if s["version"] >= 2:
            out.append("rollback_bug")
        return out

    model = Machine(
        {"version": 1},
        transition=transition,
        events=events,
        phase=lambda _s: "active",
    ).post("version_monotonic", lambda prev, _ev, nxt, _fx: nxt["version"] >= prev["version"])
    return model.verify(100)


def _run_pre_condition_breach() -> VerifyReport[Any, Any, Any]:
    def transition(s: dict[str, bool], ev: str):
        if ev == "login" and not s["authed"]:
            return {"authed": True}, []
        if ev == "delete_account":
            return {"authed": False}, []
        return None

    model = Machine(
        {"authed": False},
        transition=transition,
        events=lambda s: ["delete_account"] if s["authed"] else ["login", "delete_account"],
        phase=lambda s: "member" if s["authed"] else "guest",
    ).pre("delete_requires_auth", lambda s, ev: ev != "delete_account" or s["authed"])
    return model.verify(100)


def _run_phase_rule_breach() -> VerifyReport[Any, Any, Any]:
    def transition(s: dict[str, Any], ev: str):
        if s["phase"] == "draft" and ev == "set_amount":
            return {"phase": "draft", "amount": 100}, []
        if s["phase"] == "draft" and ev == "pay_zero_bug":
            return {"phase": "paid", "amount": s["amount"]}, []
        return None

    model = Machine(
        {"phase": "draft", "amount": 0},
        transition=transition,
        events=lambda s: ["set_amount", "pay_zero_bug"] if s["phase"] == "draft" else [],
        phase=lambda s: s["phase"],
        terminal=lambda s: s["phase"] == "paid",
    ).in_phase("paid", "paid_requires_positive_amount", lambda s: s["amount"] > 0)
    return model.verify(100)


def _run_bounded_starvation_failure() -> VerifyReport[Any, Any, Any]:
    def transition(s: dict[str, Any], ev: str):
        if s["phase"] == "idle" and ev == "succeed":
            return {"phase": "done", "toggle": s["toggle"]}, []
        if s["phase"] == "idle" and ev == "enter_retry_loop":
            return {"phase": "retrying", "toggle": False}, []
        if s["phase"] == "retrying" and ev == "spin":
            return {"phase": "retrying", "toggle": not s["toggle"]}, []
        return None

    def events(s: dict[str, Any]) -> list[str]:
        if s["phase"] == "idle":
            return ["succeed", "enter_retry_loop"]
        if s["phase"] == "retrying":
            return ["spin"]
        return []

    model = Machine(
        {"phase": "idle", "toggle": False},
        transition=transition,
        events=events,
        phase=lambda s: s["phase"],
        terminal=lambda s: s["phase"] == "done",
    ).can_always_reach("progress_done", lambda s: s["phase"] == "done")
    return model.verify(100)


def _run_custom_state_key_bug_still_caught() -> VerifyReport[Any, Any, Any]:
    def transition(s: dict[str, Any], ev: str):
        if ev == "tick" and s["count"] < 2:
            return {
                "count": s["count"] + 1,
                "aux_tick": s["aux_tick"] + 1,
                "corrupted": s["corrupted"],
            }, []
        if ev == "corrupt" and s["count"] == 2 and not s["corrupted"]:
            return {
                "count": s["count"],
                "aux_tick": s["aux_tick"] + 1,
                "corrupted": True,
            }, []
        return None

    def events(s: dict[str, Any]) -> list[str]:
        out: list[str] = []
        if s["count"] < 2:
            out.append("tick")
        if s["count"] == 2 and not s["corrupted"]:
            out.append("corrupt")
        return out

    model = Machine(
        {"count": 0, "aux_tick": 0, "corrupted": False},
        transition=transition,
        events=events,
        phase=lambda s: "corrupted" if s["corrupted"] else "active",
        state_key=lambda s: (s["count"], s["corrupted"]),
    ).invariant("not_corrupted", lambda s: not s["corrupted"])
    return model.verify(50)


def _build_coarse_trap_machine(use_coarse_state_key: bool) -> Machine[Any, Any, Any]:
    def transition(s: dict[str, Any], ev: str):
        if s["phase"] == "init" and ev == "go_safe":
            return {"phase": "active", "armed": False, "exploded": False}, []
        if s["phase"] == "init" and ev == "go_armed":
            return {"phase": "active", "armed": True, "exploded": False}, []
        if s["phase"] == "active" and ev == "step":
            if s["armed"]:
                return {"phase": "primed", "armed": True, "exploded": False}, []
            return {"phase": "done", "armed": False, "exploded": False}, []
        if s["phase"] == "primed" and ev == "detonate":
            return {"phase": "done", "armed": True, "exploded": True}, []
        return None

    def events(s: dict[str, Any]) -> list[str]:
        if s["phase"] == "init":
            return ["go_safe", "go_armed"]
        if s["phase"] == "active":
            return ["step"]
        if s["phase"] == "primed":
            return ["detonate"]
        return []

    kwargs: dict[str, Any] = {
        "transition": transition,
        "events": events,
        "phase": lambda s: s["phase"],
        "terminal": lambda s: s["phase"] == "done",
    }
    if use_coarse_state_key:
        kwargs["state_key"] = lambda s: s["phase"]

    return Machine(
        {"phase": "init", "armed": False, "exploded": False},
        **kwargs,
    ).invariant("never_explode", lambda s: not s["exploded"])


def _run_coarse_state_key_hides_bug_caught_by_soundness() -> VerifyReport[Any, Any, Any]:
    return _build_coarse_trap_machine(use_coarse_state_key=False).verify(100)


def _run_coarse_state_key_hides_bug_with_coarse_key() -> VerifyReport[Any, Any, Any]:
    return _build_coarse_trap_machine(use_coarse_state_key=True).verify(100)


RUNNERS: dict[str, Callable[[], VerifyReport[Any, Any, Any]]] = {
    "invariant_breach_direct": _run_invariant_breach_direct,
    "invariant_breach_deep": _run_invariant_breach_deep,
    "unreachable_target": _run_unreachable_target,
    "deadlock_stuck_phase": _run_deadlock_stuck_phase,
    "transition_rule_breach": _run_transition_rule_breach,
    "pre_condition_breach": _run_pre_condition_breach,
    "phase_rule_breach": _run_phase_rule_breach,
    "bounded_starvation_failure": _run_bounded_starvation_failure,
    "custom_state_key_bug_still_caught": _run_custom_state_key_bug_still_caught,
    "coarse_state_key_hides_bug_caught_by_soundness": _run_coarse_state_key_hides_bug_caught_by_soundness,
}

COARSE_KEY_RUNNERS: dict[str, Callable[[], VerifyReport[Any, Any, Any]]] = {
    "coarse_state_key_hides_bug_caught_by_soundness": _run_coarse_state_key_hides_bug_with_coarse_key,
}


class SeededBugSuiteTests(unittest.TestCase):
    def test_catalog_ids_match_runners(self) -> None:
        catalog = _load_catalog()
        catalog_ids = [b["id"] for b in catalog]
        self.assertEqual(
            len(catalog_ids),
            len(set(catalog_ids)),
            "conformance/seeded_bugs.json must not contain duplicate IDs",
        )
        self.assertEqual(
            set(catalog_ids),
            set(RUNNERS.keys()),
            "Python seeded-bug runner IDs must exactly match conformance/seeded_bugs.json",
        )
        expected_coarse_ids = {
            b["id"] for b in catalog if "coarse_key_lint_rule" in b["expected"]
        }
        self.assertEqual(
            expected_coarse_ids,
            set(COARSE_KEY_RUNNERS.keys()),
            "Python coarse-key runner IDs must match catalog entries with coarse_key_lint_rule",
        )

    def test_all_seeded_bugs_fail_with_expected_violation_kinds(self) -> None:
        for bug in _load_catalog():
            bug_id = bug["id"]
            expected = bug["expected"]
            with self.subTest(bug=bug_id):
                report = RUNNERS[bug_id]()
                self.assertFalse(report.ok, f"[{bug_id}] seeded bug must fail verification")
                self.assertIsNotNone(report.violation, f"[{bug_id}] expected a Violation")
                assert report.violation is not None
                self.assertEqual(
                    report.violation.kind,
                    expected["violation_kind"],
                    f"[{bug_id}] unexpected violation kind",
                )
                self.assertEqual(
                    report.violation.rule,
                    expected["rule"],
                    f"[{bug_id}] unexpected rule name",
                )
                self.assertGreaterEqual(
                    len(report.violation.trace),
                    expected["min_trace_len"],
                    f"[{bug_id}] counterexample trace shorter than expected",
                )
                with self.assertRaises(Exception):
                    report.assert_ok()

                coarse_lint_rule = expected.get("coarse_key_lint_rule")
                if coarse_lint_rule is not None:
                    coarse_report = COARSE_KEY_RUNNERS[bug_id]()
                    # Side 1: overly coarse state_key hides the 2-step invariant breach from naive verify().
                    self.assertTrue(
                        coarse_report.ok,
                        f"[{bug_id}] coarse state_key should hide the violation from naive verify()",
                    )
                    self.assertIsNone(coarse_report.violation)
                    # Side 2: state_key_soundness catches the behavioral mismatch and assert_ok() raises.
                    self.assertTrue(coarse_report.has_lints())
                    lint_rules = [w.rule for w in coarse_report.lints]
                    self.assertIn(
                        coarse_lint_rule,
                        lint_rules,
                        f"[{bug_id}] expected {coarse_lint_rule!r} lint, got {lint_rules!r}",
                    )
                    with self.assertRaises(Exception):
                        coarse_report.assert_ok()


if __name__ == "__main__":
    unittest.main()
