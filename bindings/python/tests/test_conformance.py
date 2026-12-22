"""Cross-language conformance suite (Python binding).

Mirrors `crates/spectre/tests/conformance.rs` and
`bindings/typescript/tests/conformance.test.ts` with an identical 3-case
machine so core verification metrics and shrunk counterexample traces stay
locked across Rust, Python, and TypeScript.
"""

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
                "max_count": lambda s: None if s["count"] <= 2 else "count exceeded 2"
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


if __name__ == "__main__":
    unittest.main()
