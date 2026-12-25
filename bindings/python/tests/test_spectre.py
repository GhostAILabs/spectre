from __future__ import annotations

import asyncio
import collections
import dataclasses
import enum
from typing import NamedTuple
import unittest
from dataclasses import dataclass, field
import spectre


# ---------------------------------------------------------------------------
# Realistic Payment State Machine (plain native Python dicts & functions)
# ---------------------------------------------------------------------------

def make_payment_init(amount: int = 100) -> dict:
    return {
        "status": "pending",
        "amount": amount,
        "captured": 0,
        "refunded": 0,
    }


def payment_phase(state: dict) -> str:
    return state["status"]


def payment_is_terminal(state: dict) -> bool:
    return state["status"] in ("cancelled", "refunded")


def payment_events(state: dict) -> list[dict]:
    status = state["status"]
    if status == "pending":
        return [{"type": "authorize"}, {"type": "cancel"}]
    if status == "authorized":
        return [{"type": "capture", "amount": 50}, {"type": "capture", "amount": 100}, {"type": "cancel"}]
    if status == "captured":
        return [{"type": "refund", "amount": 50}, {"type": "refund", "amount": 100}]
    return []


def payment_transition(state: dict, event: dict) -> tuple[dict, list[dict]]:
    s = dict(state)
    kind = event["type"]

    if s["status"] == "pending":
        if kind == "authorize":
            s["status"] = "authorized"
            return s, [{"effect": "hold_funds", "amount": s["amount"]}]
        if kind == "cancel":
            s["status"] = "cancelled"
            return s, [{"effect": "void_payment"}]

    elif s["status"] == "authorized":
        if kind == "capture":
            amt = min(event["amount"], s["amount"])
            s["status"] = "captured"
            s["captured"] = amt
            return s, [{"effect": "settle_funds", "amount": amt}]
        if kind == "cancel":
            s["status"] = "cancelled"
            return s, [{"effect": "release_hold", "amount": s["amount"]}]

    elif s["status"] == "captured":
        if kind == "refund":
            amt = event["amount"]
            if s["refunded"] + amt <= s["captured"]:
                s["refunded"] += amt
                if s["refunded"] == s["captured"]:
                    s["status"] = "refunded"
                return s, [{"effect": "issue_refund", "amount": amt}]

    return s, []


def buggy_payment_transition(state: dict, event: dict) -> tuple[dict, list[dict]]:
    """Buggy variant: forgets to cap refund at captured amount, allowing over-refund."""
    s = dict(state)
    if s["status"] == "captured" and event["type"] == "refund":
        amt = event["amount"]
        s["refunded"] += amt
        # Bug: never checks s["refunded"] <= s["captured"] and stays in "captured"
        return s, [{"effect": "issue_refund", "amount": amt}]
    return payment_transition(state, event)


# ---------------------------------------------------------------------------
# Multi-Worker Lock Machine for Deadlock-Freedom Verification
# ---------------------------------------------------------------------------

def make_lock_init() -> dict:
    return {"w1": [], "w2": []}


def lock_phase(state: dict) -> tuple:
    return (tuple(state["w1"]), tuple(state["w2"]))


def make_lock_machine(reverse_w2: bool):
    w1_order = ["Accounts", "Ledger"]
    w2_order = ["Ledger", "Accounts"] if reverse_w2 else ["Accounts", "Ledger"]

    def events(state: dict) -> list[dict]:
        evs = []
        for worker, order in (("w1", w1_order), ("w2", w2_order)):
            held = state[worker]
            if len(held) < len(order):
                evs.append({"worker": worker, "op": "acquire", "res": order[len(held)]})
            if held:
                evs.append({"worker": worker, "op": "release"})
        return evs

    def transition(state: dict, event: dict) -> tuple[dict, list]:
        s = {"w1": list(state["w1"]), "w2": list(state["w2"])}
        worker = event["worker"]
        other = "w2" if worker == "w1" else "w1"
        if event["op"] == "acquire":
            res = event["res"]
            if res not in s[worker] and res not in s[other]:
                s[worker].append(res)
        elif event["op"] == "release" and s[worker]:
            s[worker].pop()
        return s, []

    def held(state: dict, event: dict) -> list[str]:
        if event["op"] == "acquire":
            return list(state[event["worker"]])
        return []

    def requested(state: dict, event: dict) -> list[str]:
        if event["op"] == "acquire":
            return [event["res"]]
        return []

    return events, transition, held, requested


class TestSpectrePy(unittest.TestCase):
    def test_verify_exhaustive_payment_machine(self):
        def captured_within_amount(state: dict) -> bool:
            return 0 <= state["captured"] <= state["amount"]

        def refunded_within_captured(state: dict):
            if state["refunded"] > state["captured"]:
                return f"over-refunded: {state['refunded']} > {state['captured']}"
            return True

        def post_capture_emits_settle(prev: dict, event: dict, nxt: dict, effects: list):
            if prev["status"] == "authorized" and event["type"] == "capture":
                if not any(e.get("effect") == "settle_funds" for e in effects):
                    return "missing settle_funds effect"
            return True

        model = (
            spectre.Machine(
                make_payment_init(),
                transition=payment_transition,
                events=payment_events,
                phase=payment_phase,
                terminal=payment_is_terminal,
            )
            .invariant("captured_within_amount", captured_within_amount)
            .invariant("refunded_within_captured", refunded_within_captured)
            .post("capture_emits_settle", post_capture_emits_settle)
        )
        report = model.verify(1_000).assert_ok()

        self.assertTrue(report.ok)
        self.assertTrue(report.exhaustive)
        self.assertGreater(report.states_explored, 0)
        self.assertGreater(report.transitions_explored, 0)
        self.assertEqual(report.phases_reached, 5)
        self.assertIsNone(report.violation)

    def test_verify_fuzz_fallback_and_rng_seed_determinism(self):
        model = (
            spectre.Machine(
                make_payment_init(),
                transition=payment_transition,
                events=payment_events,
                phase=payment_phase,
                terminal=payment_is_terminal,
            )
            .invariant("non_negative", lambda s: s["captured"] >= 0 and s["refunded"] >= 0)
            .invariant(
                "refund_lte_captured",
                lambda s: True
                if s["refunded"] <= s["captured"]
                else f"refund {s['refunded']} exceeded capture {s['captured']}",
            )
        )

        # Case 1: Exhaustive BFS stops immediately without fuzzing
        report = model.verify(
            500,
            fuzz=spectre.FuzzOptions(iterations=100, max_steps=32, rng_seed=0x5EED),
        )
        self.assertTrue(report.ok)
        self.assertTrue(report.exhaustive)
        self.assertIsNone(report.violation)

        # Case 2: Default fuzz=False and fuzz=None with small BFS cap do NOT fuzz
        for disabled in (False, None):
            capped_bfs = model.verify(2, fuzz=disabled)
            self.assertTrue(capped_bfs.ok)
            self.assertFalse(capped_bfs.exhaustive)
            self.assertEqual(capped_bfs.states_explored, 2)

        # Case 3: Small BFS budget + FuzzOptions fuzzes deterministically
        f1 = model.verify(2, fuzz=spectre.FuzzOptions(iterations=150, max_steps=16, rng_seed=42))
        f2 = model.verify(2, fuzz=spectre.FuzzOptions(iterations=150, max_steps=16, rng_seed=42))
        self.assertTrue(f1.ok)
        self.assertFalse(f1.exhaustive)
        # Auto mode reports unique BFS states only; fuzz steps show up as transitions.
        self.assertEqual(f1.states_explored, 2)
        self.assertGreater(f1.transitions_explored, capped_bfs.transitions_explored)
        self.assertEqual(f1.states_explored, f2.states_explored)
        self.assertEqual(f1.transitions_explored, f2.transitions_explored)
        self.assertIsNone(f1.violation)

        # Case 4: Dict form for fuzz is rejected with TypeError
        with self.assertRaises(TypeError):
            model.verify(2, fuzz={"iterations": 10})  # type: ignore[arg-type]

    def test_verify_multiple_seeds_and_validation(self):
        model = (
            spectre.Machine(
                make_payment_init(100),
                transition=payment_transition,
                events=payment_events,
                phase=payment_phase,
                terminal=payment_is_terminal,
            )
            .invariant("refund_lte_captured", lambda s: s["refunded"] <= s["captured"])
        )

        # Multiple seeds: both 50-unit and 100-unit initial payments verified together
        report = model.verify(
            1_000,
            seeds=[make_payment_init(50), make_payment_init(100)],
        ).assert_ok()
        self.assertEqual(report.phases_reached, 5)

        # Bug reachable in 1 step from a mid-lifecycle seed
        mid_seed = {"status": "captured", "amount": 100, "captured": 50, "refunded": 0}
        buggy_model = spectre.Machine(
            make_payment_init(100),
            transition=buggy_payment_transition,
            events=payment_events,
            phase=payment_phase,
        ).invariant(
            "refund_lte_captured",
            lambda s: True
            if s["refunded"] <= s["captured"]
            else f"refunded {s['refunded']} > captured {s['captured']}",
        )
        buggy = buggy_model.verify(1_000, seeds=[make_payment_init(100), mid_seed])
        self.assertFalse(buggy.ok)
        self.assertIsNotNone(buggy.violation)
        self.assertEqual(buggy.violation.rule, "refund_lte_captured")
        self.assertEqual(buggy.violation.trace, [{"type": "refund", "amount": 100}])

        # Empty seeds list raises ValueError
        with self.assertRaises(ValueError):
            model.verify(1_000, seeds=[])

    def test_buggy_machine_returns_shrunk_native_python_trace(self):
        buggy_model = spectre.Machine(
            make_payment_init(),
            transition=buggy_payment_transition,
            events=payment_events,
            phase=payment_phase,
            terminal=payment_is_terminal,
        ).invariant(
            "refund_lte_captured",
            lambda s: True
            if s["refunded"] <= s["captured"]
            else f"refunded {s['refunded']} > captured {s['captured']}",
        )

        # Exhaustive BFS finds the exact shortest 3-step counterexample:
        # authorize -> capture(50) -> refund(100)
        bfs_report = buggy_model.verify()
        self.assertFalse(bfs_report.ok)
        self.assertIsNotNone(bfs_report.violation)
        v = bfs_report.violation
        self.assertEqual(v.kind, "invariant")
        self.assertEqual(v.rule, "refund_lte_captured")
        self.assertIn("refunded 100 > captured 50", v.message)
        self.assertEqual(
            v.trace,
            [
                {"type": "authorize"},
                {"type": "capture", "amount": 50},
                {"type": "refund", "amount": 100},
            ],
        )

        # Small max_states=2 forces fuzzing; shrink_trace minimizes to 3 events!
        hybrid_report = buggy_model.verify(
            2,
            fuzz=spectre.FuzzOptions(iterations=200, max_steps=32, rng_seed=0x5EED),
        )
        self.assertFalse(hybrid_report.ok)
        self.assertIsNotNone(hybrid_report.violation)
        hv = hybrid_report.violation
        self.assertEqual(hv.kind, "invariant")
        self.assertEqual(hv.rule, "refund_lte_captured")
        self.assertIn(len(hv.trace), (3, 4))
        self.assertEqual(hv.trace[0], {"type": "authorize"})
        self.assertEqual(hv.trace[1]["type"], "capture")
        self.assertEqual(hv.trace[-1]["type"], "refund")

    def test_pre_and_post_condition_violations(self):
        # Pre-condition failure returning False
        pre_report = (
            spectre.Machine(
                make_payment_init(),
                transition=payment_transition,
                events=payment_events,
                phase=payment_phase,
            )
            .pre("no_cancel_allowed", lambda _s, ev: ev["type"] != "cancel")
            .verify()
        )
        self.assertFalse(pre_report.ok)
        self.assertEqual(pre_report.violation.kind, "pre")
        self.assertEqual(pre_report.violation.rule, "no_cancel_allowed")
        self.assertEqual(pre_report.violation.trace, [{"type": "cancel"}])

        # Post-condition failure returning string message
        post_report = (
            spectre.Machine(
                make_payment_init(),
                transition=payment_transition,
                events=payment_events,
                phase=payment_phase,
            )
            .post(
                "must_emit_audit",
                lambda _prev, _ev, _nxt, fx: "missing audit effect"
                if not any(e.get("effect") == "audit" for e in fx)
                else True,
            )
            .verify()
        )
        self.assertFalse(post_report.ok)
        self.assertEqual(post_report.violation.kind, "post")
        self.assertEqual(post_report.violation.rule, "must_emit_audit")
        self.assertEqual(post_report.violation.message, "missing audit effect")
        self.assertEqual(len(post_report.violation.trace), 1)

    def test_check_lock_order_acyclic_and_cyclic(self):
        # Acyclic: both workers acquire Accounts -> Ledger
        events_ok, trans_ok, held_ok, req_ok = make_lock_machine(reverse_w2=False)
        report_ok = spectre.check_lock_order(
            make_lock_init(),
            trans_ok,
            events_ok,
            lock_phase,
            held_ok,
            req_ok,
            max_states=1_000,
        )
        self.assertTrue(report_ok.ok)
        self.assertIsNone(report_ok.cycle)
        self.assertGreater(report_ok.states_explored, 0)
        self.assertTrue(report_ok.is_exhaustive)

        # Truncated BFS reports is_exhaustive=False
        report_trunc = spectre.check_lock_order(
            make_lock_init(),
            trans_ok,
            events_ok,
            lock_phase,
            held_ok,
            req_ok,
            max_states=2,
        )
        self.assertTrue(report_trunc.ok)
        self.assertIsNone(report_trunc.cycle)
        self.assertEqual(report_trunc.states_explored, 2)
        self.assertFalse(report_trunc.is_exhaustive)

        # Cyclic: w1 acquires Accounts -> Ledger, w2 acquires Ledger -> Accounts
        events_bad, trans_bad, held_bad, req_bad = make_lock_machine(reverse_w2=True)
        report_bad = spectre.check_lock_order(
            make_lock_init(),
            trans_bad,
            events_bad,
            lock_phase,
            held_bad,
            req_bad,
            max_states=1_000,
        )
        self.assertFalse(report_bad.ok)
        self.assertEqual(report_bad.cycle, ["Accounts", "Ledger", "Accounts"])
        self.assertGreater(report_bad.states_explored, 0)
        self.assertFalse(report_bad.is_exhaustive)

    def test_canonicalize_list_vs_tuple_soundness_regression(self):
        # Audit reproduction: [] -> () -> "bad" must NOT collapse [] and ()
        def transition(state, _event):
            if isinstance(state, list):
                return (), []
            if isinstance(state, tuple):
                return "bad", []
            return state, []

        m = spectre.Machine(
            [],
            transition=transition,
            events=lambda _s: ["step"],
            phase=lambda s: type(s).__name__,
        ).invariant("safe", lambda s: s != "bad")
        report = m.verify()
        self.assertFalse(report.ok)
        self.assertIsNotNone(report.violation)
        self.assertEqual(report.violation.kind, "invariant")
        self.assertEqual(report.violation.rule, "safe")
        self.assertEqual(report.violation.trace, ["step", "step"])

    def test_canonicalize_distinguishes_all_native_types(self):
        chain = [
            False,
            0,
            0.0,
            -0.0,
            float("nan"),
            True,
            1,
            "abc",
            b"abc",
            bytearray(b"abc"),
            {1, 2},
            frozenset({1, 2}),
            [],
            (),
            "done",
        ]

        def idx_of(state):
            for i, candidate in enumerate(chain):
                if type(state) is type(candidate):
                    if isinstance(state, float):
                        import math

                        if math.isnan(state) and math.isnan(candidate):
                            return i
                        if state == candidate and math.copysign(1.0, state) == math.copysign(
                            1.0, candidate
                        ):
                            return i
                    elif state == candidate:
                        return i
            raise AssertionError(f"unexpected state {state!r}")

        def transition(state, _event):
            i = idx_of(state)
            nxt = chain[i + 1] if i + 1 < len(chain) else state
            return nxt, []

        m = spectre.Machine(
            chain[0],
            transition=transition,
            events=lambda _s: ["next"],
            phase=lambda s: type(s).__name__,
        ).invariant("reach_end", lambda s: s != "done")
        report = m.verify()
        self.assertFalse(report.ok)
        self.assertIsNotNone(report.violation)
        self.assertEqual(report.violation.rule, "reach_end")
        self.assertEqual(len(report.violation.trace), len(chain) - 1)

    def test_canonical_dict_key_order_preservation(self):
        def transition(state: dict, _event: str) -> tuple[dict, list]:
            return {"b": state["b"], "a": state["a"]}, []

        # Default canonicalization preserves Python dict insertion order.
        report = (
            spectre.Machine(
                {"a": 1, "b": 2},
                transition=transition,
                events=lambda _s: ["noop"],
                phase=lambda _s: "same",
            )
            .verify(100)
            .assert_ok()
        )
        self.assertEqual(report.states_explored, 2)

        # Callers who want order-insensitive deduplication can opt in via state_key.
        keyed_report = (
            spectre.Machine(
                {"a": 1, "b": 2},
                transition=transition,
                events=lambda _s: ["noop"],
                phase=lambda _s: "same",
                state_key=lambda s: tuple(sorted(s.items())),
            )
            .verify(100)
            .assert_ok()
        )
        self.assertEqual(keyed_report.states_explored, 1)

    def test_python_exception_propagates_and_recovers(self):
        def exploding_transition(_state, _event):
            raise ValueError("boom from python")

        with self.assertRaisesRegex(ValueError, "boom from python"):
            spectre.Machine(
                {"x": 0},
                transition=exploding_transition,
                events=lambda _s: ["go"],
                phase=lambda _s: "p",
            ).verify()

        # Subsequent verification call must succeed (thread-local context cleaned up)
        report = (
            spectre.Machine(
                {"x": 0},
                transition=lambda s, _e: (s, []),
                events=lambda _s: ["noop"],
                phase=lambda _s: "p",
            )
            .verify()
            .assert_ok()
        )
        self.assertTrue(report.ok)

        # Non-bool/str invariant return raises TypeError
        with self.assertRaises(TypeError):
            spectre.Machine(
                {"x": 0},
                transition=lambda s, _e: (s, []),
                events=lambda _s: [],
                phase=lambda _s: "p",
            ).invariant("bad_ret", lambda _s: 12345).verify()

    def test_str_formatting_for_report_and_violation(self):
        ok_report = (
            spectre.Machine(
                make_payment_init(),
                transition=payment_transition,
                events=payment_events,
                phase=payment_phase,
            )
            .invariant(
                "refund_lte_captured",
                lambda s: True
                if s["refunded"] <= s["captured"]
                else f"over-refunded: {s['refunded']} > {s['captured']}",
            )
            .verify()
        )
        ok_text = str(ok_report)
        self.assertTrue(ok_text.startswith("PASS (exhaustive): "))
        self.assertIn("states,", ok_text)
        self.assertIn("transitions,", ok_text)
        self.assertIn("phases", ok_text)

        fail_report = (
            spectre.Machine(
                {"n": 0},
                transition=lambda s, ev: ({"n": s["n"] + 1} if ev == "inc" else s, []),
                events=lambda _s: ["inc"],
                phase=lambda s: "zero" if s["n"] == 0 else "pos",
            )
            .invariant("max_one", lambda s: True if s["n"] <= 1 else "n exceeded 1")
            .verify()
        )
        self.assertFalse(fail_report.ok)
        self.assertIsNotNone(fail_report.violation)
        fail_text = str(fail_report)
        self.assertEqual(fail_text, fail_report.format_pretty())
        self.assertTrue(fail_text.startswith("FAIL [invariant] max_one: n exceeded 1"))
        self.assertIn("init: {'n': 0} [phase: 'zero']", fail_text)
        self.assertIn("1. 'inc' -> {'n': 1} [phase: 'pos']", fail_text)
        self.assertIn("2. 'inc' -> {'n': 2} [phase: 'pos']  <-- violated `max_one`", fail_text)
        self.assertTrue(str(fail_report.violation).startswith("FAIL [invariant] max_one: n exceeded 1"))

    def test_assert_ok_transitions_explored_and_seed_index(self):
        # Passing exhaustive report returns self and exposes canonical transitions_explored.
        ok_report = (
            spectre.Machine(
                {"n": 0},
                transition=lambda s, _ev: ({"n": min(s["n"] + 1, 2)}, []),
                events=lambda _s: ["inc"],
                phase=lambda s: s["n"],
            )
            .verify(100)
        )
        self.assertIs(ok_report.assert_ok(), ok_report)
        self.assertIs(ok_report.assert_ok(exhaustive=True), ok_report)
        self.assertFalse(hasattr(ok_report, "transitions_" + "checked"))
        self.assertGreater(ok_report.transitions_explored, 0)

        # Truncated report fails default assert_ok() (exhaustive=True), passes assert_ok(exhaustive=False).
        bounded_report = spectre.Machine(
            {"n": 0},
            transition=lambda s, _ev: ({"n": s["n"] + 1}, []),
            events=lambda _s: ["inc"],
            phase=lambda s: s["n"],
        ).verify(3)
        self.assertIs(bounded_report.assert_ok(exhaustive=False), bounded_report)
        with self.assertRaisesRegex(
            AssertionError, "Spectre: exhaustive verification required"
        ):
            bounded_report.assert_ok()

        # A zero-budget run explored nothing, so even the bounded assertion must reject it
        # (matching Rust `assert_ok_bounded()`), while pure fuzz with the same budget passes.
        zero_model = spectre.Machine(
            {"n": 0},
            transition=lambda s, _ev: ({"n": s["n"] + 1}, []),
            events=lambda _s: ["inc"],
            phase=lambda s: s["n"],
        )
        zero_report = zero_model.verify(0)
        self.assertEqual(zero_report.states_explored, 0)
        for kwargs in ({}, {"exhaustive": False, "allow_lints": True}):
            with self.assertRaisesRegex(AssertionError, "explored 0 states"):
                zero_report.assert_ok(**kwargs)
        fuzzed = zero_model.verify(0, fuzz=spectre.FuzzOptions(iterations=4, max_steps=4, rng_seed=1))
        self.assertIs(fuzzed.assert_ok(exhaustive=False, allow_lints=True), fuzzed)

        # Failing report raises AssertionError with formatted violation trace and seed_index.
        fail_report = (
            spectre.Machine(
                {"n": 0, "bad": False},
                transition=lambda s, _ev: (
                    {"n": s["n"] + 1 if s["bad"] else 0, "bad": s["bad"]},
                    [],
                ),
                events=lambda _s: ["step"],
                phase=lambda s: (s["bad"], s["n"]),
            )
            .invariant("max_one", lambda s: s["n"] <= 1 or "n exceeded 1")
            .verify(100, seeds=[{"n": 0, "bad": False}, {"n": 0, "bad": True}])
        )
        self.assertFalse(fail_report.ok)
        self.assertIsNotNone(fail_report.violation)
        self.assertEqual(fail_report.violation.seed_index, 1)
        with self.assertRaises(AssertionError) as ctx:
            fail_report.assert_ok()
        msg = str(ctx.exception)
        self.assertIn("FAIL [invariant] max_one: n exceeded 1", msg)
        self.assertIn("seed #1", msg)
        self.assertIn("1. 'step'", msg)
        self.assertIn("2. 'step'", msg)
        self.assertIn("<-- violated `max_one`", msg)

    def test_model_runner_and_replay_with_callable_and_static_events(self):
        # 1. Machine with callable events
        model = spectre.Machine(
            make_payment_init(100),
            payment_transition,
            payment_events,
            phase=payment_phase,
            terminal=payment_is_terminal,
        ).invariant(
            "refunded_le_captured",
            lambda s: s["refunded"] <= s["captured"] or "refunded exceeded captured",
        )
        report = model.verify().assert_ok()
        self.assertEqual(report.phases_reached, 5)

        # Machine.replay accumulates effects across all replayed steps using self.init
        final_state, effects = model.replay(
            [
                {"type": "authorize"},
                {"type": "capture", "amount": 50},
                {"type": "refund", "amount": 50},
            ],
        )
        self.assertEqual(final_state["status"], "refunded")
        self.assertEqual(len(effects), 3)
        self.assertEqual(effects[0]["effect"], "hold_funds")
        self.assertEqual(effects[1]["effect"], "settle_funds")
        self.assertEqual(effects[2]["effect"], "issue_refund")

        # Empty replay checks initial invariants and returns (init, [])
        empty_state, empty_fx = model.replay([])
        self.assertEqual(empty_state["status"], "pending")
        self.assertEqual(empty_fx, [])

        # 2. Machine with static events list (and snapshot safety against caller mutation)
        static_evs = ["inc", "dec"]
        counter_model = spectre.Machine(
            {"n": 0},
            lambda s, ev: (
                {"n": min(s["n"] + 1, 3) if ev == "inc" else max(s["n"] - 1, 0)},
                [ev],
            ),
            static_evs,
            phase=lambda s: s["n"],
        ).invariant("in_bounds", lambda s: 0 <= s["n"] <= 3 or "out of bounds")
        static_evs.clear()
        counter_report = counter_model.verify().assert_ok()
        self.assertEqual(counter_report.states_explored, 4)

        # Static tuple also works; string is rejected
        tuple_model = spectre.Machine(
            0,
            lambda s, ev: (s + ev if s + ev <= 2 else s, []),
            (1,),
            phase=lambda s: s,
        )
        tuple_model.verify().assert_ok()
        with self.assertRaises(TypeError):
            spectre.Machine(0, lambda s, ev: (s, []), "not_a_list", phase=lambda s: s)

        # 3. Actor: checks initial invariants, steps, and leaves state unchanged on violation
        buggy_model = (
            spectre.Machine(
                make_payment_init(100),
                buggy_payment_transition,
                payment_events,
                phase=payment_phase,
            )
            .invariant(
                "refunded_le_captured",
                lambda s: s["refunded"] <= s["captured"] or "refunded exceeded captured",
            )
            .pre(
                "positive_amount",
                lambda _s, ev: ev.get("amount", 1) > 0 or "amount must be positive",
            )
            .post(
                "capture_emits_effect",
                lambda _prev, ev, _nxt, fx: (
                    ev["type"] != "capture" or len(fx) > 0 or "capture must emit effect"
                ),
            )
        )

        # Invalid initial state fails immediately
        with self.assertRaisesRegex(AssertionError, r"FAIL \[invariant\] refunded_le_captured"):
            buggy_model.actor(
                init={"status": "captured", "amount": 100, "captured": 10, "refunded": 20},
                check_rules=True,
            )

        actor = buggy_model.actor(check_rules=True)
        self.assertIsInstance(actor, spectre.Actor)
        self.assertEqual(actor.phase, "pending")
        self.assertEqual(actor.trace, [])

        o1 = actor.step({"type": "authorize"})
        self.assertTrue(o1.accepted)
        self.assertEqual(o1.state["status"], "authorized")
        self.assertEqual(len(o1.effects), 1)
        o2 = actor.step({"type": "capture", "amount": 50})
        self.assertTrue(o2.accepted)
        self.assertEqual(o2.state["captured"], 50)

        # Trace property returns a defensive copy
        trace_copy = actor.trace
        trace_copy.append({"type": "tamper"})
        self.assertEqual(len(actor.trace), 2)

        # Pre-condition failure leaves state and trace unchanged
        with self.assertRaisesRegex(AssertionError, r"FAIL \[pre\] positive_amount"):
            actor.step({"type": "refund", "amount": 0})
        self.assertEqual(actor.state["refunded"], 0)
        self.assertEqual(len(actor.trace), 2)

        # Invariant failure leaves state and trace unchanged and reports full trace (3 steps)
        with self.assertRaises(AssertionError) as inv_ctx:
            actor.step({"type": "refund", "amount": 100})
        self.assertIn("FAIL [invariant] refunded_le_captured: refunded exceeded captured", str(inv_ctx.exception))
        self.assertIn("trace (3 steps):", str(inv_ctx.exception))
        self.assertEqual(actor.state["refunded"], 0)
        self.assertEqual(len(actor.trace), 2)

        # Subsequent valid step succeeds from preserved state
        o3 = actor.step({"type": "refund", "amount": 50})
        self.assertTrue(o3.accepted)
        self.assertEqual(o3.state["refunded"], 50)
        self.assertEqual(len(o3.effects), 1)
        self.assertEqual(len(actor.trace), 3)

        # Replay fails on buggy trace with AssertionError
        with self.assertRaisesRegex(AssertionError, r"FAIL \[invariant\] refunded_le_captured"):
            buggy_model.replay(
                [
                    {"type": "authorize"},
                    {"type": "capture", "amount": 50},
                    {"type": "refund", "amount": 100},
                ],
            )

    def test_runner_bounded_history_and_transactional_preview_commit(self):
        def transition(s: dict, ev: str) -> tuple[dict, list[str]]:
            if ev == "inc":
                return {"count": s["count"] + 1}, ["inc_fx"]
            if ev == "dec":
                return {"count": s["count"] - 1}, ["dec_fx"]
            return {"count": -1}, []

        model = spectre.Machine(
            {"count": 0},
            transition,
            ["inc", "dec", "bad"],
            phase=lambda s: "Valid" if s["count"] >= 0 else "Invalid",
        ).invariant("non_negative", lambda s: s["count"] >= 0)

        # history_limit=0 disables history recording
        no_hist = model.actor(history_limit=0)
        no_hist.step("inc")
        no_hist.step("inc")
        self.assertEqual(no_hist.state["count"], 2)
        self.assertEqual(no_hist.trace, [])

        # Bounded history_limit retains only the last N events
        bounded = model.actor(history_limit=2)
        bounded.step("inc")
        bounded.step("inc")
        bounded.step("dec")
        self.assertEqual(bounded.state["count"], 1)
        self.assertEqual(bounded.trace, ["inc", "dec"])

        # Transactional preview -> commit / rollback + validate
        tx = model.actor(init={"count": 5}, check_rules=True)
        prev = tx.state
        p1 = tx.preview("inc")
        self.assertTrue(p1.accepted)
        self.assertEqual(p1.next, {"count": 6})
        self.assertEqual(p1.effects, ["inc_fx"])
        self.assertEqual(p1.event, "inc")
        self.assertEqual(p1.revision, 0)
        # 2-tuple unpacking still works
        nxt, fx = p1
        self.assertEqual(nxt, {"count": 6})
        self.assertEqual(fx, ["inc_fx"])
        # preview must not mutate state or trace
        self.assertEqual(tx.state, {"count": 5})
        self.assertEqual(tx.trace, [])

        tx.commit(p1)
        self.assertEqual(tx.state, {"count": 6})
        self.assertEqual(tx.trace, ["inc"])

        # Second preview + commit records both events and produces replayable violation trace
        p2 = tx.preview("inc")
        self.assertEqual(p2.revision, 1)
        tx.commit(p2)
        self.assertEqual(tx.state, {"count": 7})
        self.assertEqual(tx.trace, ["inc", "inc"])

        with self.assertRaisesRegex(
            AssertionError,
            r"FAIL \[invariant\] non_negative[\s\S]*1\. 'inc'[\s\S]*2\. 'inc'[\s\S]*3\. 'bad'",
        ):
            tx.preview("bad")
        self.assertEqual(tx.state, {"count": 7})

        # Replay from init matches the 2 preview+commit steps
        replayed_out = model.actor(init={"count": 5}).step("inc")
        self.assertEqual(replayed_out.state, {"count": 6})
        replay_actor = model.actor(init={"count": 5})
        for ev in tx.trace:
            replay_actor.step(ev)
        self.assertEqual(replay_actor.state, tx.state)

        # Stale preview must be rejected by commit, and rollback must clear trace history
        stale = tx.preview("dec")
        tx.rollback(prev)
        self.assertEqual(tx.state, {"count": 5})
        self.assertEqual(tx.trace, [])
        with self.assertRaisesRegex(ValueError, r"stale Preview"):
            tx.commit(stale)

        # Preview from a different Actor (even at matching revision 0) must be rejected
        r1 = model.actor(init={"count": 5})
        r2 = model.actor(init={"count": 5})
        foreign_preview = r1.preview("inc")
        with self.assertRaisesRegex(ValueError, r"different Actor"):
            r2.commit(foreign_preview)
        self.assertEqual(r2.state, {"count": 5})
        self.assertEqual(r2.trace, [])

        # Post-rollback steps and violations must only contain post-rollback events
        tx.step("dec")
        self.assertEqual(tx.trace, ["dec"])
        with self.assertRaisesRegex(
            AssertionError,
            r"FAIL \[invariant\] non_negative[\s\S]*trace \(2 steps\):[\s\S]*1\. 'dec'[\s\S]*2\. 'bad'",
        ):
            tx.preview("bad")

        # history_limit is respected by commit
        bounded_tx = model.actor(init={"count": 5}, history_limit=1)
        bp1 = bounded_tx.preview("inc")
        bounded_tx.commit(bp1)
        bp2 = bounded_tx.preview("dec")
        bounded_tx.commit(bp2)
        self.assertEqual(bounded_tx.trace, ["dec"])

        tx.validate({"count": 0})
        with self.assertRaisesRegex(AssertionError, r"FAIL \[invariant\] non_negative"):
            tx.validate({"count": -1})

        # Like Rust, an actor skips rule checks unless asked: check_rules defaults to False
        unchecked = model.actor()
        nxt_bad, _ = unchecked.preview("bad")
        self.assertEqual(nxt_bad, {"count": -1})
        out_bad = unchecked.step("bad")
        self.assertTrue(out_bad.accepted)
        self.assertEqual(out_bad.state, {"count": -1})


class TestAsyncioDriver(unittest.IsolatedAsyncioTestCase):
    @staticmethod
    def _counter_transition(state: dict, event: dict) -> tuple[dict, list[dict]]:
        if state["done"]:
            return state, []
        nxt = dict(state)
        fx: list[dict] = []
        kind = event["type"]
        if kind == "tick":
            nxt["count"] += 1
            if nxt["count"] >= nxt["target"]:
                nxt["done"] = True
                fx.append({"type": "done", "count": nxt["count"]})
        elif kind == "step":
            nxt["count"] += event["n"]
            if nxt["count"] < nxt["target"]:
                fx.append({"type": "followup", "n": 1})
            else:
                nxt["done"] = True
                fx.append({"type": "done", "count": nxt["count"]})
        return nxt, fx

    @staticmethod
    def _is_terminal(state: dict) -> bool:
        return bool(state["done"])

    async def test_step_async_sync_and_async_handlers_with_followups(self):
        # Sync effect handler returning follow-up events
        seen_sync: list[dict] = []
        driver = spectre.AsyncioDriver(
            {"count": 0, "target": 3, "done": False},
            self._counter_transition,
            terminal=self._is_terminal,
        )
        out = driver.step({"type": "tick"})
        self.assertTrue(out.accepted)
        self.assertEqual(out.effects, [])
        self.assertEqual(driver.state["count"], 1)

        def sync_handler(effect: dict) -> list[dict]:
            seen_sync.append(effect)
            if effect["type"] == "followup":
                return [{"type": "step", "n": effect["n"]}]
            return [{"type": "tick"}]  # ignored once terminal

        await driver.step_async({"type": "step", "n": 1}, sync_handler)
        self.assertTrue(driver.is_terminal)
        self.assertEqual(driver.state["count"], 3)
        self.assertEqual(
            seen_sync,
            [{"type": "followup", "n": 1}, {"type": "done", "count": 3}],
        )

        # Async effect handler returning follow-up events
        seen_async: list[dict] = []
        driver2 = spectre.AsyncioDriver(
            {"count": 0, "target": 2, "done": False},
            self._counter_transition,
            terminal=self._is_terminal,
        )

        async def async_handler(effect: dict) -> list[dict]:
            await asyncio.sleep(0)
            seen_async.append(effect)
            if effect["type"] == "followup":
                return [{"type": "step", "n": effect["n"]}]
            return []

        await driver2.step_async({"type": "step", "n": 1}, async_handler)
        self.assertTrue(driver2.is_terminal)
        self.assertEqual(driver2.state["count"], 2)
        self.assertEqual(
            seen_async,
            [{"type": "followup", "n": 1}, {"type": "done", "count": 2}],
        )

    async def test_step_async_enforces_max_effect_steps(self):
        driver = spectre.AsyncioDriver(
            0,
            lambda s, _ev: (s + 1, ["again"]),
            max_effect_steps=3,
        )
        with self.assertRaisesRegex(RuntimeError, r"AsyncioDriver: max_effect_steps \(3\) exceeded"):
            await driver.step_async("loop", lambda _fx: ["loop"])

        with self.assertRaises(ValueError):
            spectre.AsyncioDriver(0, lambda s, _ev: (s, []), max_effect_steps=-1)

    async def test_run_on_tick_reaches_terminal(self):
        queue: asyncio.Queue[dict | None] = asyncio.Queue()
        seen: list[dict] = []

        async def handle(effect: dict) -> list[dict]:
            seen.append(effect)
            return []

        driver = spectre.AsyncioDriver(
            {"count": 0, "target": 3, "done": False},
            self._counter_transition,
            terminal=self._is_terminal,
        ).on_tick(0.01, lambda: {"type": "tick"})

        final_state = await driver.run(queue, handle)
        self.assertEqual(final_state, {"count": 3, "target": 3, "done": True})
        self.assertEqual(seen, [{"type": "done", "count": 3}])

    async def test_run_exits_on_none_sentinel_and_already_terminal(self):
        queue: asyncio.Queue[dict | None] = asyncio.Queue()
        await queue.put({"type": "tick"})
        await queue.put({"type": "tick"})
        await queue.put(None)

        driver = spectre.AsyncioDriver(
            {"count": 0, "target": 10, "done": False},
            self._counter_transition,
            terminal=self._is_terminal,
        )
        final_state = await driver.run(queue, lambda _fx: [])
        self.assertEqual(final_state, {"count": 2, "target": 10, "done": False})

        # Already-terminal initial state returns immediately without waiting on queue
        term_driver = spectre.AsyncioDriver(
            {"count": 5, "target": 5, "done": True},
            self._counter_transition,
            terminal=self._is_terminal,
        ).on_tick(60.0, lambda: {"type": "tick"})
        empty_queue: asyncio.Queue[dict | None] = asyncio.Queue()
        self.assertEqual(
            await term_driver.run(empty_queue, lambda _fx: []),
            {"count": 5, "target": 5, "done": True},
        )


class TestTransitionNoneRejection(unittest.TestCase):
    def test_transition_returning_none_works_in_verify_runner_and_checks_post(self):
        def transition(state: tuple[str, int], ev: str):
            phase, n = state
            if phase == "open" and ev == "inc" and n < 2:
                return (("open", n + 1), ["inc_fx"])
            if phase == "open" and ev == "close":
                return (("closed", n), [])
            return None

        model = spectre.Machine(
            init=("open", 0),
            transition=transition,
            events=lambda _s: ["inc", "close", "ignored"],
            phase=lambda s: s[0],
            terminal=lambda s: s[0] == "closed",
        ).invariant("bounded", lambda s: s[1] <= 2)

        rep = model.verify(100)
        self.assertTrue(rep.ok)
        self.assertTrue(rep.exhaustive)
        self.assertEqual(rep.states_explored, 6)
        self.assertEqual(rep.transitions_explored, 5)

        actor = model.actor()
        out = actor.step("ignored")
        self.assertFalse(out.accepted)
        self.assertEqual(out.state, ("open", 0))
        self.assertEqual(out.effects, [])
        out = actor.step("inc")
        self.assertTrue(out.accepted)
        self.assertEqual(out.state, ("open", 1))
        self.assertEqual(out.effects, ["inc_fx"])

        # Soundness: post rules still run when transition returns None
        strict = model.post(
            "must_handle_ignored",
            lambda prev, ev, nxt, _fx: ev != "ignored" or nxt != prev,
        )
        rep_fail = strict.verify(100)
        self.assertFalse(rep_fail.ok)
        self.assertEqual(rep_fail.violation.kind, "post")
        self.assertEqual(rep_fail.violation.rule, "must_handle_ignored")
        with self.assertRaises(AssertionError):
            strict.actor(check_rules=True).step("ignored")

    def test_empty_exploration_lint_without_state_key(self) -> None:
        empty_model = spectre.Machine(
            init="idle",
            transition=lambda s, _ev: (s, []),
            events=lambda _s: [],
            phase=lambda s: s,
        )
        rep = empty_model.verify(100)
        self.assertTrue(rep.ok)
        self.assertEqual(rep.transitions_explored, 0)
        self.assertTrue(rep.has_lints())
        self.assertEqual([w.rule for w in rep.lints], ["empty_exploration"])
        with self.assertRaisesRegex(AssertionError, r"empty_exploration"):
            rep.assert_ok()

        # Terminal initial state must NOT emit empty_exploration
        term_model = spectre.Machine(
            init="done",
            transition=lambda s, _ev: (s, []),
            events=lambda _s: [],
            phase=lambda s: s,
            terminal=lambda s: s == "done",
        )
        term_rep = term_model.verify(100)
        self.assertTrue(term_rep.ok)
        self.assertFalse(term_rep.has_lints())
        term_rep.assert_ok()

    def test_canonicalize_preserves_dict_insertion_order(self) -> None:
        def transition(s: dict, ev: str) -> tuple[dict, list]:
            if ev == "ab":
                return ({"a": 1, "b": 1}, [])
            if ev == "ba":
                return ({"b": 1, "a": 1}, [])
            if ev == "boom":
                if list(s.keys()) == ["b", "a"]:
                    return ({"boom": True}, [])
                return (s, [])
            return (s, [])

        model = spectre.Machine(
            init={},
            transition=transition,
            events=lambda _s: ["ab", "ba", "boom"],
            phase=lambda s: "boom" if "boom" in s else "ok",
        ).invariant("no_boom", lambda s: "boom" not in s)

        rep = model.verify(100)
        self.assertFalse(rep.ok)
        self.assertIsNotNone(rep.violation)
        self.assertEqual(rep.violation.rule, "no_boom")
        self.assertEqual(rep.violation.trace, ["ba", "boom"])

    def test_in_place_state_mutation_raises_value_error(self) -> None:
        # 1. Batched fast path (default BFS): `s[e] += 1; return s, []`
        def mutating_transition(s: list[int], e: int) -> tuple[list[int], list]:
            s[e] += 1
            return s, []

        model = spectre.Machine(
            init=[0, 0],
            transition=mutating_transition,
            events=lambda _s: [0, 1],
            phase=lambda s: tuple(s),
        ).invariant("bounded", lambda s: s[0] < 5 and s[1] < 5)

        with self.assertRaisesRegex(ValueError, r"mutated input state in place"):
            model.verify(100)

        # 2. Rust BFS / keyed path (`state_key`)
        keyed_model = spectre.Machine(
            init=[0, 0],
            transition=mutating_transition,
            events=lambda _s: [0, 1],
            phase=lambda s: tuple(s),
            state_key=lambda s: tuple(s),
        )
        with self.assertRaisesRegex(ValueError, r"mutated input state in place"):
            keyed_model.verify(100)

        # 3. Self-canceling mutation across events (+1 then -1)
        def canceling_transition(s: dict, e: int) -> tuple[dict, list]:
            s["x"] += e
            return s, []

        cancel_model = spectre.Machine(
            init={"x": 0},
            transition=canceling_transition,
            events=lambda _s: [1, -1],
            phase=lambda s: s["x"],
        )
        with self.assertRaisesRegex(ValueError, r"mutated input state in place"):
            cancel_model.verify(100)

    def test_distinct_namedtuple_classes_never_collide(self) -> None:
        from typing import NamedTuple

        class SafeState(NamedTuple):
            x: int

        class ArmedState(NamedTuple):
            x: int

        class BoomState(NamedTuple):
            x: int

        def transition(s, ev: str):
            if ev == "go_safe" and s == SafeState(0):
                return SafeState(1), []
            if ev == "go_armed" and s == SafeState(0):
                return ArmedState(1), []
            if ev == "step" and isinstance(s, ArmedState):
                return BoomState(s.x), []
            return None

        model = spectre.Machine(
            init=SafeState(0),
            transition=transition,
            events=lambda _s: ["go_safe", "go_armed", "step"],
            phase=lambda s: type(s).__name__,
        ).invariant("no_boom", lambda s: not isinstance(s, BoomState))

        rep = model.verify(100)
        self.assertFalse(rep.ok)
        self.assertIsNotNone(rep.violation)
        self.assertEqual(rep.violation.rule, "no_boom")
        self.assertEqual(rep.violation.trace, ["go_armed", "step"])

    def test_enum_states_supported(self) -> None:
        import enum

        class Door(enum.Enum):
            LOCKED = 1
            OPEN = 2
            BROKEN = 3

        def transition(s: Door, ev: str):
            if s is Door.LOCKED and ev == "unlock":
                return Door.OPEN, []
            if s is Door.OPEN and ev == "lock":
                return Door.LOCKED, []
            if s is Door.OPEN and ev == "slam":
                return Door.BROKEN, []
            return None

        model = spectre.Machine(
            init=Door.LOCKED,
            transition=transition,
            events=lambda _s: ["unlock", "lock", "slam"],
            phase=lambda s: s,
            terminal=lambda s: s is Door.BROKEN,
        )
        rep = model.verify(100).assert_ok()
        self.assertTrue(rep.exhaustive)
        self.assertEqual(rep.states_explored, 3)
        self.assertEqual(rep.phases_reached, 3)
        self.assertEqual(set(rep.reached_phases), {Door.LOCKED, Door.OPEN, Door.BROKEN})
        self.assertIn("PASS (exhaustive)", rep.format_pretty())
        self.assertIn("states_explored", rep.format_json())

        # Distinct Enum classes with identical member names must not collide
        class ColorA(enum.Enum):
            RED = 1

        class ColorB(enum.Enum):
            RED = 1

        enum_collision = spectre.Machine(
            init=ColorA.RED,
            transition=lambda s, ev: (ColorB.RED, []) if ev == "swap" and s is ColorA.RED else None,
            events=lambda _s: ["swap"],
            phase=lambda s: s,
        ).invariant("stay_a", lambda s: s is ColorA.RED)
        rep_fail = enum_collision.verify(100)
        self.assertFalse(rep_fail.ok)
        self.assertEqual(rep_fail.violation.rule, "stay_a")

    def test_fast_path_shrinking_respects_enabled_events(self):
        # 'fire' is NOT enabled in 'safe', even though transition('safe', 'fire')
        # would directly produce 'exploded'. Shrinking must keep ['arm', 'fire'].
        def transition(s: str, ev: str):
            if s == "safe" and ev == "arm":
                return "armed", []
            if ev == "fire":
                return "exploded", []
            return None

        def events(s: str):
            if s == "safe":
                return ["arm"]
            if s == "armed":
                return ["fire"]
            return []

        model = spectre.Machine(
            init="safe",
            transition=transition,
            events=events,
            phase=lambda s: s,
        ).invariant("no_explosion", lambda s: s != "exploded")

        rep = model.verify(100)
        self.assertFalse(rep.ok)
        self.assertEqual(rep.violation.rule, "no_explosion")
        self.assertEqual(rep.violation.trace, ["arm", "fire"])

    def test_max_depth_dead_end_parity(self):
        # State "leaf" at depth 1 has no events (non-terminal dead end),
        # while state "cont" at depth 1 has events (stopped by max_depth, not a dead end).
        def transition(s: str, ev: str):
            if s == "start" and ev == "to_leaf":
                return "leaf", []
            if s == "start" and ev == "to_cont":
                return "cont", []
            if s == "cont" and ev == "step":
                return "next", []
            return None

        def events(s: str):
            if s == "start":
                return ["to_leaf", "to_cont"]
            if s == "cont":
                return ["step"]
            return []

        model = spectre.Machine(
            init="start",
            transition=transition,
            events=events,
            phase=lambda s: s,
        )
        rep = model.verify(100, max_depth=1)
        self.assertTrue(rep.ok)
        self.assertFalse(rep.exhaustive)
        self.assertEqual(rep.dead_end_states, 1)

    def test_allow_phase_transitions_matches_rust_on_same_phase_steps(self):
        # Effect-emitting A -> A must fail when only [("A", "B")] is allowed
        m_effect = spectre.Machine(
            init="A",
            transition=lambda s, ev: ("A", ["ping"]) if (s == "A" and ev == "emit") else (("B", []) if (s == "A" and ev == "go") else None),
            events=lambda s: ["emit", "go"] if s == "A" else [],
            phase=lambda s: s,
        ).allow_phase_transitions([("A", "B")])
        rep_effect = m_effect.verify(100)
        self.assertFalse(rep_effect.ok)
        assert rep_effect.violation is not None
        self.assertEqual(rep_effect.violation.kind, "post")
        self.assertEqual(rep_effect.violation.rule, "allow_phase_transitions")
        self.assertEqual(rep_effect.violation.trace, ["emit"])

        # Rejected event in A (returns None -> post sees A -> A) must fail when only [("A", "B")] is allowed
        m_reject = spectre.Machine(
            init="A",
            transition=lambda s, ev: ("B", []) if (s == "A" and ev == "go") else None,
            events=lambda s: ["noop", "go"] if s == "A" else [],
            phase=lambda s: s,
        ).allow_phase_transitions([("A", "B")])
        rep_reject = m_reject.verify(100)
        self.assertFalse(rep_reject.ok)
        assert rep_reject.violation is not None
        self.assertEqual(rep_reject.violation.kind, "post")
        self.assertEqual(rep_reject.violation.rule, "allow_phase_transitions")
        self.assertEqual(rep_reject.violation.trace, ["noop"])

    def test_runner_detects_in_place_state_mutation(self):
        def mutating_transition(s, ev):
            s["count"] += 1
            return s, []

        model = spectre.Machine(
            init={"count": 0},
            transition=mutating_transition,
            events=["inc"],
            phase=lambda s: "ok",
        )
        r = model.actor()
        with self.assertRaisesRegex(ValueError, "mutated input state in place"):
            r.preview("inc")
        r2 = model.actor(init={"count": 0})
        with self.assertRaisesRegex(ValueError, "mutated input state in place"):
            r2.step("inc")


class TestActorOnCommitAndPendingEffects(unittest.IsolatedAsyncioTestCase):
    def _make_model(self) -> spectre.Machine:
        def transition(s: dict, ev: str):
            if s["done"]:
                return None
            if ev == "emit_two":
                return ({"step": s["step"] + 1, "done": False}, ["eff1", "eff2"])
            if ev == "finish":
                return ({"step": s["step"] + 1, "done": True}, [])
            return None

        return spectre.Machine(
            init={"step": 0, "done": False},
            transition=transition,
            events=["emit_two", "finish"],
            phase=lambda s: "done" if s["done"] else "active",
            terminal=lambda s: s["done"],
        )

    async def test_on_commit_error_leaves_state_untouched_and_skips_handle(self) -> None:
        model = self._make_model()

        class FailingCommitDriver:
            def __init__(self) -> None:
                self.events = ["emit_two"]
                self.handled: list[str] = []

            def next_event(self, _state: dict):
                return self.events.pop(0) if self.events else None

            async def on_commit(self, _next_state: dict, _effects: list[str]) -> None:
                raise RuntimeError("db commit failed")

            def handle(self, effect: str):
                self.handled.append(effect)
                return []

        driver = FailingCommitDriver()
        actor = model.actor(driver)
        with self.assertRaisesRegex(RuntimeError, "db commit failed"):
            await actor.run()

        self.assertEqual(actor.state, {"step": 0, "done": False})
        self.assertEqual(actor.pending_effects, [])
        self.assertEqual(driver.handled, [])

    async def test_on_commit_runs_before_handle_with_exact_batch(self) -> None:
        model = self._make_model()

        class OrderingDriver:
            def __init__(self) -> None:
                self.events = ["emit_two", "finish"]
                self.log: list[str] = []

            def next_event(self, _state: dict):
                return self.events.pop(0) if self.events else None

            def on_commit(self, next_state: dict, effects: list[str]) -> None:
                self.log.append(f"commit:{next_state['step']}:{effects}")

            def handle(self, effect: str):
                self.log.append(f"handle:{effect}")
                return []

        driver = OrderingDriver()
        actor = model.actor(driver)
        final_state = await actor.run()
        self.assertEqual(final_state, {"step": 2, "done": True})
        self.assertEqual(actor.pending_effects, [])
        self.assertEqual(
            driver.log,
            [
                "commit:1:['eff1', 'eff2']",
                "handle:eff1",
                "handle:eff2",
                "commit:2:[]",
            ],
        )

    async def test_error_and_cancellation_preserve_pending_effects_for_resume(self) -> None:
        model = self._make_model()

        # 1. Error during eff1 leaves eff2 in pending_effects
        class FlakyDriver:
            def __init__(self) -> None:
                self.events = ["emit_two"]
                self.fail_first = True
                self.handled: list[str] = []

            def next_event(self, _state: dict):
                return self.events.pop(0) if self.events else None

            def handle(self, effect: str):
                if self.fail_first and effect == "eff1":
                    self.fail_first = False
                    raise RuntimeError("boom on eff1")
                self.handled.append(effect)
                return ["finish"] if effect == "eff2" else []

        flaky = FlakyDriver()
        actor1 = model.actor(flaky)
        with self.assertRaisesRegex(RuntimeError, "boom on eff1"):
            await actor1.run()
        self.assertEqual(actor1.state, {"step": 1, "done": False})
        self.assertEqual(actor1.pending_effects, ["eff2"])

        final1 = await actor1.run()
        self.assertEqual(final1, {"step": 2, "done": True})
        self.assertEqual(actor1.pending_effects, [])
        self.assertEqual(flaky.handled, ["eff2"])

        # 2. Task cancellation while awaiting eff1 leaves eff2 in pending_effects
        started = asyncio.Event()

        class CancellableDriver:
            def __init__(self) -> None:
                self.events = ["emit_two"]
                self.handled: list[str] = []

            def next_event(self, _state: dict):
                return self.events.pop(0) if self.events else None

            async def handle(self, effect: str):
                if effect == "eff1":
                    started.set()
                    await asyncio.sleep(10)
                self.handled.append(effect)
                return []

        cancellable = CancellableDriver()
        actor2 = model.actor(cancellable)
        task = asyncio.create_task(actor2.run())
        await started.wait()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

        self.assertEqual(actor2.state, {"step": 1, "done": False})
        self.assertEqual(actor2.pending_effects, ["eff2"])

        final2 = await actor2.run()
        self.assertEqual(final2, {"step": 1, "done": False})
        self.assertEqual(actor2.pending_effects, [])
        self.assertEqual(cancellable.handled, ["eff2"])

    async def test_pending_events_preserved_across_effect_error_and_commit_retry(self) -> None:
        model = self._make_model()

        # 1. eff1 returns follow-up "finish", eff2 fails -> "finish" survives in pending_events
        class FollowUpFlakyDriver:
            def __init__(self) -> None:
                self.events = ["emit_two"]
                self.fail_second = True
                self.handled: list[str] = []

            def next_event(self, _state: dict):
                return self.events.pop(0) if self.events else None

            def handle(self, effect: str):
                if self.fail_second and effect == "eff2":
                    self.fail_second = False
                    raise RuntimeError("eff2 failed")
                self.handled.append(effect)
                return ["finish"] if effect == "eff1" else []

        driver1 = FollowUpFlakyDriver()
        actor1 = model.actor(driver1)
        with self.assertRaisesRegex(RuntimeError, "eff2 failed"):
            await actor1.run()
        self.assertEqual(actor1.state, {"step": 1, "done": False})
        self.assertEqual(actor1.pending_effects, [])
        self.assertEqual(actor1.pending_events, ["finish"])

        final1 = await actor1.run()
        self.assertEqual(final1, {"step": 2, "done": True})
        self.assertEqual(actor1.pending_events, [])

        # 2. Failed on_commit preserves triggering event in pending_events for retry
        class FlakyCommitDriver:
            def __init__(self) -> None:
                self.events = ["emit_two"]
                self.fail_commit = True
                self.handled: list[str] = []

            def next_event(self, _state: dict):
                return self.events.pop(0) if self.events else None

            async def on_commit(self, _next_state: dict, _effects: list[str]) -> None:
                if self.fail_commit:
                    self.fail_commit = False
                    raise RuntimeError("transient commit error")

            def handle(self, effect: str):
                self.handled.append(effect)
                return ["finish"] if effect == "eff2" else []

        driver2 = FlakyCommitDriver()
        actor2 = model.actor(driver2)
        with self.assertRaisesRegex(RuntimeError, "transient commit error"):
            await actor2.run()
        self.assertEqual(actor2.state, {"step": 0, "done": False})
        self.assertEqual(actor2.pending_events, ["emit_two"])

        final2 = await actor2.run()
        self.assertEqual(final2, {"step": 2, "done": True})
        self.assertEqual(actor2.pending_events, [])
        self.assertEqual(driver2.handled, ["eff1", "eff2"])

    async def test_concurrent_actor_run_raises_runtime_error(self) -> None:
        model = self._make_model()
        entered = asyncio.Event()
        release = asyncio.Event()

        class BlockingDriver:
            def __init__(self) -> None:
                self.events = ["emit_two"]

            def next_event(self, _state: dict):
                return self.events.pop(0) if self.events else None

            async def handle(self, effect: str):
                if effect == "eff1":
                    entered.set()
                    await release.wait()
                return ["finish"] if effect == "eff2" else []

        actor = model.actor(BlockingDriver())
        task = asyncio.create_task(actor.run())
        await entered.wait()

        with self.assertRaisesRegex(RuntimeError, r"Actor\.run\(\) is already in progress"):
            await actor.run()

        release.set()
        final_state = await task
        self.assertEqual(final_state, {"step": 2, "done": True})

    async def test_max_effect_steps_preserves_all_follow_up_events_for_resume(self) -> None:
        def transition(state: dict, ev: int):
            if ev == 0:
                return state, ["emit_batch"]
            return {
                "total": state["total"] + ev,
                "processed": [*state["processed"], ev],
            }, []

        model = spectre.Machine(
            init={"total": 0, "processed": []},
            transition=transition,
            events=lambda _s: [],
            phase=lambda s: str(s["total"]),
        )

        class BatchFollowUpDriver:
            def __init__(self) -> None:
                self.events = [0]

            def next_event(self, _state: dict):
                return self.events.pop(0) if self.events else None

            def handle(self, effect: str):
                return [1, 2, 3, 4, 5] if effect == "emit_batch" else []

        actor = model.actor(BatchFollowUpDriver(), max_effect_steps=2)
        with self.assertRaisesRegex(RuntimeError, r"max_effect_steps \(2\) exceeded"):
            await actor.run()
        self.assertEqual(actor.pending_events, [1, 2, 3, 4, 5])

        final_state = await actor.run()
        self.assertEqual(final_state, {"total": 15, "processed": [1, 2, 3, 4, 5]})
        self.assertEqual(actor.pending_events, [])

    def test_post_accepted_skips_rejected_and_checks_accepted(self) -> None:
        def transition(s: dict, ev: str):
            if ev == "rejected":
                return None
            if s["n"] < 2:
                return {"n": s["n"] + 1}, ["step"]
            return None

        # Regular `post` runs on rejected `None` transitions and fails when requiring progress.
        regular_post_report = (
            spectre.Machine(
                {"n": 0},
                transition=transition,
                events=lambda _s: ["rejected", "accept"],
                phase=lambda s: "done" if s["n"] >= 2 else "active",
            )
            .post("must_advance", lambda prev, _ev, nxt, _fx: nxt["n"] > prev["n"])
            .verify()
        )
        self.assertFalse(regular_post_report.ok)
        assert regular_post_report.violation is not None
        self.assertEqual(regular_post_report.violation.kind, "post")
        self.assertEqual(regular_post_report.violation.rule, "must_advance")

        # `post_accepted` skips rejected `None` transitions and passes when accepted steps advance.
        pass_report = (
            spectre.Machine(
                {"n": 0},
                transition=transition,
                events=lambda _s: ["rejected", "accept"],
                phase=lambda s: "done" if s["n"] >= 2 else "active",
            )
            .post_accepted(
                "must_advance_when_accepted",
                lambda prev, _ev, nxt, _fx: nxt["n"] > prev["n"],
            )
            .verify()
        )
        self.assertTrue(pass_report.ok)
        self.assertEqual(pass_report.states_explored, 3)

        # `post_accepted` fails when an accepted transition violates it (both batched BFS and Rust BFS).
        fail_model = (
            spectre.Machine(
                {"n": 0},
                transition=transition,
                events=lambda _s: ["rejected", "accept"],
                phase=lambda s: "done" if s["n"] >= 2 else "active",
            )
            .post_accepted("no_reach_two", lambda _prev, _ev, nxt, _fx: nxt["n"] < 2)
        )
        fail_report = fail_model.verify()
        self.assertFalse(fail_report.ok)
        assert fail_report.violation is not None
        self.assertEqual(fail_report.violation.kind, "post")
        self.assertEqual(fail_report.violation.rule, "no_reach_two")
        self.assertGreater(fail_report.states_explored, 0)
        self.assertGreater(fail_report.transitions_explored, 0)

        # Rust BFS path (triggered by `in_phase`) also enforces `post_accepted` and reports non-zero stats.
        rust_bfs_fail = (
            spectre.Machine(
                {"n": 0},
                transition=transition,
                events=lambda _s: ["rejected", "accept"],
                phase=lambda s: "done" if s["n"] >= 2 else "active",
            )
            .in_phase("active", "non_neg", lambda s: s["n"] >= 0)
            .post_accepted("no_reach_two", lambda _prev, _ev, nxt, _fx: nxt["n"] < 2)
            .verify()
        )
        self.assertFalse(rust_bfs_fail.ok)
        assert rust_bfs_fail.violation is not None
        self.assertEqual(rust_bfs_fail.violation.kind, "post")
        self.assertEqual(rust_bfs_fail.violation.rule, "no_reach_two")
        self.assertGreater(rust_bfs_fail.states_explored, 0)
        self.assertGreater(rust_bfs_fail.transitions_explored, 0)

        # Actor also skips `post_accepted` on rejected `None` steps and enforces it on accepted steps.
        actor = fail_model.actor(check_rules=True)
        rej = actor.step("rejected")
        self.assertFalse(rej.accepted)
        acc = actor.step("accept")
        self.assertTrue(acc.accepted)
        with self.assertRaisesRegex(AssertionError, r"FAIL \[post\] no_reach_two"):
            actor.step("accept")

    async def test_actor_run_safety_guards(self) -> None:
        machine = (
            spectre.Machine(
                init={"n": 0, "done": False},
                transition=lambda s, ev: (
                    None
                    if ev == "noop"
                    else ({"n": s["n"] + 1, "done": False}, ["e1", "e2"])
                    if ev == "inc"
                    else ({"n": s["n"], "done": True}, [])
                ),
                events=["inc", "noop", "bad", "finish"],
                phase=lambda s: "done" if s["done"] else "open",
                terminal=lambda s: s["done"],
            )
            .pre("no_bad", lambda _s, ev: ev != "bad")
        )

        # 1. Rule violation during run() drops offending event instead of wedging future runs.
        events = ["bad", "noop", "finish"]

        class RecoverDriver:
            def next_event(self, _s: Any) -> Any:
                return events.pop(0) if events else None

            def handle(self, _fx: Any) -> None:
                return None

        actor = machine.actor(RecoverDriver(), check_rules=True)
        with self.assertRaisesRegex(AssertionError, r"FAIL \[pre\] no_bad"):
            await actor.run()
        self.assertEqual(actor.pending_events, [])
        final_state = await actor.run()
        self.assertTrue(final_state["done"])
        self.assertEqual(actor.trace, ["noop", "finish"])

        # 2. step/commit/rollback are rejected while run() is in progress.
        gate = asyncio.Event()
        entered = asyncio.Event()

        class GuardDriver:
            def __init__(self) -> None:
                self.sent = False

            async def next_event(self, _s: Any) -> Any:
                if self.sent:
                    return None
                self.sent = True
                entered.set()
                await gate.wait()
                return "finish"

            def handle(self, _fx: Any) -> None:
                return None

        guarded = machine.actor(GuardDriver())
        task = asyncio.create_task(guarded.run())
        await entered.wait()
        with self.assertRaisesRegex(RuntimeError, r"while run\(\) is in progress"):
            guarded.step("inc")
        with self.assertRaisesRegex(RuntimeError, r"while run\(\) is in progress"):
            guarded.rollback({"n": 0, "done": False})
        gate.set()
        await task

        # 3. rollback() clears pending_effects and pending_events.
        class FailFirstEffect:
            def __init__(self) -> None:
                self.sent = False

            def next_event(self, _s: Any) -> Any:
                if self.sent:
                    return None
                self.sent = True
                return "inc"

            def handle(self, fx: Any) -> None:
                if fx == "e1":
                    raise RuntimeError("boom")

        rb = machine.actor(FailFirstEffect())
        with self.assertRaisesRegex(RuntimeError, "boom"):
            await rb.run()
        self.assertEqual(rb.pending_effects, ["e2"])
        rb.rollback({"n": 0, "done": False})
        self.assertEqual(rb.pending_effects, [])
        self.assertEqual(rb.pending_events, [])

        # 4. Explicit-transition actor records trace during run().
        ev2 = ["inc", "noop"]

        class TraceDriver:
            def next_event(self, _s: Any) -> Any:
                return ev2.pop(0) if ev2 else None

            def handle(self, _fx: Any) -> None:
                return None

        explicit = spectre.Actor(
            0,
            TraceDriver(),
            transition=lambda s, e: (s + 1, []) if e == "inc" else None,
        )
        self.assertEqual(await explicit, 1)
        self.assertEqual(explicit.trace, ["inc", "noop"])

    def test_assume_filters_events_records_report_and_respects_reachability_and_fuzzing(self) -> None:
        def transition(s: dict[str, Any], ev: tuple[str, int]) -> tuple[dict[str, Any], list[Any]] | None:
            if s["done"]:
                return None
            kind, val = ev
            if kind == "add":
                return ({"level": s["level"] + val, "done": False}, [])
            if kind == "finish":
                return ({"level": s["level"], "done": True}, [])
            return None

        events = [("add", 1), ("add", 100), ("finish", 0)]
        init = {"level": 0, "done": False}

        # Without assume, ("add", 100) violates bounded_level.
        base = (
            spectre.Machine(
                init,
                transition,
                events,
                phase=lambda s: "done" if s["done"] else "open",
                terminal=lambda s: s["done"],
            )
            .invariant("bounded_level", lambda s: s["level"] <= 3)
        )
        self.assertFalse(base.verify(100).ok)

        # With assume (batched BFS path), out-of-bounds events are skipped and never reach pre/post.
        batched = (
            spectre.Machine(
                init,
                transition,
                events,
                phase=lambda s: "done" if s["done"] else "open",
                terminal=lambda s: s["done"],
            )
            .assume("small_step", lambda _s, ev: not (ev[0] == "add" and ev[1] > 1))
            .assume("below_cap", lambda s, ev: ev[0] != "add" or s["level"] < 3)
            .pre("never_sees_big_add", lambda _s, ev: not (ev[0] == "add" and ev[1] > 1))
            .post("post_never_sees_big_add", lambda _p, ev, _n, _fx: not (ev[0] == "add" and ev[1] > 1))
            .invariant("bounded_level", lambda s: s["level"] <= 3)
        )
        rep = batched.verify(100).assert_ok()
        self.assertEqual(rep.assumptions, ["small_step", "below_cap"])
        self.assertIn("Assumptions: small_step, below_cap", rep.format_pretty())
        self.assertIn('"assumptions":["small_step","below_cap"]', rep.format_json())

        # Rust BFS fallback path (can_always_reach) + fuzzing path.
        rust_path = (
            spectre.Machine(
                init,
                transition,
                events,
                phase=lambda s: "done" if s["done"] else "open",
                terminal=lambda s: s["done"],
            )
            .assume("small_step", lambda _s, ev: not (ev[0] == "add" and ev[1] > 1))
            .assume("below_cap", lambda s, ev: ev[0] != "add" or s["level"] < 3)
            .invariant("bounded_level", lambda s: s["level"] <= 3)
            .can_always_reach("can_finish", lambda s: s["done"])
            .warn_dead_ends()
        )
        rust_rep = rust_path.verify(100).assert_ok()
        self.assertEqual(rust_rep.assumptions, ["small_step", "below_cap"])

        fuzz_rep = rust_path.verify(0, fuzz=spectre.FuzzOptions(iterations=40, max_steps=12, rng_seed=7))
        self.assertTrue(fuzz_rep.ok)
        self.assertEqual(fuzz_rep.assumptions, ["small_step", "below_cap"])

        # Assuming away `finish` makes `can_always_reach("can_finish")` fail.
        blocked = (
            spectre.Machine(
                init,
                transition,
                events,
                phase=lambda s: "done" if s["done"] else "open",
                terminal=lambda s: s["done"],
            )
            .assume("no_finish", lambda _s, ev: ev[0] != "finish")
            .assume("below_cap", lambda s, ev: ev[0] != "add" or s["level"] < 2)
            .can_always_reach("can_finish", lambda s: s["done"])
        )
        blocked_rep = blocked.verify(100)
        self.assertFalse(blocked_rep.ok)
        self.assertEqual(blocked_rep.assumptions, ["no_finish", "below_cap"])
        self.assertIsNotNone(blocked_rep.violation)
        assert blocked_rep.violation is not None
        self.assertEqual(blocked_rep.violation.kind, "reachability")


@dataclass(frozen=True)
class _HiddenSeqMsg:
    """Two instances with different `seq` share one `repr`."""

    kind: str
    seq: int = field(repr=False)


class _ReprCollidingPayload:
    """Opaque payload: `repr` says nothing about `seq`."""

    def __init__(self, seq: int) -> None:
        self.seq = seq

    def __repr__(self) -> str:
        return "Payload()"


class TestSystemEnvelopeIdentity(unittest.TestCase):
    @staticmethod
    def _two_message_system(network: spectre.Network) -> spectre.System:
        def send(state: str, event: str):
            if state == "idle" and event == "go":
                return ("sent", [_HiddenSeqMsg("m", 1), _HiddenSeqMsg("m", 2)])
            return None

        sender = spectre.Machine(
            init="idle", transition=send, events=["go"], phase=lambda s: s
        )
        receiver = spectre.Machine(
            init=(),
            transition=lambda state, msg: (state + (msg.seq,), []),
            events=[],
            phase=lambda s: len(s),
        )
        return (
            spectre.System(network=network)
            .node("a", sender)
            .node("b", receiver)
            .route("a", lambda fx: [("b", fx)])
            .external("a", ["go"])
        )

    def test_reorder_explores_both_orders_of_dataclasses_with_hidden_fields(self) -> None:
        # Seeded bug: only the reordered delivery (seq 2 before seq 1) breaks the
        # invariant. Keying envelopes by `repr` made the two messages look identical,
        # so the second delivery order was never generated and this passed.
        system = self._two_message_system(spectre.Network(reorder=True)).invariant(
            "delivered_in_order",
            lambda s: s["nodes"]["b"]["state"] != (2, 1),
        )
        rep = system.verify(1000)
        self.assertFalse(rep.ok)
        assert rep.violation is not None
        self.assertEqual(rep.violation.rule, "delivered_in_order")

        # Both complete delivery orders are reachable.
        finals: set[tuple[int, ...]] = set()
        probe = self._two_message_system(spectre.Network(reorder=True)).invariant(
            "record",
            lambda s: finals.add(s["nodes"]["b"]["state"]) or True,
        )
        probe.verify(1000).assert_ok()
        self.assertIn((1, 2), finals)
        self.assertIn((2, 1), finals)

    def test_drop_and_duplicate_distinguish_dataclasses_with_hidden_fields(self) -> None:
        # Seeded bugs: losing seq 2 while seq 1 is still in flight, and duplicating
        # seq 2, are faults on the *second* envelope. With `repr` keys it looked like a
        # copy of the first, so neither fault was ever generated.
        def in_flight(s) -> list[int]:
            return sorted(env["event"].seq for env in s["network"])

        dropped = self._two_message_system(
            spectre.Network(reorder=True, drop_rate=0.5).max_faults(1)
        ).invariant(
            "seq_2_not_dropped_first",
            lambda s: not (s["nodes"]["b"]["state"] == () and in_flight(s) == [1]),
        )
        rep = dropped.verify(1000)
        self.assertFalse(rep.ok)
        assert rep.violation is not None
        self.assertEqual(rep.violation.rule, "seq_2_not_dropped_first")

        duplicated = self._two_message_system(
            spectre.Network(reorder=True, duplicate_rate=0.5).max_faults(1)
        ).invariant("seq_2_not_duplicated", lambda s: in_flight(s) != [1, 2, 2])
        rep = duplicated.verify(1000)
        self.assertFalse(rep.ok)
        assert rep.violation is not None
        self.assertEqual(rep.violation.rule, "seq_2_not_duplicated")

    def test_identical_structural_envelopes_are_still_deduplicated(self) -> None:
        from spectre.core.system import _envelope_dedup_keys, _is_duplicate_of_previous

        same = [
            {"from": "a", "to": "b", "event": _HiddenSeqMsg("m", 1)},
            {"from": "a", "to": "b", "event": _HiddenSeqMsg("m", 1)},
            {"from": "a", "to": "b", "event": _HiddenSeqMsg("m", 2)},
        ]
        keys = _envelope_dedup_keys(same)
        self.assertTrue(_is_duplicate_of_previous(keys, 1))
        self.assertFalse(_is_duplicate_of_previous(keys, 2))

    def test_dataclass_with_non_dataclass_base_is_never_deduplicated(self) -> None:
        import abc
        import array
        import datetime
        from typing import Generic, TypeVar

        from spectre.core.system import _canonical_value_key, _envelope_dedup_keys

        # `init=False` leaves construction to the native base, so the instances below
        # differ only in native state while fields and `repr` are identical.
        # The docstrings are load-bearing: without one, Python 3.9's `dataclass` builds
        # it from `inspect.signature(cls)`, which raises for these native bases.
        # Seeded bug: only `builtins` bases kept a dataclass opaque, so native bases
        # from other modules (state held at the C level, invisible to `__dict__` and
        # `__slots__`) were keyed by their declared fields alone and merged.
        @dataclass(init=False, repr=False)
        class DequeMsg(collections.deque):
            """DequeMsg."""

            kind: str = "m"

            def __repr__(self) -> str:
                return "same"

        @dataclass(init=False, repr=False)
        class OrderedMsg(collections.OrderedDict):
            """OrderedMsg."""

            kind: str = "m"

            def __repr__(self) -> str:
                return "same"

        @dataclass(init=False, repr=False)
        class ArrayMsg(array.array):
            """ArrayMsg."""

            kind: str = "m"

            def __repr__(self) -> str:
                return "same"

        @dataclass(init=False, repr=False)
        class StampMsg(datetime.datetime):
            """StampMsg."""

            kind: str = "m"

            def __repr__(self) -> str:
                return "same"

        class PlainBase:
            pass

        @dataclass
        class MixedMsg(PlainBase):
            kind: str = "m"

        pairs = [
            (DequeMsg([1]), DequeMsg([2])),
            (OrderedMsg(a=1), OrderedMsg(a=2)),
            (ArrayMsg("i", [1]), ArrayMsg("i", [2])),
            (StampMsg(2020, 1, 1), StampMsg(2021, 1, 1)),
            (MixedMsg(), MixedMsg()),
        ]
        for a, b in pairs:
            with self.subTest(type=type(a).__name__):
                opaque = [False]
                _canonical_value_key(a, opaque)
                self.assertTrue(opaque[0])
                envs = [{"from": "a", "to": "b", "event": ev} for ev in (a, b)]
                self.assertEqual(_envelope_dedup_keys(envs), [None, None])

        # Dataclass-only hierarchies and stateless typing/abc bases stay structural.
        T = TypeVar("T")

        @dataclass
        class Base:
            a: int

        @dataclass
        class Child(Base, Generic[T], abc.ABC):
            b: int

        envs = [{"from": "a", "to": "b", "event": Child(1, 2)} for _ in range(2)]
        keys = _envelope_dedup_keys(envs)
        self.assertIsNotNone(keys[0])
        self.assertEqual(keys[0], keys[1])
        envs[1]["event"] = Child(1, 3)
        keys = _envelope_dedup_keys(envs)
        self.assertNotEqual(keys[0], keys[1])

    def test_opaque_payloads_are_never_deduplicated(self) -> None:
        from spectre.core.system import _envelope_dedup_keys, _is_duplicate_of_previous

        # `repr` is identical, but nothing guarantees the objects are interchangeable
        # (also when nested inside a structural container).
        for wrap in (lambda p: p, lambda p: ("wrapped", [p])):
            envs = [
                {"from": "a", "to": "b", "event": wrap(_ReprCollidingPayload(1))},
                {"from": "a", "to": "b", "event": wrap(_ReprCollidingPayload(2))},
            ]
            keys = _envelope_dedup_keys(envs)
            self.assertFalse(_is_duplicate_of_previous(keys, 1))


class TestAutoModeReportParity(unittest.TestCase):
    """`verify(n, fuzz=...)` must merge BFS + fuzz reports the way Rust `Mode::Auto` does."""

    FUZZ = spectre.FuzzOptions(iterations=20, max_steps=64, rng_seed=1)

    @staticmethod
    def _counter(**kwargs) -> spectre.Machine:
        return spectre.Machine(
            init=0,
            transition=lambda s, _e: (s + 1, []) if s < 50 else None,
            events=["inc"],
            phase=lambda _s: "p",
            **kwargs,
        )

    def test_states_explored_counts_unique_bfs_states_only(self) -> None:
        # Fast batched path and Rust BFS path (forced by `state_key`).
        for kwargs in ({}, {"state_key": lambda s: s}):
            with self.subTest(kwargs=sorted(kwargs)):
                bfs = self._counter(**kwargs).verify(5, fuzz=False)
                auto = self._counter(**kwargs).verify(5, fuzz=self.FUZZ)
                self.assertTrue(auto.ok)
                self.assertFalse(auto.exhaustive)
                self.assertEqual(bfs.states_explored, 5)
                # Fuzz walks revisit states: they add transitions, not unique states.
                self.assertEqual(auto.states_explored, bfs.states_explored)
                self.assertGreater(auto.transitions_explored, bfs.transitions_explored)

    def test_fuzz_violation_reports_unique_bfs_states_only(self) -> None:
        for kwargs in ({}, {"state_key": lambda s: s}):
            with self.subTest(kwargs=sorted(kwargs)):
                model = self._counter(**kwargs).invariant("below_40", lambda s: s < 40)
                rep = model.verify(5, fuzz=self.FUZZ)
                self.assertFalse(rep.ok)
                assert rep.violation is not None
                self.assertEqual(rep.violation.rule, "below_40")
                self.assertEqual(rep.states_explored, 5)
                self.assertGreater(rep.transitions_explored, 5)

    def test_bfs_only_lints_survive_fuzz_fallback(self) -> None:
        # `state_key` drops the flag that decides the phase, which BFS flags as an
        # unsound abstraction. The fuzz fallback never uses `state_key`, so it cannot
        # re-derive the warning: it has to be carried over from the BFS phase.
        def build() -> spectre.Machine:
            return spectre.Machine(
                init=(0, "x"),
                transition=lambda s, e: ((s[0] + 1, e), []) if s[0] < 50 else None,
                events=["x", "y"],
                phase=lambda s: s[1],
                state_key=lambda s: s[0],
            )

        bfs = build().verify(5, fuzz=False)
        self.assertFalse(bfs.exhaustive)
        bfs_lints = [(w.rule, w.message) for w in bfs.lints]
        self.assertIn("state_key_soundness", [rule for rule, _ in bfs_lints])

        auto = build().verify(5, fuzz=self.FUZZ)
        self.assertTrue(auto.ok)
        self.assertFalse(auto.exhaustive)
        auto_lints = [(w.rule, w.message) for w in auto.lints]
        for lint in bfs_lints:
            self.assertIn(lint, auto_lints)
        # Merging must not report the same warning twice.
        self.assertEqual(len(auto_lints), len(set(auto_lints)))

    def test_auto_merge_keeps_union_semantics_for_run_wide_lints(self) -> None:
        # `on_enter("late")` only fires at depth 30, beyond the BFS cap but within
        # fuzz reach: BFS alone calls the rule vacuous, the combined run must not.
        def build() -> spectre.Machine:
            return (
                spectre.Machine(
                    init=0,
                    transition=lambda s, _e: (s + 1, []) if s < 50 else None,
                    events=["inc"],
                    phase=lambda s: "late" if s >= 30 else "early",
                    state_key=lambda s: s,
                )
                .on_enter("late", "enter_late", lambda *_args: True)
                .warn_vacuous_rules()
            )

        bfs = build().verify(5, fuzz=False)
        self.assertIn("vacuous_rule", [w.rule for w in bfs.lints])
        auto = build().verify(5, fuzz=self.FUZZ)
        self.assertTrue(auto.ok)
        self.assertNotIn("vacuous_rule", [w.rule for w in auto.lints])


class TestEnvelopeKeyRegressions(unittest.TestCase):
    def test_unnamed_flag_combinations_get_distinct_keys(self) -> None:
        import enum
        from unittest import mock

        from spectre.core.system import _canonical_value_key

        class Perm(enum.Flag):
            R = 1
            W = 2
            X = 4

        rw, rx = Perm.R | Perm.W, Perm.R | Perm.X
        self.assertNotEqual(_canonical_value_key(rw), _canonical_value_key(rx))
        # Older Pythons give composite flags `name is None`; force that shape so the
        # regression is exercised on every interpreter.
        with mock.patch.object(Perm, "name", None, create=True):
            self.assertIsNone(rw.name)
            self.assertNotEqual(_canonical_value_key(rw), _canonical_value_key(rx))
            self.assertEqual(_canonical_value_key(rw), _canonical_value_key(Perm.W | Perm.R))
        self.assertNotEqual(_canonical_value_key(Perm.R), _canonical_value_key(Perm.W))

    def test_builtin_scalar_subclasses_are_never_deduplicated(self) -> None:
        from spectre.core.system import _canonical_value_key, _envelope_dedup_keys

        class Loud(str):
            def __str__(self) -> str:
                return "same"

            __repr__ = __str__

        class Tagged(int):
            __repr__ = lambda self: "same"  # noqa: E731

        class Blob(bytes):
            __repr__ = lambda self: "same"  # noqa: E731

        for a, b in ((Loud("a"), Loud("b")), (Tagged(1), Tagged(2)), (Blob(b"a"), Blob(b"b"))):
            with self.subTest(type=type(a).__name__):
                opaque = [False]
                _canonical_value_key(a, opaque)
                self.assertTrue(opaque[0])
                envs = [{"from": "a", "to": "b", "event": ev} for ev in (a, b)]
                self.assertEqual(_envelope_dedup_keys(envs), [None, None])
        # Plain builtins keep structural, deduplicable keys.
        plain = [{"from": "a", "to": "b", "event": ev} for ev in ("x", "x")]
        keys = _envelope_dedup_keys(plain)
        self.assertIsNotNone(keys[0])
        self.assertEqual(keys[0], keys[1])

    @staticmethod
    def _dedup_keys(a: object, b: object) -> list:
        from spectre.core.system import _envelope_dedup_keys

        return _envelope_dedup_keys([{"from": "a", "to": "b", "event": ev} for ev in (a, b)])

    def test_container_subclasses_are_never_deduplicated(self) -> None:
        from spectre.core.system import _is_duplicate_of_previous

        class Tagged(list):
            def __init__(self, items, tag):
                super().__init__(items)
                self.tag = tag

        class Bag(frozenset):
            pass

        pairs = [
            # Same items, different behavior on a missing key.
            (collections.defaultdict(int, {"k": 1}), collections.defaultdict(list, {"k": 1})),
            # Same items, different order: `OrderedDict.__eq__` is order-sensitive and
            # equal-length dicts would otherwise key identically after a reorder.
            (collections.OrderedDict(a=1), collections.OrderedDict(a=1)),
            (collections.Counter(a=1), collections.Counter(a=1)),
            # Extra instance state that the items do not show.
            (Tagged([1], "x"), Tagged([1], "y")),
            (Bag({1}), Bag({1})),
        ]

        class Loose(set):
            pass

        pairs.append((Loose({1}), Loose({1})))
        for a, b in pairs:
            with self.subTest(type=type(a).__name__):
                keys = self._dedup_keys(a, b)
                self.assertEqual(keys, [None, None])
                self.assertFalse(_is_duplicate_of_previous(keys, 1))
                # Also when nested inside an exact builtin container.
                self.assertEqual(self._dedup_keys(("w", [a]), ("w", [b])), [None, None])
        # A subclass never collides with the exact builtin of the same contents.
        plain, sub = self._dedup_keys({"k": 1}, collections.OrderedDict(k=1))
        self.assertIsNotNone(plain)
        self.assertIsNone(sub)
        # Exact builtin containers stay structural and deduplicable.
        for a, b in (([1], [1]), ({"k": [1]}, {"k": [1]}), ({1, 2}, {2, 1}), (frozenset({1}), frozenset({1}))):
            keys = self._dedup_keys(a, b)
            self.assertIsNotNone(keys[0])
            self.assertEqual(keys[0], keys[1])

    def test_dataclasses_with_non_field_state_are_never_deduplicated(self) -> None:
        @dataclasses.dataclass
        class Msg:
            kind: str

        @dataclasses.dataclass
        class PostInit:
            kind: str

            def __post_init__(self) -> None:
                self.stamp = 0

        class SlotBase:
            __slots__ = ("extra",)

        @dataclasses.dataclass
        class Slotted(SlotBase):
            kind: str

        class Derived(Msg):
            def __init__(self, kind: str, hidden: int) -> None:
                super().__init__(kind)
                self.hidden = hidden

        @dataclasses.dataclass
        class ListBacked(list):
            kind: str

        # Baseline: identical field-only dataclasses merge.
        keys = self._dedup_keys(Msg("m"), Msg("m"))
        self.assertIsNotNone(keys[0])
        self.assertEqual(keys[0], keys[1])

        # Attribute added after construction.
        extra = Msg("m")
        extra.extra = 5  # type: ignore[attr-defined]
        self.assertEqual(self._dedup_keys(Msg("m"), extra), [keys[0], None])

        a, b = PostInit("m"), PostInit("m")
        b.stamp = 1
        self.assertEqual(self._dedup_keys(a, b), [None, None])

        # A non-dataclass base may hold state the fields do not cover (here a slot;
        # for native bases it is not even inspectable), so it always stays opaque.
        s1, s2 = Slotted("m"), Slotted("m")
        self.assertEqual(self._dedup_keys(s1, s2), [None, None])
        s2.extra = 1
        self.assertEqual(self._dedup_keys(s1, s2), [None, None])

        self.assertEqual(self._dedup_keys(Derived("m", 1), Derived("m", 2)), [None, None])

        # Seeded bug: slots were read from `__slots__`, which is an exhausted iterator
        # here, so the filled `extra` slot went unseen and distinct messages merged.
        # The class is itself a dataclass with only `object` above it, so nothing but
        # the slot scan can notice `extra`.
        @dataclasses.dataclass
        class IterSlotted:
            __slots__ = iter(("kind", "extra"))
            kind: str

        self.assertFalse(isinstance(IterSlotted.__slots__, (tuple, list, str)))
        self.assertEqual(list(IterSlotted.__slots__), [])
        i1, i2 = IterSlotted("m"), IterSlotted("m")
        # Only declared fields are set: the slot scan finds nothing extra, so they merge.
        slot_keys = self._dedup_keys(i1, i2)
        self.assertIsNotNone(slot_keys[0])
        self.assertEqual(slot_keys[0], slot_keys[1])
        i2.extra = 2  # type: ignore[attr-defined]
        self.assertEqual(self._dedup_keys(i1, i2), [slot_keys[0], None])
        i1.extra = 1  # type: ignore[attr-defined]
        self.assertEqual(self._dedup_keys(i1, i2), [None, None])

        l1, l2 = ListBacked("m"), ListBacked("m")
        l2.append(1)
        self.assertEqual(self._dedup_keys(l1, l2), [None, None])

        # Named tuples follow the same rule.
        Point = collections.namedtuple("Point", "x y")

        class Labelled(Point):
            pass

        keys = self._dedup_keys(Point(1, 2), Point(1, 2))
        self.assertIsNotNone(keys[0])
        self.assertEqual(keys[0], keys[1])
        p1, p2 = Labelled(1, 2), Labelled(1, 2)
        p2.label = "b"
        self.assertIsNone(self._dedup_keys(p1, p2)[1])

    def test_same_named_local_classes_are_never_deduplicated(self) -> None:
        from spectre.core.system import _canonical_value_key, _is_duplicate_of_previous

        def make(reply: str):
            @dataclasses.dataclass(frozen=True)
            class Msg:
                seq: int

                def answer(self) -> str:
                    return reply

            class Kind(enum.Enum):
                A = 1

            class Pair(NamedTuple):
                x: int

            return Msg, Kind, Pair

        first, second = make("ack"), make("nack")
        for cls_a, cls_b, arg in zip(first, second, (1, 1, 1)):
            with self.subTest(type=cls_a.__name__):
                self.assertEqual(cls_a.__qualname__, cls_b.__qualname__)
                a, b = cls_a(arg), cls_b(arg)
                # The ordering key cannot tell the classes apart ...
                self.assertEqual(_canonical_value_key(a), _canonical_value_key(b))
                # ... but the dedup key can, also when nested.
                for wrap in (lambda v: v, lambda v: {"k": (v,)}):
                    keys = self._dedup_keys(wrap(a), wrap(b))
                    self.assertIsNotNone(keys[0])
                    self.assertIsNotNone(keys[1])
                    self.assertFalse(_is_duplicate_of_previous(keys, 1))
                    same = self._dedup_keys(wrap(a), wrap(cls_a(arg)))
                    self.assertTrue(_is_duplicate_of_previous(same, 1))

    def test_reorder_keeps_same_named_local_class_messages_apart(self) -> None:
        # Seeded bug: two factory-made message classes share `module:qualname` and
        # fields but behave differently. Merging them hid the "nack" delivery.
        def make(reply: str):
            @dataclasses.dataclass(frozen=True)
            class Msg:
                seq: int

                def answer(self) -> str:
                    return reply

            return Msg

        Ack, Nack = make("ack"), make("nack")

        def send(state: str, event: str):
            if state == "idle" and event == "go":
                return ("sent", [Ack(1), Nack(1)])
            return None

        sender = spectre.Machine(
            init="idle", transition=send, events=["go"], phase=lambda s: s
        )
        receiver = spectre.Machine(
            init=(),
            transition=lambda state, msg: (state + (msg.answer(),), []),
            events=[],
            phase=lambda s: len(s),
        )
        system = (
            spectre.System(network=spectre.Network(reorder=True))
            .node("a", sender)
            .node("b", receiver)
            .route("a", lambda fx: [("b", fx)])
            .external("a", ["go"])
            .invariant(
                "nack_not_first", lambda s: s["nodes"]["b"]["state"][:1] != ("nack",)
            )
        )
        rep = system.verify(1000)
        self.assertFalse(rep.ok)
        assert rep.violation is not None
        self.assertEqual(rep.violation.rule, "nack_not_first")


class TestAutoModeDeadEvents(unittest.TestCase):
    @staticmethod
    def _machine() -> spectre.Machine:
        def transition(s: int, ev: str):
            if ev == "inc":
                return (s + 1, []) if s < 50 else None
            if ev == "boot":
                # Active only in the initial state; inert everywhere else.
                return (s, ["booted"] if s == 0 else [])
            return (s, [])  # "noop" never does anything

        return spectre.Machine(
            init=0,
            transition=transition,
            events=["inc", "boot", "noop"],
            phase=lambda _s: "p",
        ).warn_dead_events()

    def test_dead_events_use_activity_from_both_phases(self) -> None:
        # BFS always sees `boot` emit an effect at the initial state. A single fuzz
        # walk often only sees it inert; the combined run must still not call it dead.
        for seed in range(1, 9):
            with self.subTest(rng_seed=seed):
                fuzz = spectre.FuzzOptions(iterations=1, max_steps=64, rng_seed=seed)
                auto = self._machine().verify(5, fuzz=fuzz)
                self.assertTrue(auto.ok)
                self.assertFalse(auto.exhaustive)
                dead = [w.message for w in auto.lints if w.rule == "dead_events"]
                self.assertEqual(len(dead), 1)
                self.assertIn("1 dead event(s)", dead[0])
                self.assertIn("noop", dead[0])
                self.assertNotIn("boot", dead[0])

    def test_user_rules_named_like_builtin_lints_survive_the_merge(self) -> None:
        # Lint names are not reserved. The "skipped" warning of a liveness rule that
        # reuses a built-in lint name must not be dropped as that built-in lint.
        skipped = "skipped because exploration was not exhaustive"
        names = ["dead_events", "vacuous_rule", "empty_exploration", "high_branching"]
        fuzz = spectre.FuzzOptions(iterations=1, max_steps=64, rng_seed=1)
        for warn_dead in (False, True):
            with self.subTest(warn_dead_events=warn_dead):
                m = spectre.Machine(
                    init=0,
                    transition=lambda s, ev: (
                        ((s + 1, []) if s < 50 else None) if ev == "inc" else (s, [])
                    ),
                    events=["inc", "noop"],
                    phase=lambda _s: "p",
                )
                for name in names:
                    m = m.can_always_reach(name, lambda s: s >= 0)
                if warn_dead:
                    m = m.warn_dead_events()
                auto = m.verify(5, fuzz=fuzz)
                self.assertTrue(auto.ok)
                self.assertFalse(auto.exhaustive)
                for name in names:
                    msgs = [w.message for w in auto.lints if w.rule == name]
                    self.assertEqual(msgs.count(skipped), 1, (name, msgs))
                dead = [
                    w.message
                    for w in auto.lints
                    if w.rule == "dead_events" and w.message != skipped
                ]
                self.assertEqual(len(dead), 1 if warn_dead else 0)


if __name__ == "__main__":
    unittest.main()
