import asyncio
import unittest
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
            return None

        def post_capture_emits_settle(prev: dict, event: dict, nxt: dict, effects: list):
            if prev["status"] == "authorized" and event["type"] == "capture":
                if not any(e.get("effect") == "settle_funds" for e in effects):
                    return "missing settle_funds effect"
            return True

        report = spectre.verify(
            make_payment_init(),
            transition=payment_transition,
            events=payment_events,
            phase=payment_phase,
            invariants={
                "captured_within_amount": captured_within_amount,
                "refunded_within_captured": refunded_within_captured,
            },
            post={"capture_emits_settle": post_capture_emits_settle},
            is_terminal=payment_is_terminal,
            max_states=1_000,
            fuzz=False,
        )

        self.assertTrue(report.ok)
        self.assertTrue(report.exhaustive)
        self.assertGreater(report.states_explored, 0)
        self.assertGreater(report.transitions_explored, 0)
        self.assertEqual(report.phases_reached, 5)
        self.assertIsNone(report.violation)

    def test_verify_fuzz_fallback_and_rng_seed_determinism(self):
        invariants = {
            "non_negative": lambda s: s["captured"] >= 0 and s["refunded"] >= 0,
            "refund_lte_captured": lambda s: None
            if s["refunded"] <= s["captured"]
            else f"refund {s['refunded']} exceeded capture {s['captured']}",
        }

        # Case 1: Exhaustive BFS stops immediately without fuzzing
        report = spectre.verify(
            make_payment_init(),
            transition=payment_transition,
            events=payment_events,
            phase=payment_phase,
            invariants=invariants,
            is_terminal=payment_is_terminal,
            max_states=500,
            fuzz={"iterations": 100, "max_steps": 32, "rng_seed": 0x5EED},
        )
        self.assertTrue(report.ok)
        self.assertTrue(report.exhaustive)
        self.assertIsNone(report.violation)

        # Case 2: fuzz=False and fuzz=None with small BFS cap do NOT fuzz
        for disabled in (False, None):
            capped_bfs = spectre.verify(
                make_payment_init(),
                transition=payment_transition,
                events=payment_events,
                phase=payment_phase,
                invariants=invariants,
                is_terminal=payment_is_terminal,
                max_states=2,
                fuzz=disabled,
            )
            self.assertTrue(capped_bfs.ok)
            self.assertFalse(capped_bfs.exhaustive)
            self.assertEqual(capped_bfs.states_explored, 2)

        # Case 3: Small BFS budget + dict or FuzzOptions seamlessly fuzzes deterministically
        f1 = spectre.verify(
            make_payment_init(),
            transition=payment_transition,
            events=payment_events,
            phase=payment_phase,
            invariants=invariants,
            is_terminal=payment_is_terminal,
            max_states=2,
            fuzz={"iterations": 150, "max_steps": 16, "rng_seed": 42},
        )
        f2 = spectre.verify(
            make_payment_init(),
            transition=payment_transition,
            events=payment_events,
            phase=payment_phase,
            invariants=invariants,
            is_terminal=payment_is_terminal,
            max_states=2,
            fuzz=spectre.FuzzOptions(iterations=150, max_steps=16, rng_seed=42),
        )
        self.assertTrue(f1.ok)
        self.assertFalse(f1.exhaustive)
        self.assertGreater(f1.states_explored, 2)
        self.assertEqual(f1.states_explored, f2.states_explored)
        self.assertEqual(f1.transitions_explored, f2.transitions_explored)
        self.assertIsNone(f1.violation)

    def test_verify_multiple_seeds_and_validation(self):
        # Multiple seeds: both 50-unit and 100-unit initial payments verified together
        report = spectre.verify(
            seeds=[make_payment_init(50), make_payment_init(100)],
            transition=payment_transition,
            events=payment_events,
            phase=payment_phase,
            invariants={
                "refund_lte_captured": lambda s: s["refunded"] <= s["captured"],
            },
            is_terminal=payment_is_terminal,
            max_states=1_000,
            fuzz=False,
        )
        self.assertTrue(report.ok)
        self.assertTrue(report.exhaustive)
        self.assertEqual(report.phases_reached, 5)

        # Bug reachable in 1 step from a mid-lifecycle seed
        mid_seed = {"status": "captured", "amount": 100, "captured": 50, "refunded": 0}
        buggy = spectre.verify(
            init=make_payment_init(100),
            seeds=[mid_seed],
            transition=buggy_payment_transition,
            events=payment_events,
            phase=payment_phase,
            invariants={
                "refund_lte_captured": lambda s: None
                if s["refunded"] <= s["captured"]
                else f"refunded {s['refunded']} > captured {s['captured']}",
            },
        )
        self.assertFalse(buggy.ok)
        self.assertIsNotNone(buggy.violation)
        self.assertEqual(buggy.violation.rule, "refund_lte_captured")
        self.assertEqual(buggy.violation.trace, [{"type": "refund", "amount": 100}])

        # Neither init nor seeds raises ValueError
        with self.assertRaises(ValueError):
            spectre.verify(
                transition=payment_transition,
                events=payment_events,
                phase=payment_phase,
            )

    def test_buggy_machine_returns_shrunk_native_python_trace(self):
        invariants = {
            "refund_lte_captured": lambda s: None
            if s["refunded"] <= s["captured"]
            else f"refunded {s['refunded']} > captured {s['captured']}",
        }

        # Exhaustive BFS finds the exact shortest 3-step counterexample:
        # authorize -> capture(50) -> refund(100)
        bfs_report = spectre.verify(
            make_payment_init(),
            transition=buggy_payment_transition,
            events=payment_events,
            phase=payment_phase,
            invariants=invariants,
            is_terminal=payment_is_terminal,
            fuzz=False,
        )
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
        hybrid_report = spectre.verify(
            make_payment_init(),
            transition=buggy_payment_transition,
            events=payment_events,
            phase=payment_phase,
            invariants=invariants,
            is_terminal=payment_is_terminal,
            max_states=2,
            fuzz={"iterations": 200, "max_steps": 32, "rng_seed": 0x5EED},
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
        pre_report = spectre.verify(
            make_payment_init(),
            transition=payment_transition,
            events=payment_events,
            phase=payment_phase,
            pre={"no_cancel_allowed": lambda _s, ev: ev["type"] != "cancel"},
            fuzz=False,
        )
        self.assertFalse(pre_report.ok)
        self.assertEqual(pre_report.violation.kind, "pre_condition")
        self.assertEqual(pre_report.violation.rule, "no_cancel_allowed")
        self.assertEqual(pre_report.violation.trace, [{"type": "cancel"}])

        # Post-condition failure returning string message
        post_report = spectre.verify(
            make_payment_init(),
            transition=payment_transition,
            events=payment_events,
            phase=payment_phase,
            post=[
                (
                    "must_emit_audit",
                    lambda _prev, _ev, _nxt, fx: "missing audit effect"
                    if not any(e.get("effect") == "audit" for e in fx)
                    else True,
                )
            ],
            fuzz=False,
        )
        self.assertFalse(post_report.ok)
        self.assertEqual(post_report.violation.kind, "post_condition")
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

        m = spectre.Model(
            transition=transition,
            events=lambda _s: ["step"],
            phase=lambda s: type(s).__name__,
            invariants={"safe": lambda s: s != "bad"},
        )
        report = m.verify([], fuzz=False)
        self.assertFalse(report.ok)
        self.assertIsNotNone(report.violation)
        self.assertEqual(report.violation.kind, "invariant")
        self.assertEqual(report.violation.rule, "safe")
        self.assertEqual(report.violation.trace, ["step", "step"])

    def test_canonicalize_distinguishes_all_native_types(self):
        # Chain through types that previously risked colliding:
        # False -> 0 -> 0.0 -> -0.0 -> float("nan") -> True -> 1 ->
        # "abc" -> b"abc" -> bytearray(b"abc") -> {1, 2} -> frozenset({1, 2}) -> [] -> () -> "done"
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

        m = spectre.Model(
            transition=transition,
            events=lambda _s: ["next"],
            phase=lambda s: type(s).__name__,
            invariants={"reach_end": lambda s: s != "done"},
        )
        report = m.verify(chain[0], fuzz=False)
        self.assertFalse(report.ok)
        self.assertIsNotNone(report.violation)
        self.assertEqual(report.violation.rule, "reach_end")
        self.assertEqual(len(report.violation.trace), len(chain) - 1)

    def test_canonical_dict_key_order_deduplication(self):
        # Returning dicts with different insertion order must hash to the same state
        def transition(state: dict, _event: str) -> tuple[dict, list]:
            return {"b": state["b"], "a": state["a"]}, []

        report = spectre.verify(
            {"a": 1, "b": 2},
            transition=transition,
            events=lambda _s: ["noop"],
            phase=lambda _s: "same",
            max_states=100,
            fuzz=False,
        )
        self.assertTrue(report.ok)
        self.assertTrue(report.exhaustive)
        self.assertEqual(report.states_explored, 1)

    def test_python_exception_propagates_and_recovers(self):
        def exploding_transition(_state, _event):
            raise ValueError("boom from python")

        with self.assertRaisesRegex(ValueError, "boom from python"):
            spectre.verify(
                {"x": 0},
                transition=exploding_transition,
                events=lambda _s: ["go"],
                phase=lambda _s: "p",
            )

        # Subsequent verification call must succeed (thread-local context cleaned up)
        report = spectre.verify(
            {"x": 0},
            transition=lambda s, _e: (s, []),
            events=lambda _s: ["noop"],
            phase=lambda _s: "p",
        )
        self.assertTrue(report.ok)

        # Non-bool/str/None invariant return raises TypeError
        with self.assertRaises(TypeError):
            spectre.verify(
                {"x": 0},
                transition=lambda s, _e: (s, []),
                events=lambda _s: [],
                phase=lambda _s: "p",
                invariants=[lambda _s: 12345],
            )

    def test_str_formatting_for_report_and_violation(self):
        invariants = {
            "refund_lte_captured": lambda s: None
            if s["refunded"] <= s["captured"]
            else f"over-refunded: {s['refunded']} > {s['captured']}",
        }

        ok_report = spectre.verify(
            make_payment_init(),
            transition=payment_transition,
            events=payment_events,
            phase=payment_phase,
            invariants=invariants,
            fuzz=False,
        )
        ok_text = str(ok_report)
        self.assertTrue(ok_text.startswith("PASS (exhaustive): "))
        self.assertIn("states,", ok_text)
        self.assertIn("transitions,", ok_text)
        self.assertIn("phases", ok_text)

        fail_report = spectre.verify(
            {"n": 0},
            transition=lambda s, ev: ({"n": s["n"] + 1} if ev == "inc" else s, []),
            events=lambda _s: ["inc"],
            phase=lambda s: "zero" if s["n"] == 0 else "pos",
            invariants={"max_one": lambda s: True if s["n"] <= 1 else "n exceeded 1"},
            fuzz=False,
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

    def test_assert_ok_transitions_checked_and_seed_index(self):
        # Passing exhaustive report returns self and exposes transitions_checked alias.
        ok_report = spectre.verify(
            {"n": 0},
            transition=lambda s, ev: ({"n": min(s["n"] + 1, 2)}, []),
            events=lambda _s: ["inc"],
            phase=lambda s: s["n"],
            max_states=100,
            fuzz=False,
        )
        self.assertIs(ok_report.assert_ok(), ok_report)
        self.assertIs(ok_report.assert_ok(exhaustive=True), ok_report)
        self.assertEqual(ok_report.transitions_checked, ok_report.transitions_explored)

        # Truncated report passes assert_ok(), but fails assert_ok(exhaustive=True).
        bounded_report = spectre.verify(
            {"n": 0},
            transition=lambda s, _ev: ({"n": s["n"] + 1}, []),
            events=lambda _s: ["inc"],
            phase=lambda s: s["n"],
            max_states=3,
            fuzz=False,
        )
        self.assertIs(bounded_report.assert_ok(), bounded_report)
        with self.assertRaisesRegex(
            AssertionError, "Spectre: exhaustive verification required"
        ):
            bounded_report.assert_ok(exhaustive=True)

        # Failing report raises AssertionError with formatted violation trace and seed_index.
        fail_report = spectre.verify(
            seeds=[{"n": 0, "bad": False}, {"n": 0, "bad": True}],
            transition=lambda s, _ev: (
                {"n": s["n"] + 1 if s["bad"] else 0, "bad": s["bad"]},
                [],
            ),
            events=lambda _s: ["step"],
            phase=lambda s: (s["bad"], s["n"]),
            invariants={"max_one": lambda s: s["n"] <= 1 or "n exceeded 1"},
            max_states=100,
            fuzz=False,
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
        # 1. Model with callable events
        model = spectre.Model(
            payment_transition,
            payment_events,
            payment_phase,
            is_terminal=payment_is_terminal,
            invariants={
                "refunded_le_captured": lambda s: s["refunded"] <= s["captured"]
                or "refunded exceeded captured",
            },
        )
        report = model.verify(make_payment_init(100), fuzz=False).assert_ok(exhaustive=True)
        self.assertEqual(report.phases_reached, 5)

        # Model.replay accumulates effects across all replayed steps
        final_state, effects = model.replay(
            make_payment_init(100),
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
        empty_state, empty_fx = model.replay(make_payment_init(100), [])
        self.assertEqual(empty_state["status"], "pending")
        self.assertEqual(empty_fx, [])

        # 2. Model with static events list (and snapshot safety against caller mutation)
        static_evs = ["inc", "dec"]
        counter_model = spectre.Model(
            lambda s, ev: (
                {"n": min(s["n"] + 1, 3) if ev == "inc" else max(s["n"] - 1, 0)},
                [ev],
            ),
            static_evs,
            lambda s: s["n"],
            invariants={"in_bounds": lambda s: 0 <= s["n"] <= 3 or "out of bounds"},
        )
        static_evs.clear()
        counter_report = counter_model.verify({"n": 0}, fuzz=False).assert_ok(exhaustive=True)
        self.assertEqual(counter_report.states_explored, 4)

        # Static tuple also works; string is rejected
        tuple_model = spectre.Model(
            lambda s, ev: (s + ev if s + ev <= 2 else s, []),
            (1,),
            lambda s: s,
        )
        tuple_model.verify(0, fuzz=False).assert_ok(exhaustive=True)
        with self.assertRaises(TypeError):
            spectre.Model(lambda s, ev: (s, []), "not_a_list", lambda s: s)

        # 3. Runner: checks initial invariants, steps, and leaves state unchanged on violation
        buggy_model = spectre.Model(
            buggy_payment_transition,
            payment_events,
            payment_phase,
            invariants={
                "refunded_le_captured": lambda s: s["refunded"] <= s["captured"]
                or "refunded exceeded captured",
            },
            pre={
                "positive_amount": lambda _s, ev: (
                    ev.get("amount", 1) > 0 or "amount must be positive"
                ),
            },
            post={
                "capture_emits_effect": lambda _prev, ev, _nxt, fx: (
                    ev["type"] != "capture" or len(fx) > 0 or "capture must emit effect"
                ),
            },
        )

        # Invalid initial state fails immediately
        with self.assertRaisesRegex(AssertionError, r"FAIL \[invariant\] refunded_le_captured"):
            buggy_model.runner({"status": "captured", "amount": 100, "captured": 10, "refunded": 20})

        runner = buggy_model.runner(make_payment_init(100))
        self.assertIsInstance(runner, spectre.Runner)
        self.assertEqual(runner.phase, "pending")
        self.assertEqual(runner.trace, [])

        s1, fx1 = runner.step({"type": "authorize"})
        self.assertEqual(s1["status"], "authorized")
        self.assertEqual(len(fx1), 1)
        s2, _fx2 = runner.step({"type": "capture", "amount": 50})
        self.assertEqual(s2["captured"], 50)

        # Trace property returns a defensive copy
        trace_copy = runner.trace
        trace_copy.append({"type": "tamper"})
        self.assertEqual(len(runner.trace), 2)

        # Pre-condition failure leaves state and trace unchanged
        with self.assertRaisesRegex(AssertionError, r"FAIL \[pre_condition\] positive_amount"):
            runner.step({"type": "refund", "amount": 0})
        self.assertEqual(runner.state["refunded"], 0)
        self.assertEqual(len(runner.trace), 2)

        # Invariant failure leaves state and trace unchanged and reports full trace (3 steps)
        with self.assertRaises(AssertionError) as inv_ctx:
            runner.step({"type": "refund", "amount": 100})
        self.assertIn("FAIL [invariant] refunded_le_captured: refunded exceeded captured", str(inv_ctx.exception))
        self.assertIn("trace (3 steps):", str(inv_ctx.exception))
        self.assertEqual(runner.state["refunded"], 0)
        self.assertEqual(len(runner.trace), 2)

        # Subsequent valid step succeeds from preserved state
        s3, fx3 = runner.step({"type": "refund", "amount": 50})
        self.assertEqual(s3["refunded"], 50)
        self.assertEqual(len(fx3), 1)
        self.assertEqual(len(runner.trace), 3)

        # Replay fails on buggy trace with AssertionError
        with self.assertRaisesRegex(AssertionError, r"FAIL \[invariant\] refunded_le_captured"):
            buggy_model.replay(
                make_payment_init(100),
                [
                    {"type": "authorize"},
                    {"type": "capture", "amount": 50},
                    {"type": "refund", "amount": 100},
                ],
            )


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
            is_terminal=self._is_terminal,
        )
        self.assertEqual(driver.dispatch({"type": "tick"}), [])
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
            is_terminal=self._is_terminal,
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

    async def test_run_on_tick_reaches_terminal(self):
        queue: asyncio.Queue[dict | None] = asyncio.Queue()
        seen: list[dict] = []

        async def handle(effect: dict) -> list[dict]:
            seen.append(effect)
            return []

        driver = spectre.AsyncioDriver(
            {"count": 0, "target": 3, "done": False},
            self._counter_transition,
            is_terminal=self._is_terminal,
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
            is_terminal=self._is_terminal,
        )
        final_state = await driver.run(queue, lambda _fx: [])
        self.assertEqual(final_state, {"count": 2, "target": 10, "done": False})

        # Already-terminal initial state returns immediately without waiting on queue
        term_driver = spectre.AsyncioDriver(
            {"count": 5, "target": 5, "done": True},
            self._counter_transition,
            is_terminal=self._is_terminal,
        ).on_tick(60.0, lambda: {"type": "tick"})
        empty_queue: asyncio.Queue[dict | None] = asyncio.Queue()
        self.assertEqual(
            await term_driver.run(empty_queue, lambda _fx: []),
            {"count": 5, "target": 5, "done": True},
        )


if __name__ == "__main__":
    unittest.main()
