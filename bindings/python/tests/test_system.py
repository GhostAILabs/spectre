"""Tests for multi-machine composition with `System`, `Network`, and `util.network`."""

from __future__ import annotations

import math
import unittest

from spectre import FuzzOptions, Machine, Network, System, util


def _make_client_machine() -> Machine:
    def transition(state: str, event: str):
        if state == "idle" and event == "submit":
            return ("waiting", ["create_order"])
        if state == "waiting" and event == "confirmed":
            return ("done", [])
        return None

    return Machine(
        init="idle",
        transition=transition,
        events=["submit"],
        phase=lambda s: s,
        terminal=lambda s: s == "done",
    )


def _make_order_machine() -> Machine:
    def transition(state: str, event: str):
        if state == "idle" and event == "submit":
            return ("charging", ["send_charge"])
        if state == "charging" and event == "charge_ok":
            return ("paid", ["order_confirmed"])
        return None

    return Machine(
        init="idle",
        transition=transition,
        events=[],
        phase=lambda s: s,
        terminal=lambda s: s == "paid",
    )


def _make_payment_machine() -> Machine:
    # Intentionally non-idempotent: increments charges on every `charge` message!
    def transition(state: dict, event: str):
        if event == "charge" and state["charges"] < 3:
            return ({"charges": state["charges"] + 1}, ["send_charge_ok"])
        return None

    return Machine(
        init={"charges": 0},
        transition=transition,
        events=[],
        phase=lambda s: "idle" if s["charges"] == 0 else "charged",
        terminal=lambda s: s["charges"] > 0,
    )


def _make_raft_machine() -> Machine:
    def transition(state: dict, event):
        if event == "elect" and state["role"] == "follower" and state["term"] < 2:
            next_term = state["term"] + 1
            return ({"term": next_term, "role": "leader"}, [("step_down", next_term)])
        if isinstance(event, tuple) and event[0] == "step_down":
            t = event[1]
            if t >= state["term"]:
                return ({"term": t, "role": "follower"}, [])
        return None

    return Machine(
        init={"term": 0, "role": "follower"},
        transition=transition,
        events=["elect"],
        phase=lambda s: s["role"],
    )


def _make_kv_machine() -> Machine:
    def transition(state: int, event):
        if event == "write" and state < 2:
            nxt = state + 1
            return (nxt, [("sync", nxt)])
        if isinstance(event, tuple) and event[0] == "sync" and event[1] > state:
            return (event[1], [])
        return None

    return Machine(
        init=0,
        transition=transition,
        events=["write"],
        phase=lambda s: s,
        terminal=lambda s: s == 2,
    )


class TestSystemAndNetwork(unittest.TestCase):
    def test_network_builder_validation_and_util_presets(self) -> None:
        clean = util.network.clean()
        self.assertEqual(clean, Network())
        self.assertEqual(clean.drop_rate, 0.0)
        self.assertEqual(clean.duplicate_rate, 0.0)
        self.assertFalse(clean.reorder_enabled)
        self.assertEqual(clean.crash_rate, 0.0)
        self.assertEqual(clean.partition_rate, 0.0)
        self.assertEqual(clean.in_flight_limit, 8)
        self.assertIsNone(clean.fault_limit)

        flaky = util.network.flaky()
        self.assertEqual(flaky.drop_rate, 0.05)
        self.assertEqual(flaky.duplicate_rate, 0.02)
        self.assertTrue(flaky.reorder_enabled)
        self.assertEqual(flaky.crash_rate, 0.0)
        self.assertEqual(flaky.partition_rate, 0.0)

        chaos = util.network.chaos()
        self.assertEqual(chaos.drop_rate, 0.05)
        self.assertEqual(chaos.duplicate_rate, 0.02)
        self.assertTrue(chaos.reorder_enabled)
        self.assertEqual(chaos.crash_rate, 0.01)
        self.assertEqual(chaos.partition_rate, 0.02)

        custom = (
            Network()
            .drop(0.1)
            .duplicate(0.2)
            .reorder(True)
            .crash(0.05)
            .partition(0.05)
            .max_faults(3)
            .max_in_flight(12)
        )
        self.assertEqual(custom.fault_limit, 3)
        self.assertEqual(custom.in_flight_limit, 12)

        for bad in (-0.1, 1.1, math.nan, math.inf, -math.inf, True):
            with self.assertRaises(ValueError):
                Network().drop(bad)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                Network().duplicate(bad)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                Network().crash(bad)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                Network().partition(bad)  # type: ignore[arg-type]

        with self.assertRaises(ValueError):
            Network().max_in_flight(-1)
        with self.assertRaises(ValueError):
            Network().max_faults(-1)

    def test_heterogeneous_three_node_saga_clean_passes_and_flaky_fails(self) -> None:
        def build_sys(net: Network) -> System:
            return (
                System(network=net)
                .node("client", _make_client_machine())
                .node("order", _make_order_machine())
                .node("payment", _make_payment_machine())
                .route("client", lambda fx: [("order", "submit")] if fx == "create_order" else [])
                .route("order", lambda fx: [("payment", "charge")] if fx == "send_charge" else [("client", "confirmed")] if fx == "order_confirmed" else [])
                .route("payment", lambda fx: [("order", "charge_ok")] if fx == "send_charge_ok" else [])
                .external("client", ["submit"])
            )

        clean_sys = (
            build_sys(util.network.clean().max_in_flight(4))
            .invariant(
                "no_double_charge",
                lambda s: s["nodes"]["payment"]["state"]["charges"] <= 1
                or f"charged {s['nodes']['payment']['state']['charges']} times",
            )
            .can_always_reach(
                "client_reaches_done",
                lambda s: s["nodes"]["client"]["state"] == "done",
            )
        )
        fifo_report = clean_sys.verify(max_states=500).assert_ok()
        self.assertTrue(fifo_report.exhaustive)
        self.assertGreaterEqual(fifo_report.states_explored, 5)

        flaky_sys = (
            build_sys(util.network.flaky().max_in_flight(4))
            .invariant(
                "no_double_charge",
                lambda s: s["nodes"]["payment"]["state"]["charges"] <= 1,
            )
            .can_always_reach(
                "client_reaches_done",
                lambda s: s["nodes"]["client"]["state"] == "done",
            )
        )
        unreliable_report = flaky_sys.verify(max_states=2000)
        self.assertFalse(unreliable_report.ok)
        assert unreliable_report.violation is not None
        self.assertIn(
            unreliable_report.violation.rule,
            {"no_double_charge", "client_reaches_done"},
        )

        # Duplicate-only specifically triggers no_double_charge with a minimal counterexample.
        dup_sys = (
            System(network=Network().duplicate(0.1).max_in_flight(4))
            .node("order", _make_order_machine(), external_events=["submit"])
            .node("payment", _make_payment_machine())
            .route("order", lambda fx: [("payment", "charge")] if fx == "send_charge" else [])
            .route("payment", lambda fx: [("order", "charge_ok")] if fx == "send_charge_ok" else [])
            .invariant(
                "no_double_charge",
                lambda s: s["nodes"]["payment"]["state"]["charges"] <= 1,
            )
        )
        dup_report = dup_sys.verify(max_states=2000)
        self.assertFalse(dup_report.ok)
        assert dup_report.violation is not None
        self.assertEqual(dup_report.violation.rule, "no_double_charge")
        self.assertEqual(len(dup_report.violation.trace), 4)

    def test_crash_restart_preserves_durable_term_and_clears_volatile_role(self) -> None:
        def wipe_volatile(s: dict) -> dict:
            return {"term": s["term"], "role": "follower"}

        sys = (
            System(network=Network().crash(0.1).max_in_flight(4).max_faults(2))
            .node("n1", _make_raft_machine(), on_crash=wipe_volatile)
            .node("n2", _make_raft_machine(), on_crash=wipe_volatile)
            .route("n1", lambda fx: [("n2", fx)])
            .route("n2", lambda fx: [("n1", fx)])
            .invariant(
                "crashed_nodes_not_leaders",
                lambda s: all(
                    node["alive"] or node["state"]["role"] != "leader"
                    for node in s["nodes"].values()
                ),
            )
            .post(
                "term_monotonic",
                lambda prev, _ev, nxt, _fx: all(
                    nxt["nodes"][nid]["state"]["term"] >= prev["nodes"][nid]["state"]["term"]
                    for nid in prev["nodes"]
                ),
            )
            .can_always_reach(
                "all_alive",
                lambda s: all(n["alive"] for n in s["nodes"].values()),
            )
        )

        report = sys.verify(max_states=5000).assert_ok()
        self.assertTrue(report.exhaustive)
        self.assertIn("crashed", report.reached_phases)

    def test_partition_and_heal_split_brain(self) -> None:
        sys = (
            System(network=Network().partition(0.1).max_in_flight(4))
            .node("n1", _make_raft_machine())
            .node("n2", _make_raft_machine())
            .route("n1", lambda fx: [("n2", fx)])
            .route("n2", lambda fx: [("n1", fx)])
            .external("n1", ["elect"])
            .external("n2", ["elect"])
            .invariant(
                "at_most_one_leader",
                lambda s: sum(
                    1
                    for n in s["nodes"].values()
                    if n["alive"] and n["state"]["role"] == "leader"
                )
                <= 1,
            )
        )

        report = sys.verify(max_states=2000)
        self.assertFalse(report.ok)
        assert report.violation is not None
        self.assertEqual(report.violation.rule, "at_most_one_leader")

        actor = sys.actor()
        self.assertTrue(actor.step(("partition", "n1", "n2")).accepted)
        self.assertEqual(actor.phase, "partitioned")
        self.assertEqual(actor.state["faults_used"], 0)
        self.assertTrue(actor.step(("inject", "n1", "elect")).accepted)
        self.assertEqual(len(actor.state["network"]), 1)
        self.assertFalse(actor.step(("deliver", 0)).accepted)
        self.assertTrue(actor.step(("heal", "n2", "n1")).accepted)
        self.assertTrue(actor.step(("deliver", 0)).accepted)
        self.assertEqual(actor.state["nodes"]["n2"]["state"]["term"], 1)

    def test_max_faults_budget_caps_fault_steps_but_allows_recovery(self) -> None:
        sys = (
            System(network=Network().crash(0.2).partition(0.2).max_faults(1).max_in_flight(4))
            .node("n1", _make_raft_machine())
            .node("n2", _make_raft_machine())
            .route("n1", lambda fx: [("n2", fx)])
            .route("n2", lambda fx: [("n1", fx)])
            .invariant("faults_within_budget", lambda s: s["faults_used"] <= 1)
            .can_always_reach("all_alive", lambda s: all(n["alive"] for n in s["nodes"].values()))
        )
        report = sys.verify(max_states=5000).assert_ok()
        self.assertTrue(report.exhaustive)

        actor = sys.actor()
        self.assertTrue(actor.step(("crash", "n1")).accepted)
        self.assertEqual(actor.state["faults_used"], 1)
        # Second fault exceeds max_faults=1
        self.assertFalse(actor.step(("crash", "n2")).accepted)
        self.assertFalse(actor.step(("partition", "n1", "n2")).accepted)
        # Recovery (restart) is still allowed!
        self.assertTrue(actor.step(("restart", "n1")).accepted)
        self.assertEqual(actor.state["faults_used"], 1)

    def test_reorder_canonicalizes_in_flight_bag(self) -> None:
        def make_sender(msg: str) -> Machine:
            return Machine(
                init=False,
                transition=lambda s, e: (True, [msg]) if not s and e == "send" else None,
                events=["send"],
                phase=lambda s: "sent" if s else "idle",
                terminal=lambda s: s,
            )

        receiver = Machine(
            init=[],
            transition=lambda s, e: ([*s, e], []) if len(s) < 2 else None,
            events=[],
            phase=lambda s: f"got_{len(s)}",
            terminal=lambda s: len(s) == 2,
        )

        sys = (
            System(network=Network().reorder(True).max_in_flight(4))
            .node("a", make_sender("msg_a"))
            .node("b", make_sender("msg_b"))
            .node("dst", receiver)
            .route("a", lambda fx: [("dst", fx)])
            .route("b", lambda fx: [("dst", fx)])
        )

        # Inject a then b vs b then a -> canonical bag must be identical!
        a1 = sys.actor()
        self.assertTrue(a1.step(("inject", "a", "send")).accepted)
        self.assertTrue(a1.step(("inject", "b", "send")).accepted)

        a2 = sys.actor()
        self.assertTrue(a2.step(("inject", "b", "send")).accepted)
        self.assertTrue(a2.step(("inject", "a", "send")).accepted)

        self.assertEqual(a1.state["network"], a2.state["network"])
        self.assertEqual(a1.state["network"][0]["from"], "a")
        self.assertEqual(a1.state["network"][1]["from"], "b")

    def test_weighted_fuzz_dst_respects_fault_rates(self) -> None:
        # Pure fuzz mode (max_states=0) with chaos network should find the double-charge bug.
        sys = (
            System(network=util.network.flaky().max_in_flight(4))
            .node("order", _make_order_machine(), external_events=["submit"])
            .node("payment", _make_payment_machine())
            .route("order", lambda fx: [("payment", "charge")] if fx == "send_charge" else [])
            .route("payment", lambda fx: [("order", "charge_ok")] if fx == "send_charge_ok" else [])
            .invariant(
                "no_double_charge",
                lambda s: s["nodes"]["payment"]["state"]["charges"] <= 1,
            )
        )
        report = sys.verify(
            max_states=0,
            fuzz=FuzzOptions(iterations=500, max_steps=32, rng_seed=42),
        )
        self.assertFalse(report.ok)
        assert report.violation is not None
        self.assertEqual(report.violation.rule, "no_double_charge")

    def test_homogeneous_two_node_cluster_converges_and_graphs(self) -> None:
        sys = (
            System(network=util.network.clean().max_in_flight(4))
            .node("a", _make_kv_machine(), external_events=["write"])
            .node("b", _make_kv_machine())
            .route("a", lambda fx: [("b", fx)])
            .route("b", lambda fx: [("a", fx)])
            .invariant(
                "quiescent_converged",
                lambda s: bool(s["network"])
                or s["nodes"]["a"]["state"] == s["nodes"]["b"]["state"],
            )
            .can_always_reach_terminal()
        )

        report = sys.verify(max_states=1000).assert_ok()
        self.assertTrue(report.exhaustive)
        self.assertIn("terminal", report.reached_phases)
        mermaid = sys.graph().to_mermaid()
        self.assertIn("stateDiagram-v2", mermaid)
        self.assertIn("terminal", mermaid)

    def test_crashed_node_is_not_terminal(self) -> None:
        done_kv = Machine(
            init=2,
            transition=lambda s, e: None,
            events=[],
            phase=lambda s: s,
            terminal=lambda s: s == 2,
        )
        sys = (
            System(network=Network().crash(0.1).partition(0.1).max_in_flight(4))
            .node("a", done_kv)
            .node("b", done_kv)
        )
        actor = sys.actor()
        self.assertTrue(actor.is_terminal)
        self.assertEqual(actor.phase, "terminal")

        self.assertTrue(actor.step(("crash", "a")).accepted)
        self.assertFalse(actor.is_terminal)
        self.assertEqual(actor.phase, "crashed")

        self.assertTrue(actor.step(("partition", "a", "b")).accepted)
        self.assertFalse(actor.is_terminal)
        self.assertEqual(actor.phase, "degraded")

        self.assertTrue(actor.step(("restart", "a")).accepted)
        self.assertTrue(actor.step(("heal", "a", "b")).accepted)
        self.assertTrue(actor.is_terminal)
        self.assertEqual(actor.phase, "terminal")

    def test_fifo_rejects_transition_when_max_in_flight_exceeded(self) -> None:
        sys = (
            System(network=Network().max_in_flight(1))
            .node("a", _make_kv_machine(), external_events=["write"])
            .node("b", _make_kv_machine())
            .route("a", lambda fx: [("b", fx)])
            .route("b", lambda fx: [("a", fx)])
        )
        actor = sys.actor()
        self.assertTrue(actor.step(("inject", "a", "write")).accepted)
        self.assertEqual(len(actor.state["network"]), 1)
        self.assertEqual(actor.state["nodes"]["a"]["state"], 1)

        self.assertFalse(actor.step(("inject", "a", "write")).accepted)
        self.assertEqual(len(actor.state["network"]), 1)
        self.assertEqual(actor.state["nodes"]["a"]["state"], 1)

        self.assertTrue(actor.step(("deliver", 0)).accepted)
        self.assertTrue(actor.step(("inject", "a", "write")).accepted)
        self.assertEqual(actor.state["nodes"]["a"]["state"], 2)


if __name__ == "__main__":
    unittest.main()
