"""Tests for multi-machine composition with `System` and `Network`."""

from __future__ import annotations

import unittest

from spectre import Machine, Network, System


def _make_order_machine() -> Machine:
    def transition(state: str, event: str):
        if state == "idle" and event == "submit":
            return ("charging", ["send_charge"])
        if state == "charging" and event == "charge_ok":
            return ("paid", [])
        return None

    return Machine(
        init="idle",
        transition=transition,
        events=["submit", "charge_ok"],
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
        events=["charge"],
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
    def test_order_payment_saga_fifo_passes_and_unreliable_fails(self) -> None:
        def route(_sender: str, effect: str):
            if effect == "send_charge":
                return [("payment", "charge")]
            if effect == "send_charge_ok":
                return [("order", "charge_ok")]
            return []

        def build_sys(net: Network) -> Machine:
            return (
                System(
                    machines={
                        "order": _make_order_machine(),
                        "payment": _make_payment_machine(),
                    },
                    route=route,
                    network=net,
                    external_events=[("order", "submit")],
                )
                .invariant(
                    "no_double_charge",
                    lambda s: s["nodes"]["payment"]["state"]["charges"] <= 1
                    or f"charged {s['nodes']['payment']['state']['charges']} times",
                )
                .can_always_reach(
                    "order_reaches_paid",
                    lambda s: s["nodes"]["order"]["state"] == "paid",
                )
            )

        fifo_report = build_sys(Network.fifo(4)).verify(max_states=500).assert_ok()
        self.assertTrue(fifo_report.exhaustive)
        self.assertGreaterEqual(fifo_report.states_explored, 4)

        unreliable_report = build_sys(Network.unreliable(4)).verify(max_states=2000)
        self.assertFalse(unreliable_report.ok)
        self.assertIsNotNone(unreliable_report.violation)
        assert unreliable_report.violation is not None
        self.assertIn(
            unreliable_report.violation.rule,
            {"no_double_charge", "order_reaches_paid"},
        )
        self.assertLessEqual(len(unreliable_report.violation.trace), 5)

        # Duplicate-only specifically triggers no_double_charge with a 4-step minimal trace.
        dup_sys = System(
            machines={
                "order": _make_order_machine(),
                "payment": _make_payment_machine(),
            },
            route=route,
            network=Network.fifo(4).with_duplicate(True),
            external_events=[("order", "submit")],
        ).invariant(
            "no_double_charge",
            lambda s: s["nodes"]["payment"]["state"]["charges"] <= 1,
        )
        dup_report = dup_sys.verify(max_states=2000)
        self.assertFalse(dup_report.ok)
        assert dup_report.violation is not None
        self.assertEqual(dup_report.violation.rule, "no_double_charge")
        self.assertEqual(len(dup_report.violation.trace), 4)

    def test_crash_restart_preserves_durable_term_and_clears_volatile_role(self) -> None:
        def route(sender: str, effect):
            peer = "n2" if sender == "n1" else "n1"
            return [(peer, effect)]

        def wipe_volatile(s: dict) -> dict:
            return {"term": s["term"], "role": "follower"}

        sys = (
            System(
                machines={"n1": _make_raft_machine(), "n2": _make_raft_machine()},
                route=route,
                network=Network.fifo(4).with_crash(True),
                external_events=[("n1", "elect"), ("n2", "elect")],
                on_crash={"n1": wipe_volatile, "n2": wipe_volatile},
            )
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
        def route(sender: str, effect):
            peer = "n2" if sender == "n1" else "n1"
            return [(peer, effect)]

        sys = System(
            machines={"n1": _make_raft_machine(), "n2": _make_raft_machine()},
            route=route,
            network=Network.fifo(4).with_partition(True),
            external_events=[("n1", "elect"), ("n2", "elect")],
        ).invariant(
            "at_most_one_leader",
            lambda s: sum(
                1 for n in s["nodes"].values() if n["alive"] and n["state"]["role"] == "leader"
            )
            <= 1,
        )

        report = sys.verify(max_states=2000)
        self.assertFalse(report.ok)
        assert report.violation is not None
        self.assertEqual(report.violation.rule, "at_most_one_leader")

        # Also check explicit partition blocks delivery until heal via Actor.
        actor = sys.actor()
        self.assertTrue(actor.step(("partition", "n1", "n2")).accepted)
        self.assertEqual(actor.phase, "partitioned")
        self.assertTrue(actor.step(("inject", "n1", "elect")).accepted)
        self.assertEqual(len(actor.state["network"]), 1)
        self.assertFalse(actor.step(("deliver", 0)).accepted)
        self.assertTrue(actor.step(("heal", "n2", "n1")).accepted)
        self.assertTrue(actor.step(("deliver", 0)).accepted)
        self.assertEqual(actor.state["nodes"]["n2"]["state"]["term"], 1)

    def test_homogeneous_two_node_cluster_converges_and_graphs(self) -> None:
        def route(sender: str, effect):
            peer = "b" if sender == "a" else "a"
            return [(peer, effect)]

        sys = (
            System(
                machines={"a": _make_kv_machine(), "b": _make_kv_machine()},
                route=route,
                network=Network.fifo(4),
                external_events=[("a", "write")],
            )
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
        sys = System(
            machines={"a": done_kv, "b": done_kv},
            route=lambda _sender, _eff: [],
            network=Network.fifo(4).with_crash(True).with_partition(True),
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
        def route(sender: str, effect):
            peer = "b" if sender == "a" else "a"
            return [(peer, effect)]

        sys = System(
            machines={"a": _make_kv_machine(), "b": _make_kv_machine()},
            route=route,
            network=Network.fifo(1),
            external_events=[("a", "write")],
        )
        actor = sys.actor()
        self.assertTrue(actor.step(("inject", "a", "write")).accepted)
        self.assertEqual(len(actor.state["network"]), 1)
        self.assertEqual(actor.state["nodes"]["a"]["state"], 1)

        # Second write would exceed max_in_flight=1 -> must be rejected, not silently dropped!
        self.assertFalse(actor.step(("inject", "a", "write")).accepted)
        self.assertEqual(len(actor.state["network"]), 1)
        self.assertEqual(actor.state["nodes"]["a"]["state"], 1)

        # Delivering frees the slot so the next write succeeds.
        self.assertTrue(actor.step(("deliver", 0)).accepted)
        self.assertTrue(actor.step(("inject", "a", "write")).accepted)
        self.assertEqual(actor.state["nodes"]["a"]["state"], 2)


if __name__ == "__main__":
    unittest.main()
