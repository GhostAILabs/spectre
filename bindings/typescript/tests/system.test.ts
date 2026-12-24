import { describe, expect, test } from "bun:test";
import { Machine, Network, System } from "../index";

function makeOrderMachine() {
  return new Machine<string, string, string>({
    init: "idle",
    events: ["submit", "charge_ok"],
    phase: (s) => s,
    terminal: (s) => s === "paid",
    transition: (state, event) => {
      if (state === "idle" && event === "submit") {
        return ["charging", ["send_charge"]];
      }
      if (state === "charging" && event === "charge_ok") {
        return ["paid", []];
      }
      return null;
    },
  });
}

function makePaymentMachine() {
  // Intentionally non-idempotent: increments charges on every `charge` message!
  return new Machine<{ charges: number }, string, string>({
    init: { charges: 0 },
    events: ["charge"],
    phase: (s) => (s.charges === 0 ? "idle" : "charged"),
    terminal: (s) => s.charges > 0,
    transition: (state, event) => {
      if (event === "charge" && state.charges < 3) {
        return [{ charges: state.charges + 1 }, ["send_charge_ok"]];
      }
      return null;
    },
  });
}

type RaftState = { term: number; role: "follower" | "leader" };
type RaftEvent = { type: "elect" } | { type: "step_down"; term: number };

function makeRaftMachine() {
  return new Machine<RaftState, RaftEvent, number>({
    init: { term: 0, role: "follower" },
    events: [{ type: "elect" }],
    phase: (s) => s.role,
    transition: (state, event) => {
      if (event.type === "elect" && state.role === "follower" && state.term < 2) {
        const nextTerm = state.term + 1;
        return [{ term: nextTerm, role: "leader" }, [nextTerm]];
      }
      if (event.type === "step_down" && event.term >= state.term) {
        return [{ term: event.term, role: "follower" }, []];
      }
      return null;
    },
  });
}

type KvEvent = { type: "write" } | { type: "sync"; version: number };

function makeKvMachine() {
  return new Machine<number, KvEvent, number>({
    init: 0,
    events: [{ type: "write" }],
    phase: (s) => s,
    terminal: (s) => s === 2,
    transition: (state, event) => {
      if (event.type === "write" && state < 2) {
        const next = state + 1;
        return [next, [next]];
      }
      if (event.type === "sync" && event.version > state) {
        return [event.version, []];
      }
      return null;
    },
  });
}

describe("System + Network", () => {
  test("Order + Payment saga passes under FIFO and fails with shrunk counterexample under unreliable", () => {
    const route = (_sender: string, eff: string): [string, string][] => {
      if (eff === "send_charge") return [["payment", "charge"]];
      if (eff === "send_charge_ok") return [["order", "charge_ok"]];
      return [];
    };

    const buildSys = (network: Network) =>
      System.create({
        machines: {
          order: makeOrderMachine(),
          payment: makePaymentMachine(),
        },
        route,
        network,
        externalEvents: [["order", "submit"]],
      })
        .invariant(
          "no_double_charge",
          (s) =>
            s.nodes.payment.state.charges <= 1 ||
            `payment charged ${s.nodes.payment.state.charges} times`
        )
        .canAlwaysReach(
          "order_reaches_paid",
          (s) => s.nodes.order.state === "paid"
        );

    const fifoReport = buildSys(Network.fifo(4)).verify({ maxStates: 500 }).assertOk();
    expect(fifoReport.exhaustive).toBe(true);
    expect(fifoReport.statesExplored).toBeGreaterThanOrEqual(4);

    const unrelReport = buildSys(Network.unreliable(4)).verify({ maxStates: 2000 });
    expect(unrelReport.ok).toBe(false);
    expect(unrelReport.violation).not.toBeNull();
    expect(["no_double_charge", "order_reaches_paid"]).toContain(
      unrelReport.violation!.rule
    );
    expect(unrelReport.violation!.trace.length).toBeLessThanOrEqual(5);

    // Duplicate-only catches `no_double_charge` directly with a 4-step minimal trace.
    const dupSys = new System({
      machines: {
        order: makeOrderMachine(),
        payment: makePaymentMachine(),
      },
      route,
      network: Network.fifo(4).withDuplicate(true),
      externalEvents: [["order", "submit"]],
    }).invariant(
      "no_double_charge",
      (s) => s.nodes.payment.state.charges <= 1
    );
    expect(dupSys).toBeInstanceOf(Machine);
    expect(dupSys).toBeInstanceOf(System);

    const dupReport = dupSys.verify({ maxStates: 2000 });
    expect(dupReport.ok).toBe(false);
    expect(dupReport.violation!.rule).toBe("no_double_charge");
    expect(dupReport.violation!.trace.length).toBe(4);
  });

  test("Crash + Restart preserves durable term and resets volatile role via onCrash", () => {
    const wipeVolatile = (s: RaftState): RaftState => ({
      term: s.term,
      role: "follower",
    });

    const sys = System.create<RaftState, RaftEvent, number>({
      machines: { n1: makeRaftMachine(), n2: makeRaftMachine() },
      route: (sender, term) => [
        [sender === "n1" ? "n2" : "n1", { type: "step_down", term }],
      ],
      network: Network.fifo(4).withCrash(true),
      externalEvents: [
        ["n1", { type: "elect" }],
        ["n2", { type: "elect" }],
      ],
      onCrash: { n1: wipeVolatile, n2: wipeVolatile },
    })
      .invariant("crashed_nodes_not_leaders", (s) =>
        Object.values(s.nodes).every((n) => n.alive || n.state.role !== "leader")
      )
      .post("term_monotonic", (prev, _ev, next) =>
        Object.keys(prev.nodes).every(
          (nid) => next.nodes[nid].state.term >= prev.nodes[nid].state.term
        )
      )
      .canAlwaysReach("all_alive", (s) =>
        Object.values(s.nodes).every((n) => n.alive)
      );

    const report = sys.verify({ maxStates: 5000 }).assertOk();
    expect(report.exhaustive).toBe(true);
    expect(report.reachedPhases).toContain("crashed");
  });

  test("Network partition causes split-brain and heal restores delivery", () => {
    const sys = System.create<RaftState, RaftEvent, number>({
      machines: { n1: makeRaftMachine(), n2: makeRaftMachine() },
      route: (sender, term) => [
        [sender === "n1" ? "n2" : "n1", { type: "step_down", term }],
      ],
      network: Network.fifo(4).withPartition(true),
      externalEvents: [
        ["n1", { type: "elect" }],
        ["n2", { type: "elect" }],
      ],
    }).invariant("at_most_one_leader", (s) => {
      const leaders = Object.values(s.nodes).filter(
        (n) => n.alive && n.state.role === "leader"
      ).length;
      return leaders <= 1 || `split-brain: ${leaders} leaders`;
    });

    const report = sys.verify({ maxStates: 2000 });
    expect(report.ok).toBe(false);
    expect(report.violation!.rule).toBe("at_most_one_leader");

    // Verify explicit partition blocks delivery until heal via Actor.
    const actor = sys.actor();
    expect(actor.step({ type: "partition", a: "n1", b: "n2" }).accepted).toBe(true);
    expect(actor.phase).toBe("partitioned");
    expect(
      actor.step({ type: "inject", to: "n1", event: { type: "elect" } }).accepted
    ).toBe(true);
    expect(actor.state.network.length).toBe(1);
    expect(actor.step({ type: "deliver", index: 0 }).accepted).toBe(false);
    expect(actor.step({ type: "heal", a: "n2", b: "n1" }).accepted).toBe(true);
    expect(actor.step({ type: "deliver", index: 0 }).accepted).toBe(true);
    expect(actor.state.nodes.n2.state.term).toBe(1);
  });

  test("Homogeneous 2-node cluster converges and exports phase graph", () => {
    const sys = System.create<number, KvEvent, number>({
      machines: { a: makeKvMachine(), b: makeKvMachine() },
      route: (sender, version) => [
        [sender === "a" ? "b" : "a", { type: "sync", version }],
      ],
      network: Network.fifo(4),
      externalEvents: [["a", { type: "write" }]],
    })
      .invariant(
        "quiescent_converged",
        (s) => s.network.length > 0 || s.nodes.a.state === s.nodes.b.state
      )
      .canAlwaysReachTerminal();

    const report = sys.verify({ maxStates: 1000 }).assertOk();
    expect(report.exhaustive).toBe(true);
    expect(report.reachedPhases).toContain("terminal");
    const mermaid = sys.graph().toMermaid();
    expect(mermaid).toContain("stateDiagram-v2");
    expect(mermaid).toContain("terminal");
  });
});
