import { describe, expect, test } from "bun:test";
import { Machine, Network, System, util } from "../index";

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

describe("System + Network + util.network", () => {
  test("Network builder validation and util.network presets", () => {
    const clean = util.network.clean();
    expect(clean.dropRate).toBe(0);
    expect(clean.duplicateRate).toBe(0);
    expect(clean.reorderEnabled).toBe(false);
    expect(clean.crashRate).toBe(0);
    expect(clean.partitionRate).toBe(0);
    expect(clean.inFlightLimit).toBe(8);
    expect(clean.faultLimit).toBeUndefined();

    const flaky = util.network.flaky();
    expect(flaky.dropRate).toBe(0.05);
    expect(flaky.duplicateRate).toBe(0.02);
    expect(flaky.reorderEnabled).toBe(true);
    expect(flaky.crashRate).toBe(0);
    expect(flaky.partitionRate).toBe(0);

    const chaos = util.network.chaos();
    expect(chaos.dropRate).toBe(0.05);
    expect(chaos.duplicateRate).toBe(0.02);
    expect(chaos.reorderEnabled).toBe(true);
    expect(chaos.crashRate).toBe(0.01);
    expect(chaos.partitionRate).toBe(0.02);

    const custom = new Network()
      .drop(0.1)
      .duplicate(0.2)
      .reorder(true)
      .crash(0.05)
      .partition(0.03)
      .maxFaults(2)
      .maxInFlight(4);
    expect(custom.dropRate).toBe(0.1);
    expect(custom.duplicateRate).toBe(0.2);
    expect(custom.reorderEnabled).toBe(true);
    expect(custom.crashRate).toBe(0.05);
    expect(custom.partitionRate).toBe(0.03);
    expect(custom.faultLimit).toBe(2);
    expect(custom.inFlightLimit).toBe(4);

    // Invalid rates rejected
    expect(() => new Network().drop(-0.1)).toThrow(RangeError);
    expect(() => new Network().drop(1.1)).toThrow(RangeError);
    expect(() => new Network().drop(Number.NaN)).toThrow(RangeError);
    expect(() => new Network().duplicate(Number.POSITIVE_INFINITY)).toThrow(RangeError);
    expect(() => new Network().crash(-1)).toThrow(RangeError);
    expect(() => new Network().partition(2)).toThrow(RangeError);
    expect(() => new Network().maxFaults(-1)).toThrow(RangeError);
    expect(() => new Network().maxInFlight(-1)).toThrow(RangeError);
    expect(() => new Network().maxInFlight(1.5)).toThrow(RangeError);
  });

  test("Heterogeneous Order + Payment saga passes under clean and fails with shrunk trace under flaky", () => {
    const buildSys = (network: Network) =>
      new System(network)
        .node("order", makeOrderMachine())
        .node("payment", makePaymentMachine())
        .route("order", (eff) => (eff === "send_charge" ? [["payment", "charge"]] : []))
        .route("payment", (eff) =>
          eff === "send_charge_ok" ? [["order", "charge_ok"]] : []
        )
        .external("order", ["submit"])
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

    const cleanReport = buildSys(util.network.clean().maxInFlight(4))
      .verify({ maxStates: 500 })
      .assertOk();
    expect(cleanReport.exhaustive).toBe(true);
    expect(cleanReport.statesExplored).toBeGreaterThanOrEqual(4);

    const flakyReport = buildSys(util.network.flaky().maxInFlight(4)).verify({
      maxStates: 2000,
    });
    expect(flakyReport.ok).toBe(false);
    expect(flakyReport.violation).not.toBeNull();
    expect(["no_double_charge", "order_reaches_paid"]).toContain(
      flakyReport.violation!.rule
    );
    expect(flakyReport.violation!.trace.length).toBeLessThanOrEqual(5);

    // Duplicate-only catches `no_double_charge` directly with a 4-step minimal trace.
    const dupSys = new System(new Network().duplicate(0.1).maxInFlight(4))
      .node("order", makeOrderMachine())
      .node("payment", makePaymentMachine())
      .route("order", (eff) => (eff === "send_charge" ? [["payment", "charge"]] : []))
      .route("payment", (eff) =>
        eff === "send_charge_ok" ? [["order", "charge_ok"]] : []
      )
      .external("order", ["submit"])
      .invariant("no_double_charge", (s) => s.nodes.payment.state.charges <= 1);

    expect(dupSys).toBeInstanceOf(Machine);
    expect(dupSys).toBeInstanceOf(System);

    const dupReport = dupSys.verify({ maxStates: 2000 });
    expect(dupReport.ok).toBe(false);
    expect(dupReport.violation!.rule).toBe("no_double_charge");
    expect(dupReport.violation!.trace.length).toBe(4);
  });

  test("maxFaults caps total fault transitions and tracks faultsUsed", () => {
    const sys = new System(new Network().drop(0.5).maxFaults(1).maxInFlight(4))
      .node("a", makeKvMachine())
      .node("b", makeKvMachine())
      .route("a", (version) => [["b", { type: "sync", version }]])
      .external("a", [{ type: "write" }])
      .invariant("faults_capped", (s) => s.faultsUsed <= 1);

    const report = sys.verify({ maxStates: 1000 }).assertOk();
    expect(report.exhaustive).toBe(true);

    const actor = sys.actor();
    expect(actor.state.faultsUsed).toBe(0);
    expect(
      actor.step({ type: "inject", to: "a", event: { type: "write" } }).accepted
    ).toBe(true);
    expect(actor.step({ type: "drop", index: 0 }).accepted).toBe(true);
    expect(actor.state.faultsUsed).toBe(1);

    expect(
      actor.step({ type: "inject", to: "a", event: { type: "write" } }).accepted
    ).toBe(true);
    // Second drop must be rejected because maxFaults = 1
    expect(actor.step({ type: "drop", index: 0 }).accepted).toBe(false);
    expect(actor.state.faultsUsed).toBe(1);
  });

  test("Canonical sorted bag deduplicates reordered network states", () => {
    const sender = new Machine<number, string, string>({
      init: 0,
      events: ["send_b", "send_a"],
      transition: (s, ev) => {
        if (s < 2 && (ev === "send_a" || ev === "send_b")) {
          return [s + 1, [ev]];
        }
        return null;
      },
    });
    const receiver = new Machine<number, string, never>({
      init: 0,
      events: [],
      transition: (s, _ev) => [s + 1, []],
    });

    const sys = new System(new Network().reorder(true).maxInFlight(4))
      .node("s", sender)
      .node("r", receiver)
      .route("s", (eff) => [["r", eff]])
      .external("s", ["send_b", "send_a"]);

    const actor = sys.actor();
    expect(actor.step({ type: "inject", to: "s", event: "send_b" }).accepted).toBe(true);
    expect(actor.step({ type: "inject", to: "s", event: "send_a" }).accepted).toBe(true);
    // Sorted bag places "send_a" before "send_b" canonically
    expect(actor.state.network.map((e) => e.event)).toEqual(["send_a", "send_b"]);
  });

  test("Weighted Fuzz/DST finds double-charge violation under flaky network", () => {
    const sys = new System(util.network.flaky().maxInFlight(4))
      .node("order", makeOrderMachine())
      .node("payment", makePaymentMachine())
      .route("order", (eff) => (eff === "send_charge" ? [["payment", "charge"]] : []))
      .route("payment", (eff) =>
        eff === "send_charge_ok" ? [["order", "charge_ok"]] : []
      )
      .external("order", ["submit"])
      .invariant("no_double_charge", (s) => s.nodes.payment.state.charges <= 1);

    const fuzzReport = sys.verify({
      maxStates: 0,
      fuzz: { iterations: 500, maxSteps: 20, rngSeed: 42 },
    });
    expect(fuzzReport.ok).toBe(false);
    expect(fuzzReport.violation).not.toBeNull();
    expect(fuzzReport.violation!.rule).toBe("no_double_charge");
  });

  test("Crash + Restart preserves durable term and resets volatile role via onCrash", () => {
    const wipeVolatile = (s: RaftState): RaftState => ({
      term: s.term,
      role: "follower",
    });

    const sys = new System<RaftState, RaftEvent, number>(
      new Network().crash(0.1).maxInFlight(4).maxFaults(2)
    )
      .node("n1", makeRaftMachine(), { onCrash: wipeVolatile })
      .node("n2", makeRaftMachine(), { onCrash: wipeVolatile })
      .route("n1", (term) => [["n2", { type: "step_down", term }]])
      .route("n2", (term) => [["n1", { type: "step_down", term }]])
      .external("n1", [{ type: "elect" }])
      .external("n2", [{ type: "elect" }])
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
    const sys = new System<RaftState, RaftEvent, number>(
      new Network().partition(0.1).maxInFlight(4)
    )
      .node("n1", makeRaftMachine())
      .node("n2", makeRaftMachine())
      .route("n1", (term) => [["n2", { type: "step_down", term }]])
      .route("n2", (term) => [["n1", { type: "step_down", term }]])
      .external("n1", [{ type: "elect" }])
      .external("n2", [{ type: "elect" }])
      .invariant("at_most_one_leader", (s) => {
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
    const sys = new System<number, KvEvent, number>(util.network.clean().maxInFlight(4))
      .node("a", makeKvMachine())
      .node("b", makeKvMachine())
      .route("a", (version) => [["b", { type: "sync", version }]])
      .route("b", (version) => [["a", { type: "sync", version }]])
      .external("a", [{ type: "write" }])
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

  test("Crashed node is never terminal and phase reflects crash/degraded", () => {
    const doneKv = new Machine<number, KvEvent, number>({
      init: 2,
      events: [],
      phase: (s) => s,
      terminal: (s) => s === 2,
      transition: () => null,
    });
    const sys = new System(
      new Network().crash(0.1).partition(0.1).maxInFlight(4)
    )
      .node("a", doneKv)
      .node("b", doneKv);
    const actor = sys.actor();
    expect(actor.isTerminal).toBe(true);
    expect(actor.phase).toBe("terminal");

    expect(actor.step({ type: "crash", node: "a" }).accepted).toBe(true);
    expect(actor.isTerminal).toBe(false);
    expect(actor.phase).toBe("crashed");

    expect(actor.step({ type: "partition", a: "a", b: "b" }).accepted).toBe(true);
    expect(actor.isTerminal).toBe(false);
    expect(actor.phase).toBe("degraded");

    expect(actor.step({ type: "restart", node: "a" }).accepted).toBe(true);
    expect(actor.step({ type: "heal", a: "a", b: "b" }).accepted).toBe(true);
    expect(actor.isTerminal).toBe(true);
    expect(actor.phase).toBe("terminal");
  });

  test("Clean network rejects transition instead of silently dropping over maxInFlight", () => {
    const sys = new System<number, KvEvent, number>(new Network().maxInFlight(1))
      .node("a", makeKvMachine())
      .node("b", makeKvMachine())
      .route("a", (version) => [["b", { type: "sync", version }]])
      .external("a", [{ type: "write" }]);
    const actor = sys.actor();

    expect(
      actor.step({ type: "inject", to: "a", event: { type: "write" } }).accepted
    ).toBe(true);
    expect(actor.state.network.length).toBe(1);
    expect(actor.state.nodes.a.state).toBe(1);

    // Second write would exceed maxInFlight=1 -> must be rejected, not silently dropped!
    expect(
      actor.step({ type: "inject", to: "a", event: { type: "write" } }).accepted
    ).toBe(false);
    expect(actor.state.network.length).toBe(1);
    expect(actor.state.nodes.a.state).toBe(1);

    // Delivering frees capacity so the next write succeeds.
    expect(actor.step({ type: "deliver", index: 0 }).accepted).toBe(true);
    expect(
      actor.step({ type: "inject", to: "a", event: { type: "write" } }).accepted
    ).toBe(true);
    expect(actor.state.nodes.a.state).toBe(2);
  });

  test("Handles omitted child effects, prototype node IDs, child stateKey, and unknown IDs", () => {
    const m = new Machine<{ v: number; ignored: number }, string, never>({
      init: { v: 0, ignored: 0 },
      events: ["inc"],
      stateKey: (s) => s.v,
      transition: (s, ev) =>
        ev === "inc" && s.v < 2
          ? ([{ v: s.v + 1, ignored: s.ignored + 10 }] as unknown as [
              { v: number; ignored: number },
              never[],
            ])
          : null,
    });
    const sys = new System(new Network().crash(0.1).maxInFlight(2).maxFaults(2))
      .node("toString", m)
      .external("toString", ["inc"])
      .invariant("state_stays_object", (s) => typeof s.nodes.toString.state === "object");

    const report = sys.verify({ maxStates: 50 }).assertOk();
    expect(report.exhaustive).toBe(true);

    // Unknown external node throws on build
    expect(() =>
      new System().node("a", makeKvMachine()).external("typo", [{ type: "write" }]).toMachine()
    ).toThrow(/unknown node/);

    // Unknown route destination throws on transition
    const badRoute = new System()
      .node("a", makeKvMachine())
      .route("a", () => [["typo", { type: "sync", version: 1 }]])
      .external("a", [{ type: "write" }]);
    expect(() =>
      badRoute.actor().step({ type: "inject", to: "a", event: { type: "write" } })
    ).toThrow(/unknown destination node/);
  });
});
