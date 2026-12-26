import { describe, expect, it } from "bun:test";
import { Machine } from "../index.js";

type Ledger = {
  phase: "idle" | "pending" | "settled";
  balance: number;
  version: number;
  activeTx: boolean;
  logId: number;
};

type Ev = "start" | "commit" | "cancel" | "noop";

function makeLedgerMachine(dynamicEvents: boolean, useStateKey: boolean) {
  const init: Ledger = {
    phase: "idle",
    balance: 0,
    version: 0,
    activeTx: false,
    logId: 0,
  };
  const allEvents: Ev[] = ["start", "commit", "cancel", "noop"];
  const m = new Machine<Ledger, Ev, string, "idle" | "pending" | "settled">({
    init,
    phase: (s) => s.phase,
    terminal: (s) => s.phase === "settled",
    events: dynamicEvents ? () => allEvents : allEvents,
    stateKey: useStateKey
      ? (s) => ({
          phase: s.phase,
          balance: s.balance,
          version: s.version,
          activeTx: s.activeTx,
        })
      : undefined,
    transition(s, e) {
      const next = { ...s, logId: (s.logId + 1) & 0xffff };
      if (s.phase === "idle" && e === "start" && s.version < 2) {
        return [{ ...next, phase: "pending", activeTx: true, version: s.version + 1 }, ["started"]];
      }
      if (s.phase === "pending" && e === "commit") {
        return [
          {
            ...next,
            phase: "settled",
            activeTx: false,
            balance: s.balance + 10,
            version: s.version + 1,
          },
          ["committed"],
        ];
      }
      if (s.phase === "pending" && e === "cancel" && s.version < 2) {
        return [{ ...next, phase: "idle", activeTx: false }, []];
      }
      return null;
    },
  });
  return m
    .assume("single_writer", (_s, e) => e !== "noop")
    .invariant("non_negative_balance", (s) => s.balance >= 0)
    .invariant("no_double_spend", (s) => s.balance <= 100)
    .canAlwaysReach("settled", (s) => s.phase === "settled")
    .post("monotone_version", (prev, _ev, next) => next.version >= prev.version)
    .inPhase("idle", "no_active_tx", (s) => !s.activeTx);
}

describe("VerifyReport.scopeSummary", () => {
  it("matches spectre proof-scope v1 with sorted finite event names and custom state_key", () => {
    const report = makeLedgerMachine(false, true).verify(10_000).assertOk();
    expect(report.scopeSummary()).toBe(
      [
        "spectre proof-scope v1",
        "bounds: max_states=10000 max_depth=none exhaustive=true",
        "state_key: custom",
        "events: [cancel, commit, noop, start]",
        "invariants: [no_double_spend, non_negative_balance]",
        "reachability: [settled]",
        "transitions: [monotone_version]",
        "phase_rules: [idle:no_active_tx]",
        "assumptions: [single_writer]",
      ].join("\n")
    );
  });

  it("matches Rust output byte-for-byte for dynamic events", () => {
    const report = makeLedgerMachine(true, true).verify(10_000).assertOk();
    expect(report.scopeSummary()).toBe(
      [
        "spectre proof-scope v1",
        "bounds: max_states=10000 max_depth=none exhaustive=true",
        "state_key: custom",
        "events: dynamic",
        "invariants: [no_double_spend, non_negative_balance]",
        "reachability: [settled]",
        "transitions: [monotone_version]",
        "phase_rules: [idle:no_active_tx]",
        "assumptions: [single_writer]",
      ].join("\n")
    );
  });

  it("reports identity state_key, max_depth, and failing runs accurately", () => {
    const m = makeLedgerMachine(false, false).invariant("never_settled", (s) => s.phase !== "settled");
    const report = m.verify({ maxStates: 50, maxDepth: 4 });
    expect(report.ok).toBe(false);
    expect(report.scopeSummary()).toBe(
      [
        "spectre proof-scope v1",
        "bounds: max_states=50 max_depth=4 exhaustive=false",
        "state_key: identity",
        "events: [cancel, commit, noop, start]",
        "invariants: [never_settled, no_double_spend, non_negative_balance]",
        "reachability: [settled]",
        "transitions: [monotone_version]",
        "phase_rules: [idle:no_active_tx]",
        "assumptions: [single_writer]",
      ].join("\n")
    );
  });

  it("reports fuzz max_steps, zero-state identity state_key, keyed fallback, escaping, and reachability", () => {
    const fuzzReport = makeLedgerMachine(false, true).verify({
      maxStates: 0,
      maxDepth: 1,
      fuzz: { iterations: 2, maxSteps: 8, seed: 1 },
    });
    expect(fuzzReport.scopeSummary()).toContain(
      "bounds: max_states=0 max_steps=8 exhaustive=false\nstate_key: identity"
    );
    expect(fuzzReport.scopeSummary()).not.toContain("max_depth=");

    // maxStates: 0 with fuzz: true also never reports state_key: custom.
    const defaultFuzzZero = makeLedgerMachine(false, true).verify({ maxStates: 0, fuzz: true });
    expect(defaultFuzzZero.scopeSummary()).toContain(
      "bounds: max_states=0 max_steps=64 exhaustive=false\nstate_key: identity"
    );

    // Keyed BFS + fuzz fallback violation preserves state_key: custom and reports max_steps.
    const fallbackM = new Machine<number, "inc", never, "ok" | "boom">({
      init: 0,
      phase: (s) => (s < 5 ? "ok" : "boom"),
      events: ["inc"],
      stateKey: (s) => s,
      transition: (s) => [s + 1, []],
    }).invariant("below_5", (s) => s < 5);
    const fallbackFail = fallbackM.verify({
      maxStates: 2,
      fuzz: { iterations: 10, maxSteps: 10, seed: 1 },
    });
    expect(fallbackFail.ok).toBe(false);
    expect(fallbackFail.scopeSummary()).toContain(
      "bounds: max_states=2 max_depth=none max_steps=10 exhaustive=false\nstate_key: custom"
    );

    // Escaping for event names and rule names prevents ambiguity.
    const escapedM = new Machine<number, string, never, "done">({
      init: 0,
      phase: () => "done",
      terminal: () => true,
      events: ["a, b", "line1\nline2"],
      transition: () => null,
    }).invariant("x, y", () => true);
    const escapedSummary = escapedM.verify(10).scopeSummary();
    expect(escapedSummary).toContain('events: ["a, b", "line1\\nline2"]');
    expect(escapedSummary).toContain('invariants: ["x, y"]');

    const reachFail = makeLedgerMachine(false, false)
      .canAlwaysReach("impossible", (s) => s.balance > 999)
      .verify(10_000);
    expect(reachFail.ok).toBe(false);
    expect(reachFail.exhaustive).toBe(false);
    expect(reachFail.scopeSummary()).toContain(
      "bounds: max_states=10000 max_depth=none exhaustive=true"
    );
  });

  it("constructs Machine with non-canonicalizable static events (class, symbol, fn, cyclic) without throwing", () => {
    class CustomEvent {
      readonly tag = "custom";
    }
    const sym = Symbol("s");
    const fn = () => {};
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;

    const m = new Machine<number, unknown, never, "done">({
      init: 0,
      phase: () => "done",
      terminal: () => true,
      events: [new CustomEvent(), sym, fn, cyclic],
      transition: (s, ev) => (ev instanceof CustomEvent ? [s + 1, []] : null),
    });

    const actor = m.actor();
    expect(actor.step(new CustomEvent()).accepted).toBe(true);
    expect(actor.state).toBe(1);

    // Distinct primitive event types ("1", 1, 1n) produce distinct scope summaries.
    const makePrim = (ev: unknown) =>
      new Machine<number, unknown, never, "done">({
        init: 0,
        phase: () => "done",
        terminal: () => true,
        events: [ev],
        transition: () => null,
      })
        .verify(10)
        .scopeSummary();

    const sStr = makePrim("1");
    const sNum = makePrim(1);
    const sBig = makePrim(1n);
    expect(sStr).not.toBe(sNum);
    expect(sStr).not.toBe(sBig);
    expect(sNum).not.toBe(sBig);
  });

  it("handles sparse static event arrays without throwing during verify", () => {
    const evs: string[] = [];
    evs[1] = "go";
    const m = new Machine<number, string | undefined, never, "done">({
      init: 0,
      phase: () => "done",
      terminal: () => true,
      events: evs,
      transition: (s, ev) => (ev === "go" && s === 0 ? [1, []] : null),
    });
    const report = m.verify(10).assertOk();
    expect(report.scopeSummary()).toContain("events: [#undefined, go]");
  });
});
