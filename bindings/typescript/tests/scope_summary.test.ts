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
  it("matches spectre proof-scope v1 with finite(4) and custom state_key", () => {
    const report = makeLedgerMachine(false, true).verify(10_000).assertOk();
    expect(report.scopeSummary()).toBe(
      [
        "spectre proof-scope v1",
        "bounds: max_states=10000 max_depth=none exhaustive=true",
        "state_key: custom",
        "events: finite(4)",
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
        "events: finite(4)",
        "invariants: [never_settled, no_double_spend, non_negative_balance]",
        "reachability: [settled]",
        "transitions: [monotone_version]",
        "phase_rules: [idle:no_active_tx]",
        "assumptions: [single_writer]",
      ].join("\n")
    );
  });

  it("normalizes fuzz-only maxDepth/stateKey and marks reachability failures exhaustive", () => {
    const fuzzReport = makeLedgerMachine(false, true).verify({
      maxStates: 0,
      maxDepth: 1,
      fuzz: { iterations: 2, maxSteps: 8, seed: 1 },
    });
    expect(fuzzReport.scopeSummary()).toContain(
      "bounds: max_states=0 max_depth=none exhaustive=false\nstate_key: identity"
    );

    const reachFail = makeLedgerMachine(false, false)
      .canAlwaysReach("impossible", (s) => s.balance > 999)
      .verify(10_000);
    expect(reachFail.ok).toBe(false);
    expect(reachFail.exhaustive).toBe(false);
    expect(reachFail.scopeSummary()).toContain(
      "bounds: max_states=10000 max_depth=none exhaustive=true"
    );
  });
});
