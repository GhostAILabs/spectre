/**
 * Shared cross-language conformance spec runner (TypeScript / Bun).
 *
 * Loads `conformance/spec.json` and verifies every test vector against the
 * TypeScript binding (`Machine` BFS + `assume` + `assertOk`, `System` + `Network`,
 * and `SmtProof.forMachine` with `BuiltIn`), guaranteeing identical results with
 * Rust and Python.
 */

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { BuiltIn, Machine, Network, SmtProof, System, smt } from "../index";

type SpecPhase = "init" | "running" | "stuck" | "done";
type SpecEvent =
  | "inc"
  | "finish"
  | "ping"
  | "noop_reject"
  | "stall"
  | "reopen"
  | "jump_bad";

interface SpecState {
  phase: SpecPhase;
  count: number;
}

interface SpecCase {
  id: string;
  capability: string;
  description: string;
  machine: {
    limit: number;
    allow_stuck: boolean;
    allow_ping: boolean;
    allow_reject: boolean;
    allow_corrupt_terminal: boolean;
    allow_jump_bad: boolean;
  };
  rules: {
    invariant_max_count: number | null;
    allowed_phase_transitions: [SpecPhase, SpecPhase][] | null;
    terminal_immutable: boolean;
    can_always_reach_terminal: boolean;
    assumptions: string[];
  };
  config: {
    max_states: number;
    max_depth: number | null;
  };
  expected: {
    ok: boolean;
    exhaustive: boolean;
    states_explored: number | null;
    dead_end_states: number | null;
    assumptions: string[];
    violation_kind: string | null;
    rule: string | null;
    trace: SpecEvent[] | null;
  };
}

interface SystemSpecCase {
  id: string;
  capability: string;
  description: string;
  topology: "order_payment" | "fan_in_sink";
  network: {
    drop: number;
    duplicate: number;
    reorder: boolean;
    max_faults: number | null;
    max_in_flight: number;
  };
  config: {
    max_states: number;
  };
  expected: {
    ok: boolean;
    exhaustive: boolean;
    states_explored: number | null;
    violation_kind: string | null;
    rule: string | null;
  };
}

interface SmtSpecCase {
  id: string;
  capability: string;
  description: string;
  machine: {
    cap: number;
    off_by_one: boolean;
  };
  assumptions: string[];
  expected: {
    ok: boolean;
    status: string;
    min_obligations_checked: number;
    invariant: string | null;
    assumptions: string[];
  };
}

interface ConformanceSpec {
  schema_version: number;
  capabilities: Record<string, string>;
  cases: SpecCase[];
  system_cases: SystemSpecCase[];
  smt_cases: SmtSpecCase[];
}

const SPEC_PATH = resolve(import.meta.dir, "../../../conformance/spec.json");
const UNSUPPORTED_PATH = resolve(
  import.meta.dir,
  "../../../conformance/unsupported.json"
);
const spec: ConformanceSpec = JSON.parse(readFileSync(SPEC_PATH, "utf-8"));
const unsupportedTs: Record<string, string> = JSON.parse(
  readFileSync(UNSUPPORTED_PATH, "utf-8")
).typescript;
const declaredCapabilities = new Set(Object.keys(spec.capabilities));
for (const cap of Object.keys(unsupportedTs)) {
  if (!declaredCapabilities.has(cap)) {
    throw new Error(
      `conformance/unsupported.json[typescript] references unknown capability: ${cap}`
    );
  }
}

function buildModel(specCase: SpecCase) {
  const {
    limit,
    allow_stuck,
    allow_ping,
    allow_reject,
    allow_corrupt_terminal,
    allow_jump_bad,
  } = specCase.machine;

  const model = new Machine<SpecState, SpecEvent, string, undefined, SpecPhase>({
    init: { phase: "init", count: 0 },
    transition: (state, event) => {
      if (event === "noop_reject") return null;
      if (event === "reopen") {
        if (state.phase === "done" && allow_corrupt_terminal) {
          return [{ phase: "running", count: state.count }, []];
        }
        return null;
      }
      if (event === "inc") {
        if (state.phase === "init" || state.phase === "running") {
          return [
            { phase: "running", count: Math.min(state.count + 1, limit) },
            [],
          ];
        }
        return null;
      }
      if (event === "finish") {
        if (state.phase === "init" || state.phase === "running") {
          return [{ phase: "done", count: state.count }, []];
        }
        return null;
      }
      if (event === "ping") {
        if (state.phase === "running" && allow_ping) {
          return [state, ["ping"]];
        }
        return null;
      }
      if (event === "stall") {
        if (state.phase === "running" && allow_stuck && state.count === 1) {
          return [{ phase: "stuck", count: state.count }, []];
        }
        return null;
      }
      if (event === "jump_bad") {
        if (
          (state.phase === "init" || state.phase === "running") &&
          allow_jump_bad
        ) {
          return [{ phase: "running", count: limit + 1 }, []];
        }
        return null;
      }
      return null;
    },
    events: (state) => {
      if (state.phase === "done") {
        return allow_corrupt_terminal ? ["reopen"] : [];
      }
      if (state.phase === "stuck") return [];
      if (state.phase === "init") {
        const out: SpecEvent[] = ["inc", "finish"];
        if (allow_reject) out.push("noop_reject");
        return out;
      }
      const out: SpecEvent[] = ["inc", "finish"];
      if (allow_ping) out.push("ping");
      if (allow_reject) out.push("noop_reject");
      if (allow_stuck && state.count === 1) out.push("stall");
      if (allow_jump_bad && state.count >= 2) out.push("jump_bad");
      return out;
    },
    phase: (s) => s.phase,
    terminal: (s) => s.phase === "done",
  });

  const { rules } = specCase;
  for (const assumption of rules.assumptions ?? []) {
    if (assumption === "no_jump_bad") {
      model.assume("no_jump_bad", (_s, ev) => ev !== "jump_bad");
    } else {
      throw new Error(`unknown assumption: ${assumption}`);
    }
  }
  if (rules.invariant_max_count !== null) {
    const cap = rules.invariant_max_count;
    model.invariant("max_count", (s) =>
      s.count <= cap ? true : "count exceeded max_count"
    );
  }
  if (rules.allowed_phase_transitions !== null) {
    model.allowPhaseTransitions(rules.allowed_phase_transitions);
  }
  if (rules.terminal_immutable) {
    model.terminalImmutable();
  }
  if (rules.can_always_reach_terminal) {
    model.canAlwaysReachTerminal();
  }

  return model;
}

function buildNetwork(cfg: SystemSpecCase["network"]): Network {
  let net = new Network()
    .drop(cfg.drop)
    .duplicate(cfg.duplicate)
    .reorder(cfg.reorder)
    .maxInFlight(cfg.max_in_flight);
  if (cfg.max_faults !== null) {
    net = net.maxFaults(cfg.max_faults);
  }
  return net;
}

function buildOrderPaymentSystem(net: Network) {
  const order = new Machine<string, string, string>({
    init: "idle",
    events: [],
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

  const payment = new Machine<{ charges: number }, string, string>({
    init: { charges: 0 },
    events: [],
    phase: (s) => (s.charges === 0 ? "idle" : "charged"),
    terminal: (s) => s.charges > 0,
    transition: (state, event) => {
      if (event === "charge" && state.charges < 3) {
        return [{ charges: state.charges + 1 }, ["send_charge_ok"]];
      }
      return null;
    },
  });

  return new System(net)
    .node("order", order)
    .node("payment", payment)
    .route("order", (eff) => (eff === "send_charge" ? [["payment", "charge"]] : []))
    .route("payment", (eff) => (eff === "send_charge_ok" ? [["order", "charge_ok"]] : []))
    .external("order", ["submit"])
    .invariant("no_double_charge", (s) =>
      s.nodes.payment.state.charges <= 1
        ? true
        : `payment charged ${s.nodes.payment.state.charges} times`
    );
}

function buildFanInSystem(net: Network) {
  const makeSender = () =>
    new Machine<boolean, string, string>({
      init: false,
      events: [],
      phase: (s) => (s ? "sent" : "ready"),
      terminal: (s) => s,
      transition: (sent, event) => {
        if (!sent && event === "go") {
          return [true, ["sent"]];
        }
        return null;
      },
    });

  const sink = new Machine<{ gotA: boolean; gotB: boolean }, string, never>({
    init: { gotA: false, gotB: false },
    events: [],
    phase: (s) => (s.gotA && s.gotB ? "done" : "waiting"),
    terminal: (s) => s.gotA && s.gotB,
    transition: (state, event) => {
      if (event === "from_a" && !state.gotA) {
        return [{ gotA: true, gotB: state.gotB }, []];
      }
      if (event === "from_b" && !state.gotB) {
        return [{ gotA: state.gotA, gotB: true }, []];
      }
      return null;
    },
  });

  return new System(net)
    .node("a", makeSender())
    .node("b", makeSender())
    .node("sink", sink)
    .route("a", () => [["sink", "from_a"]])
    .route("b", () => [["sink", "from_b"]])
    .external("a", ["go"])
    .external("b", ["go"]);
}

function makeSmtCounter(cap: number, offByOne: boolean) {
  return new Machine<{ count: smt.U64 }, "inc" | "dec">({
    init: { count: smt.U64(0) },
    events: () => ["inc", "dec"],
    transition: (s, ev) => {
      if (ev === "inc") {
        const guard = offByOne ? s.count.le(cap) : s.count.lt(cap);
        return smt.run(smt.when(guard, { count: s.count.add(1) }));
      }
      return smt.run(smt.when(s.count.gt(0), { count: s.count.sub(1) }));
    },
  });
}

describe("shared cross-language conformance spec (conformance/spec.json)", () => {
  expect(spec.schema_version).toBe(1);
  expect(spec.cases.length).toBeGreaterThan(0);

  for (const specCase of spec.cases) {
    test(specCase.id, () => {
      expect(declaredCapabilities.has(specCase.capability)).toBe(true);
      if (specCase.capability in unsupportedTs) return;
      const model = buildModel(specCase);
      const report = model.verify({
        maxStates: specCase.config.max_states,
        ...(specCase.config.max_depth !== null
          ? { maxDepth: specCase.config.max_depth }
          : {}),
        fuzz: false,
      });

      const exp = specCase.expected;
      expect(report.ok).toBe(exp.ok);
      expect(report.exhaustive).toBe(exp.exhaustive);
      expect(report.assumptions).toEqual(exp.assumptions);

      if (exp.ok) {
        expect(report.violation).toBeUndefined();
        if (exp.states_explored !== null) {
          expect(report.statesExplored).toBe(exp.states_explored);
        }
        if (exp.dead_end_states !== null) {
          expect(report.deadEndStates).toBe(exp.dead_end_states);
        }
        if (exp.exhaustive) {
          expect(report.assertOk()).toBe(report);
        } else {
          expect(() => report.assertOk()).toThrow(
            "Spectre: exhaustive verification required"
          );
          expect(report.assertOk({ exhaustive: false })).toBe(report);
        }
      } else {
        expect(() => report.assertOk()).toThrow();
        expect(report.violation).toBeDefined();
        expect(report.violation?.kind).toBe(exp.violation_kind);
        expect(report.violation?.rule).toBe(exp.rule);
        expect(report.violation?.trace).toEqual(exp.trace ?? []);
      }
    });
  }
});

describe("shared cross-language System + Network spec (conformance/spec.json)", () => {
  expect(spec.system_cases.length).toBeGreaterThan(0);
  let fifoStates: number | undefined;
  let reorderStates: number | undefined;

  for (const specCase of spec.system_cases) {
    test(specCase.id, () => {
      expect(declaredCapabilities.has(specCase.capability)).toBe(true);
      if (specCase.capability in unsupportedTs) return;
      const net = buildNetwork(specCase.network);
      let sys;
      if (specCase.topology === "order_payment") {
        sys = buildOrderPaymentSystem(net);
      } else if (specCase.topology === "fan_in_sink") {
        sys = buildFanInSystem(net);
      } else {
        throw new Error(`unknown system topology: ${String(specCase.topology)}`);
      }
      const report = sys.verify({
        maxStates: specCase.config.max_states,
        fuzz: false,
      });
      const exp = specCase.expected;
      expect(report.ok).toBe(exp.ok);
      expect(report.exhaustive).toBe(exp.exhaustive);

      if (exp.ok) {
        expect(report.assertOk()).toBe(report);
        if (exp.states_explored !== null) {
          expect(report.statesExplored).toBe(exp.states_explored);
        }
        if (specCase.id === "system_reorder_fifo_baseline") {
          fifoStates = report.statesExplored;
        } else if (specCase.id === "system_reorder_canonical_dedup") {
          reorderStates = report.statesExplored;
        }
      } else {
        expect(() => report.assertOk()).toThrow();
        expect(report.violation?.kind).toBe(exp.violation_kind);
        expect(report.violation?.rule).toBe(exp.rule);
      }
    });
  }

  test("reorder(true) strictly reduces explored states vs reorder(false)", () => {
    if ("system.reorder_dedup" in unsupportedTs) return;
    expect(fifoStates).toBeDefined();
    expect(reorderStates).toBeDefined();
    expect(reorderStates!).toBeLessThan(fifoStates!);
  });
});

describe("shared cross-language SMT spec (conformance/spec.json)", () => {
  expect(spec.smt_cases.length).toBeGreaterThan(0);

  for (const specCase of spec.smt_cases) {
    test(specCase.id, () => {
      expect(declaredCapabilities.has(specCase.capability)).toBe(true);
      if (specCase.capability in unsupportedTs) return;
      const { cap, off_by_one } = specCase.machine;
      const m = makeSmtCounter(cap, off_by_one);
      let builder = SmtProof.forMachine(m, { events: { inc: "inc", dec: "dec" } });
      for (const assumption of specCase.assumptions) {
        if (assumption === "below_cap") {
          builder = builder.assume("below_cap", (s) => s.count.lt(cap));
        } else {
          throw new Error(`unknown SMT assumption: ${assumption}`);
        }
      }
      const report = builder
        .invariant("within_cap", (s) => s.count.le(cap))
        .verify(new BuiltIn());

      const exp = specCase.expected;
      expect(report.status).toBe(exp.status);
      expect(report.obligationsChecked).toBeGreaterThanOrEqual(
        exp.min_obligations_checked
      );
      expect(report.assumptions).toEqual(exp.assumptions);

      if (exp.ok) {
        expect(report.isProved).toBe(true);
        expect(report.assertOk()).toBe(report);
      } else {
        expect(report.isCounterexample).toBe(true);
        if (exp.invariant !== null) {
          expect(report.invariant).toBe(exp.invariant);
        }
        expect(() => report.assertOk()).toThrow();
      }
    });
  }
});
