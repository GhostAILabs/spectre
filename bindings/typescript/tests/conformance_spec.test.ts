/**
 * Shared cross-language conformance spec runner (TypeScript / Bun).
 *
 * Loads `conformance/spec.json` and verifies every test vector against the
 * TypeScript binding (`Machine`), guaranteeing identical results with Rust and Python.
 */

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { Machine } from "../index";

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
    violation_kind: string | null;
    rule: string | null;
    trace: SpecEvent[] | null;
  };
}

interface ConformanceSpec {
  schema_version: number;
  cases: SpecCase[];
}

const SPEC_PATH = resolve(import.meta.dir, "../../../conformance/spec.json");
const spec: ConformanceSpec = JSON.parse(readFileSync(SPEC_PATH, "utf-8"));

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

describe("shared cross-language conformance spec (conformance/spec.json)", () => {
  expect(spec.schema_version).toBe(1);
  expect(spec.cases.length).toBeGreaterThan(0);

  for (const specCase of spec.cases) {
    test(specCase.id, () => {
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
