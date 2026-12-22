/**
 * Cross-language conformance suite (TypeScript / Node / Bun binding).
 *
 * Mirrors `crates/spectre/tests/conformance.rs` and
 * `bindings/python/tests/test_conformance.py` with an identical 3-case
 * machine so core verification metrics and shrunk counterexample traces stay
 * locked across Rust, Python, and TypeScript.
 */

import { describe, expect, test } from "bun:test";
import { verify } from "../index";

interface ConformanceState {
  count: number;
  done: boolean;
}

type ConformanceEvent = "inc" | "finish";

const LIMIT = 5;
const INIT: ConformanceState = { count: 0, done: false };

function phase(state: ConformanceState): string {
  if (state.done) return "done";
  if (state.count === 0) return "init";
  return "running";
}

function isTerminal(state: ConformanceState): boolean {
  return state.done;
}

function events(state: ConformanceState): ConformanceEvent[] {
  if (state.done) return [];
  return ["inc", "finish"];
}

function transition(
  state: ConformanceState,
  event: ConformanceEvent
): [ConformanceState, unknown[]] {
  if (state.done) return [state, []];
  if (event === "inc") {
    if (state.count < LIMIT) {
      return [{ count: state.count + 1, done: false }, []];
    }
    return [state, []];
  }
  return [{ count: state.count, done: true }, []];
}

describe("cross-language conformance", () => {
  test("case (a): exhaustive pass", () => {
    const report = verify({
      init: INIT,
      transition,
      events,
      phase,
      isTerminal,
      invariants: {
        within_limit: (s) => s.count <= LIMIT,
      },
      maxStates: 100,
      fuzz: false,
    });

    expect(report.ok).toBe(true);
    expect(report.exhaustive).toBe(true);
    expect(report.statesExplored).toBe(12);
    expect(report.transitionsExplored).toBe(12);
    expect(report.phasesReached).toBe(3);
    expect(report.violation).toBeUndefined();
  });

  test("case (b): bounded non-exhaustive cap", () => {
    const report = verify({
      init: INIT,
      transition,
      events,
      phase,
      isTerminal,
      invariants: {
        within_limit: (s) => s.count <= LIMIT,
      },
      maxStates: 4,
      fuzz: false,
    });

    expect(report.ok).toBe(true);
    expect(report.exhaustive).toBe(false);
    expect(report.statesExplored).toBe(4);
    expect(report.transitionsExplored).toBe(6);
    expect(report.phasesReached).toBe(3);
    expect(report.violation).toBeUndefined();
  });

  test("case (c): invariant violation with shrunk counterexample", () => {
    const report = verify({
      init: INIT,
      transition,
      events,
      phase,
      isTerminal,
      invariants: {
        max_count: (s) => (s.count <= 2 ? true : "count exceeded 2"),
      },
      maxStates: 100,
      fuzz: false,
    });

    expect(report.ok).toBe(false);
    expect(report.exhaustive).toBe(false);
    expect(report.violation).toBeDefined();
    expect(report.violation?.kind).toBe("Invariant");
    expect(report.violation?.rule).toBe("max_count");
    expect(report.violation?.trace.length).toBe(3);
    expect(report.violation?.trace).toEqual(["inc", "inc", "inc"]);
  });
});
