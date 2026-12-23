/**
 * Cross-language conformance suite (TypeScript / Node / Bun binding).
 *
 * Mirrors `crates/spectre/tests/conformance.rs` and
 * `bindings/python/tests/test_conformance.py` with an identical 3-case
 * machine so core verification metrics and shrunk counterexample traces stay
 * locked across Rust, Python, and TypeScript.
 */

import { describe, expect, test } from "bun:test";
import {
  Actor,
  AsyncDriver,
  createActor,
  createDriver,
  defineMachine,
  formatReport,
  verify,
} from "../index";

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
    expect(report.violation?.steps).toEqual([
      {
        step: 1,
        event: "inc",
        prevState: { count: 0, done: false },
        nextState: { count: 1, done: false },
        effects: [],
      },
      {
        step: 2,
        event: "inc",
        prevState: { count: 1, done: false },
        nextState: { count: 2, done: false },
        effects: [],
      },
      {
        step: 3,
        event: "inc",
        prevState: { count: 2, done: false },
        nextState: { count: 3, done: false },
        effects: [],
      },
    ]);
  });
});

describe("diagnostics, formatters, and lints parity", () => {
  test("violation.steps captures effects, prevState, nextState, and formatters render pretty/compact/json", () => {
    interface JobState {
      step: number;
      status: "running" | "done";
    }
    type JobEvent = "work" | "finish" | "corrupt";
    type JobEffect = { type: "log"; msg: string };

    const report = verify<JobState, JobEvent, JobEffect, string>({
      init: { step: 0, status: "running" },
      transition: (s, ev) => {
        if (s.status === "done" && ev === "corrupt") {
          return [{ step: 0, status: "running" }, [{ type: "log", msg: 'bad"\\\n' }]];
        }
        if (s.status === "running" && ev === "work") {
          return [{ step: s.step + 1, status: "running" }, [{ type: "log", msg: "work" }]];
        }
        if (s.status === "running" && ev === "finish") {
          return [{ step: s.step, status: "done" }, [{ type: "log", msg: "done" }]];
        }
        return [s, []];
      },
      events: () => ["work", "finish", "corrupt"],
      phase: (s) => s.status,
      isTerminal: (s) => s.status === "done",
      post: {
        terminal_immutable: (prev, _ev, next, fx) =>
          prev.status !== "done" || (next.status === prev.status && next.step === prev.step && fx.length === 0)
            ? true
            : "terminal state mutated or emitted effects",
      },
      maxStates: 50,
      fuzz: false,
    });

    expect(report.ok).toBe(false);
    expect(report.violation).toBeDefined();
    const v = report.violation!;
    expect(v.kind).toBe("PostCondition");
    expect(v.rule).toBe("terminal_immutable");
    expect(v.trace).toEqual(["finish", "corrupt"]);
    expect(v.steps).toEqual([
      {
        step: 1,
        event: "finish",
        prevState: { step: 0, status: "running" },
        nextState: { step: 0, status: "done" },
        effects: [{ type: "log", msg: "done" }],
      },
      {
        step: 2,
        event: "corrupt",
        prevState: { step: 0, status: "done" },
        nextState: { step: 0, status: "running" },
        effects: [{ type: "log", msg: 'bad"\\\n' }],
      },
    ]);

    // Pretty formatter (and formatReport delegation)
    const pretty = report.formatPretty();
    expect(report.pretty).toBe(pretty);
    expect(formatReport(report)).toBe(pretty);
    expect(pretty).toContain("FAIL [post_condition] terminal_immutable:");
    expect(pretty).toContain("diff: prev =");
    expect(pretty).toContain("violated `terminal_immutable`");

    // Compact formatter is single-line
    const compact = report.formatCompact();
    expect(report.compact).toBe(compact);
    expect(compact).not.toContain("\n");
    expect(compact).toContain("FAIL [post_condition] terminal_immutable:");
    expect(compact).toContain("2 steps");

    // JSON formatter produces valid escaped JSON
    const jsonStr = report.formatJson();
    expect(report.json).toBe(jsonStr);
    const parsed = JSON.parse(jsonStr);
    expect(parsed.ok).toBe(false);
    expect(parsed.violation.kind).toBe("post_condition");
    expect(parsed.violation.rule).toBe("terminal_immutable");
    expect(parsed.violation.steps.length).toBe(2);
    expect(parsed.violation.steps[1].effects.length).toBe(1);
    expect(parsed.violation.steps[1].effects[0]).toContain("bad");
  });

  test("fuzzing violation populates fuzzRepro and shrunkFrom when trace shrinks", () => {
    const report = verify({
      init: { n: 0, armed: false },
      transition: (s, ev: "noop" | "arm" | "boom") => {
        if (ev === "noop") return [s, []];
        if (ev === "arm") return [{ n: s.n + 1, armed: true }, []];
        if (ev === "boom" && s.armed) return [{ n: -1, armed: true }, []];
        return [s, []];
      },
      events: () => ["noop", "arm", "boom"],
      phase: (s) => (s.n < 0 ? "bad" : s.armed ? "armed" : "idle"),
      invariants: {
        non_negative: (s) => (s.n >= 0 ? true : "n went negative"),
      },
      maxStates: 0,
      fuzz: { iterations: 200, maxSteps: 20, rngSeed: 42 },
    });

    expect(report.ok).toBe(false);
    const v = report.violation!;
    expect(v.rule).toBe("non_negative");
    expect(v.trace).toEqual(["arm", "boom"]);
    expect(v.steps.length).toBe(2);
    expect(v.fuzzRepro).toEqual([200, 20, 42]);
    expect(v.shrunkFrom).toBeDefined();
    expect(v.shrunkFrom!).toBeGreaterThan(v.trace.length);
    expect(report.formatPretty()).toContain(
      `shrunk from ${v.shrunkFrom} steps to ${v.trace.length}`
    );
    expect(report.formatCompact()).toContain(`shrunk from ${v.shrunkFrom}`);
    expect(report.formatPretty()).toContain("reproduce: VerifyConfig::fuzz(200, 20, 0x2a)");
    expect(report.formatCompact()).toContain("seed 0x2a");
    const parsed = JSON.parse(report.formatJson());
    expect(parsed.violation.fuzz_repro).toEqual({
      iterations: 200,
      max_steps: 20,
      seed: "0x2a",
    });
  });

  test("requirePhases, warnDeadEnds, missingPhases, hasLints, and custom lints on verify() and defineMachine()", () => {
    type Phase = "Running" | "Stalled" | "Done" | "Aborted";
    interface S {
      phase: Phase;
      retries: number;
    }
    type E = "retry" | "stall" | "finish";

    const machine = defineMachine<S, E, never, Phase>({
      transition: (s, ev) => {
        if (s.phase === "Running" && ev === "retry" && s.retries < 2) {
          return [{ phase: "Running", retries: s.retries + 1 }, []];
        }
        if (s.phase === "Running" && ev === "stall") {
          return [{ phase: "Stalled", retries: s.retries }, []];
        }
        if (s.phase === "Running" && ev === "finish") {
          return [{ phase: "Done", retries: s.retries }, []];
        }
        return [s, []];
      },
      events: (s) => (s.phase === "Stalled" ? ["retry"] : ["retry", "stall", "finish"]),
      phase: (s) => s.phase,
      isTerminal: (s) => s.phase === "Done" || s.phase === "Aborted",
      invariants: {
        retry_limit: (s) => s.retries <= 2,
      },
    });

    const allPhases: Phase[] = ["Running", "Stalled", "Done", "Aborted"];
    const report = machine.verify(
      { phase: "Running", retries: 0 },
      {
        maxStates: 100,
        fuzz: false,
        requirePhases: allPhases,
        warnDeadEnds: true,
        lints: {
          min_states: (r) =>
            r.statesExplored >= 20
              ? true
              : `only ${r.statesExplored} states explored (expected >= 20)`,
          passing_lint: () => true,
        },
      }
    );

    expect(report.ok).toBe(true);
    expect(report.exhaustive).toBe(true);
    expect(report.hasLints).toBe(true);
    expect(report.deadEndStates).toBe(3); // Stalled with retries 0, 1, 2
    expect(report.reachedPhases.sort()).toEqual(["Done", "Running", "Stalled"]);
    expect(report.missingPhases(allPhases)).toEqual(["Aborted"]);

    expect(report.lints.length).toBe(3);
    expect(report.lints[0].rule).toBe("require_phases");
    expect(report.lints[0].message).toContain("Aborted");
    expect(report.lints[1].rule).toBe("warn_dead_ends");
    expect(report.lints[1].message).toContain("3 non-terminal dead-end state(s)");
    expect(report.lints[2]).toEqual({
      rule: "min_states",
      message: `only ${report.statesExplored} states explored (expected >= 20)`,
    });

    // Pretty, compact, and JSON all include the lints computed in Rust
    const pretty = report.formatPretty();
    expect(pretty).toContain("PASS (exhaustive):");
    expect(pretty).toContain("warning [lint] require_phases:");
    expect(pretty).toContain("warning [lint] warn_dead_ends:");
    expect(pretty).toContain("warning [lint] min_states:");

    const compact = report.formatCompact();
    expect(compact).not.toContain("\n");
    expect(compact).toContain("3 lint warning(s)");

    const parsed = JSON.parse(report.formatJson());
    expect(parsed.ok).toBe(true);
    expect(parsed.exhaustive).toBe(true);
    expect(parsed.dead_end_states).toBe(3);
    expect(parsed.lints.length).toBe(3);
    expect(parsed.lints[0].rule).toBe("require_phases");
    expect(parsed.violation).toBeNull();
  });

  test("fuzz validation rejects zero or negative iterations and maxSteps with RangeError", () => {
    expect(() =>
      verify({
        init: INIT,
        transition,
        events,
        phase,
        isTerminal,
        maxStates: 0,
        fuzz: { iterations: 0 },
      })
    ).toThrow(RangeError);

    expect(() =>
      verify({
        init: INIT,
        transition,
        events,
        phase,
        isTerminal,
        maxStates: 0,
        fuzz: { maxSteps: 0 },
      })
    ).toThrow(RangeError);

    expect(() =>
      verify({
        init: INIT,
        transition,
        events,
        phase,
        isTerminal,
        maxStates: 0,
        fuzz: { iterations: -5 },
      })
    ).toThrow(RangeError);

    expect(() =>
      verify({
        init: INIT,
        transition,
        events,
        phase,
        isTerminal,
        maxStates: 0,
        fuzz: { maxSteps: -1 },
      })
    ).toThrow(RangeError);
  });

  test("phase-scoped rules: inPhase, onEnter, onExit, onTransition (pass + violation detection)", () => {
    type P = "idle" | "active" | "done";
    interface S {
      phase: P;
      token: string | null;
      count: number;
    }
    type E = "start" | "tick" | "finish";
    type Fx = "started" | "finished";

    const pPhase = (s: S): P => s.phase;
    const pEvents = (s: S): E[] => {
      if (s.phase === "idle") return ["start"];
      if (s.phase === "active") return ["tick", "finish"];
      return [];
    };
    const pTransition = (s: S, ev: E): [S, Fx[]] => {
      if (s.phase === "idle" && ev === "start") {
        return [{ phase: "active", token: "tok", count: 1 }, ["started"]];
      }
      if (s.phase === "active" && ev === "tick" && s.count < 2) {
        return [{ phase: "active", token: s.token, count: s.count + 1 }, []];
      }
      if (s.phase === "active" && ev === "finish") {
        return [{ phase: "done", token: null, count: s.count }, ["finished"]];
      }
      return [s, []];
    };
    const initState: S = { phase: "idle", token: null, count: 0 };

    // All 4 phase-scoped helpers pass via defineMachine fluent builder.
    const model = defineMachine<S, E, Fx, P>({
      transition: pTransition,
      events: pEvents,
      phase: pPhase,
      isTerminal: (s) => s.phase === "done",
    })
      .inPhase("active", "has_token", (s) => s.token !== null)
      .onEnter("active", "emits_started", (_p, _ev, _n, fx) => fx.includes("started"))
      .onExit("active", "clears_token", (_p, _ev, n) => n.token === null)
      .onTransition("active", "done", "emits_finished", (_p, _ev, _n, fx) =>
        fx.includes("finished")
      );

    const okReport = model.verify(initState, { fuzz: false });
    expect(okReport.ok).toBe(true);
    expect(okReport.exhaustive).toBe(true);

    // Violation detection for inPhase via verify() options.
    const badInPhase = verify<S, E, Fx, P>({
      init: initState,
      transition: pTransition,
      events: pEvents,
      phase: pPhase,
      inPhase: [{ phase: "active", name: "count_must_be_1", check: (s) => s.count === 1 }],
      fuzz: false,
    });
    expect(badInPhase.ok).toBe(false);
    expect(badInPhase.violation?.kind).toBe("Invariant");
    expect(badInPhase.violation?.rule).toBe("count_must_be_1");
    expect(badInPhase.violation?.trace).toEqual(["start", "tick"]);

    // Violation detection for onEnter.
    const badOnEnter = verify<S, E, Fx, P>({
      init: initState,
      transition: pTransition,
      events: pEvents,
      phase: pPhase,
      onEnter: [
        {
          phase: "active",
          name: "must_emit_wrong",
          check: (_p, _ev, _n, fx) => (fx as string[]).includes("missing"),
        },
      ],
      fuzz: false,
    });
    expect(badOnEnter.ok).toBe(false);
    expect(badOnEnter.violation?.kind).toBe("PostCondition");
    expect(badOnEnter.violation?.rule).toBe("must_emit_wrong");
    expect(badOnEnter.violation?.trace).toEqual(["start"]);

    // Violation detection for onExit.
    const badOnExit = verify<S, E, Fx, P>({
      init: initState,
      transition: pTransition,
      events: pEvents,
      phase: pPhase,
      onExit: [
        {
          phase: "active",
          name: "keep_token_on_exit",
          check: (_p, _ev, n) => n.token !== null,
        },
      ],
      fuzz: false,
    });
    expect(badOnExit.ok).toBe(false);
    expect(badOnExit.violation?.kind).toBe("PostCondition");
    expect(badOnExit.violation?.rule).toBe("keep_token_on_exit");
    expect(badOnExit.violation?.trace).toEqual(["start", "finish"]);

    // Violation detection for onTransition.
    const badOnTrans = verify<S, E, Fx, P>({
      init: initState,
      transition: pTransition,
      events: pEvents,
      phase: pPhase,
      onTransition: [
        {
          from: "active",
          to: "done",
          name: "must_reach_count_2",
          check: (p) => p.count >= 2,
        },
      ],
      fuzz: false,
    });
    expect(badOnTrans.ok).toBe(false);
    expect(badOnTrans.violation?.kind).toBe("PostCondition");
    expect(badOnTrans.violation?.rule).toBe("must_reach_count_2");
    expect(badOnTrans.violation?.trace).toEqual(["start", "finish"]);
  });

  test("canAlwaysReachTerminal: passes on DAG, catches A <-> B livelock, and emits lint when bounded", () => {
    // 1. Passing on a DAG.
    const dagReport = verify({
      init: INIT,
      transition,
      events,
      phase,
      isTerminal,
      canAlwaysReachTerminal: true,
      maxStates: 100,
      fuzz: false,
    });
    expect(dagReport.ok).toBe(true);
    expect(dagReport.exhaustive).toBe(true);
    expect(dagReport.hasLints).toBe(false);

    // 2. Catching a 2-state livelock cycle (A <-> B) reachable from init.
    type LiveState = "init" | "done" | "A" | "B";
    type LiveEvent = "finish" | "enter_cycle" | "to_B" | "to_A";

    const livelockModel = defineMachine<LiveState, LiveEvent, never, LiveState>({
      transition: (s, ev) => {
        if (s === "init" && ev === "finish") return ["done", []];
        if (s === "init" && ev === "enter_cycle") return ["A", []];
        if (s === "A" && ev === "to_B") return ["B", []];
        if (s === "B" && ev === "to_A") return ["A", []];
        return [s, []];
      },
      events: (s) => {
        if (s === "init") return ["finish", "enter_cycle"];
        if (s === "A") return ["to_B"];
        if (s === "B") return ["to_A"];
        return [];
      },
      phase: (s) => s,
      isTerminal: (s) => s === "done",
    }).canAlwaysReachTerminal();

    const liveReport = livelockModel.verify("init", { maxStates: 100, fuzz: false });
    expect(liveReport.ok).toBe(false);
    expect(liveReport.violation).toBeDefined();
    expect(liveReport.violation?.kind).toBe("Liveness");
    expect(liveReport.violation?.rule).toBe("can_always_reach_terminal");
    expect(liveReport.violation?.trace).toEqual(["enter_cycle"]);
    expect(liveReport.violation?.steps.length).toBeGreaterThan(0);

    const parsedLive = JSON.parse(liveReport.formatJson());
    expect(parsedLive.ok).toBe(false);
    expect(parsedLive.violation.kind).toBe("liveness");

    // 3. Emitting advisory lint when exploration is bounded (maxStates cap hit).
    const boundedReport = verify({
      init: INIT,
      transition,
      events,
      phase,
      isTerminal,
      canAlwaysReachTerminal: true,
      maxStates: 4,
      fuzz: false,
    });
    expect(boundedReport.ok).toBe(true);
    expect(boundedReport.exhaustive).toBe(false);
    expect(boundedReport.hasLints).toBe(true);
    expect(boundedReport.lints.map((w) => w.rule)).toEqual(["can_always_reach_terminal"]);
    expect(boundedReport.lints[0].message).toContain("not exhaustive");
  });

  test("per-phase transitions map: verify, defineMachine, runner, replay, and validation", () => {
    type P = "Draft" | "Active" | "Done" | "Cancelled";
    type S = { phase: P; n: number };
    type E = "start" | "finish" | "cancel";
    type Fx = string;

    const onDraft = (s: S, ev: E): [S, Fx[]] => {
      if (ev === "start") return [{ phase: "Active", n: s.n + 1 }, ["started"]];
      if (ev === "cancel") return [{ phase: "Cancelled", n: s.n }, ["cancelled"]];
      return [s, []];
    };
    const onActive = (s: S, ev: E): [S, Fx[]] => {
      if (ev === "finish") return [{ phase: "Done", n: s.n + 1 }, ["finished"]];
      return [s, []];
    };

    const handlers = { Draft: onDraft, Active: onActive };
    const pPhase = (s: S): P => s.phase;
    const pTerm = (s: S): boolean => s.phase === "Done" || s.phase === "Cancelled";
    const pEvents = (): E[] => ["start", "finish", "cancel"];
    const initState: S = { phase: "Draft", n: 0 };

    // 1. verify() with per-phase transitions (terminal phases auto-return [state, []]).
    const rep = verify<S, E, Fx, P>({
      init: initState,
      transitions: handlers,
      events: pEvents,
      phase: pPhase,
      isTerminal: pTerm,
      invariants: { non_negative: (s) => s.n >= 0 },
      canAlwaysReachTerminal: true,
      maxStates: 100,
      fuzz: false,
    });
    expect(rep.ok).toBe(true);
    expect(rep.exhaustive).toBe(true);
    expect(rep.phasesReached).toBe(4);

    // 2. defineMachine({ transitions }) with verify(), runner(), and replay().
    const model = defineMachine<S, E, Fx, P>({
      transitions: handlers,
      events: pEvents,
      phase: pPhase,
      isTerminal: pTerm,
    });
    const mRep = model.verify(initState, { maxStates: 100, fuzz: false });
    expect(mRep.ok).toBe(true);
    expect(mRep.exhaustive).toBe(true);

    const run = model.runner(initState);
    expect(run.step("start")).toEqual({
      state: { phase: "Active", n: 1 },
      effects: ["started"],
    });
    expect(run.step("finish")).toEqual({
      state: { phase: "Done", n: 2 },
      effects: ["finished"],
    });
    // Terminal phase not in `transitions` stays immutable with no effects.
    expect(run.step("cancel")).toEqual({
      state: { phase: "Done", n: 2 },
      effects: [],
    });

    expect(model.replay(initState, ["start", "finish", "cancel"])).toEqual({
      state: { phase: "Done", n: 2 },
      effects: ["started", "finished"],
    });

    // 3. Explicit override on a terminal phase is respected.
    const overrideModel = defineMachine<S, E, Fx, P>({
      transitions: { ...handlers, Done: (s) => [s, ["ping_done"]] },
      events: pEvents,
      phase: pPhase,
      isTerminal: pTerm,
    });
    expect(overrideModel.replay(initState, ["start", "finish", "start"]).effects).toEqual([
      "started",
      "finished",
      "ping_done",
    ]);

    // 4. Missing non-terminal phase throws a clear Error.
    const incomplete = defineMachine<S, E, Fx, P>({
      transitions: { Draft: onDraft },
      events: pEvents,
      phase: pPhase,
      isTerminal: pTerm,
    });
    expect(() => incomplete.replay(initState, ["start", "finish"])).toThrow(
      /no transition handler registered for non-terminal phase/
    );

    // 5. Passing neither or both `transition` and `transitions` throws Error.
    expect(() =>
      verify<S, E, Fx, P>({ init: initState, events: pEvents, phase: pPhase, fuzz: false })
    ).toThrow(/pass either `transition` or `transitions`/);
    expect(() =>
      verify<S, E, Fx, P>({
        init: initState,
        transition: onDraft,
        transitions: handlers,
        events: pEvents,
        phase: pPhase,
        fuzz: false,
      })
    ).toThrow(/not both/);
    expect(() =>
      defineMachine<S, E, Fx, P>({ events: pEvents, phase: pPhase })
    ).toThrow(/pass either `transition` or `transitions`/);
    expect(() =>
      defineMachine<S, E, Fx, P>({
        transition: onDraft,
        transitions: handlers,
        events: pEvents,
        phase: pPhase,
      })
    ).toThrow(/not both/);
  });

  test("built-in lints: warnVacuousRules, warnHighBranching, warnDeadEvents & maxBranching", () => {
    type P = "start" | "done" | "ghost";
    type E = "go" | "ping" | "noop";

    const lPhase = (s: P): P => s;
    const lEvents = (s: P): E[] => (s === "start" ? ["go", "ping", "noop"] : ["noop"]);
    const lTransition = (s: P, ev: E): [P, string[]] => {
      if (s === "start" && ev === "go") return ["done", ["went"]];
      if (s === "start" && ev === "ping") return [s, ["pong"]]; // effect-only -> NOT dead
      return [s, []];
    };

    // 1. All 3 lints firing via fluent defineMachine builder.
    const model = defineMachine<P, E, string, P>({
      transition: lTransition,
      events: lEvents,
      phase: lPhase,
      isTerminal: (s) => s === "done",
    })
      .inPhase("start", "start_ok", () => true)
      .inPhase("ghost", "ghost_never_reached", () => true)
      .onEnter("ghost", "enter_ghost", () => true)
      .warnVacuousRules()
      .warnHighBranching(2)
      .warnDeadEvents();

    const rep = model.verify("start", { fuzz: false });
    expect(rep.ok).toBe(true);
    expect(rep.exhaustive).toBe(true);
    expect(rep.maxBranching).toBe(3);
    expect(rep.hasLints).toBe(true);

    const rules = rep.lints.map((w) => w.rule);
    expect(rules).toContain("high_branching");
    expect(rules).toContain("vacuous_rule");
    expect(rules).toContain("dead_events");

    const vacuousMsgs = rep.lints
      .filter((w) => w.rule === "vacuous_rule")
      .map((w) => w.message);
    expect(vacuousMsgs.length).toBe(2);
    expect(vacuousMsgs.some((m) => m.includes("ghost_never_reached"))).toBe(true);
    expect(vacuousMsgs.some((m) => m.includes("enter_ghost"))).toBe(true);

    const deadMsg = rep.lints.find((w) => w.rule === "dead_events")!.message;
    expect(deadMsg).toContain("noop");
    expect(deadMsg).not.toContain("ping");
    expect(deadMsg).not.toContain("go");

    const parsed = JSON.parse(rep.formatJson());
    expect(parsed.max_branching).toBe(3);

    // 2. Clean-passing case via top-level verify().
    const clean = verify<P, E, string, P>({
      init: "start",
      transition: lTransition,
      events: (s) => (s === "start" ? ["go", "ping"] : []),
      phase: lPhase,
      isTerminal: (s) => s === "done",
      inPhase: [{ phase: "start", name: "start_ok", check: () => true }],
      warnVacuousRules: true,
      warnHighBranching: 2,
      warnDeadEvents: true,
      fuzz: false,
    });
    expect(clean.ok).toBe(true);
    expect(clean.maxBranching).toBe(2);
    expect(clean.hasLints).toBe(false);

    // 3. Default fast batched BFS also populates maxBranching accurately.
    const fastRep = verify<P, E, string, P>({
      init: "start",
      transition: lTransition,
      events: lEvents,
      phase: lPhase,
      isTerminal: (s) => s === "done",
      fuzz: false,
    });
    expect(fastRep.maxBranching).toBe(3);
    expect(fastRep.hasLints).toBe(false);
  });

  test("AsyncDriver supports sync/async handlers, re-entrant effects, maxEffectSteps, reconcileOnce, and transitions map", async () => {
    interface JobState {
      phase: "idle" | "running" | "done";
      count: number;
    }
    type JobEvent = "start" | "step" | "finish";
    type JobEffect = "next_step" | "double_step" | "notify_done";

    const jobTransitions = {
      idle: (s: JobState, e: JobEvent): [JobState, JobEffect[]] => {
        if (e === "start") {
          return [{ phase: "running", count: s.count + 1 }, ["next_step"]];
        }
        return [s, []];
      },
      running: (
        s: JobState,
        e: JobEvent,
        ctx?: { target: number }
      ): [JobState, JobEffect[]] => {
        const target = ctx ? ctx.target : 3;
        if (e === "step") {
          const count = s.count + 1;
          if (count >= target) {
            return [{ phase: "done", count }, ["notify_done"]];
          }
          return [{ phase: "running", count }, ["next_step"]];
        }
        if (e === "finish") {
          return [{ phase: "done", count: s.count }, ["notify_done"]];
        }
        return [s, []];
      },
    };

    // 1. AsyncDriver with transitions map, ctx, and async re-entrant effect handler.
    const driver = new AsyncDriver<
      JobState,
      JobEvent,
      JobEffect,
      JobState["phase"],
      { target: number }
    >(
      { phase: "idle", count: 0 },
      {
        transitions: jobTransitions,
        phase: (s) => s.phase,
        isTerminal: (s) => s.phase === "done",
        ctx: { target: 4 },
      }
    );

    const seenEffects: JobEffect[] = [];
    const finalState = await driver.dispatch("start", async (fx) => {
      seenEffects.push(fx);
      await Promise.resolve();
      if (fx === "next_step") return "step";
      if (fx === "notify_done") return "step"; // ignored once terminal
      return null;
    });

    expect(finalState).toEqual({ phase: "done", count: 4 });
    expect(driver.isTerminal).toBe(true);
    expect(driver.phase).toBe("done");
    expect(seenEffects).toEqual([
      "next_step",
      "next_step",
      "next_step",
      "notify_done",
    ]);

    // 2. Sync handler returning array of follow-up events via createDriver().
    const syncDriver = createDriver<JobState, JobEvent, JobEffect>(
      { phase: "running", count: 0 },
      {
        transition: (s, e) => {
          if (s.phase === "done") return [s, []];
          if (e === "start") return [s, ["double_step"]];
          if (e === "step") {
            const count = s.count + 1;
            return [
              { phase: count >= 2 ? "done" : "running", count },
              count >= 2 ? ["notify_done"] : [],
            ];
          }
          return [s, []];
        },
        isTerminal: (s) => s.phase === "done",
      }
    );
    await syncDriver.dispatch("start", (fx) =>
      fx === "double_step" ? ["step", "step"] : undefined
    );
    expect(syncDriver.state).toEqual({ phase: "done", count: 2 });

    // 3. maxEffectSteps guard catches runaway effect cycles.
    const runaway = new AsyncDriver<number, "loop", "again">(0, {
      transition: (s, _e) => [s + 1, ["again"]],
      maxEffectSteps: 3,
    });
    await expect(runaway.dispatch("loop", () => "loop")).rejects.toThrow(
      /maxEffectSteps \(3\) exceeded/
    );

    // 4. model.driver() + reconcileOnce() (Observe -> Verified Transition -> Act).
    const model = defineMachine<JobState, JobEvent, JobEffect, JobState["phase"]>({
      transitions: jobTransitions,
      events: ["start", "step", "finish"],
      phase: (s) => s.phase,
      isTerminal: (s) => s.phase === "done",
    });

    const rec = model.driver({ phase: "idle", count: 0 }, { ctx: { target: 3 } });
    const idleOutcome = await rec.reconcileOnce(() => null);
    expect(idleOutcome).toEqual({
      reconciled: false,
      state: { phase: "idle", count: 0 },
      transitions: 0,
      effectsHandled: 0,
    });

    const activeOutcome = await rec.reconcileOnce(
      (s) => (s.phase === "idle" ? "start" : null),
      async (fx) => (fx === "next_step" ? "step" : undefined)
    );
    expect(activeOutcome).toEqual({
      reconciled: true,
      state: { phase: "done", count: 3 },
      transitions: 3,
      effectsHandled: 3,
    });

    // Once terminal, reconcileOnce returns idle without invoking observe.
    let observeCalled = false;
    const afterTerminal = await rec.reconcileOnce(() => {
      observeCalled = true;
      return "step";
    });
    expect(observeCalled).toBe(false);
    expect(afterTerminal.reconciled).toBe(false);
  });

  test("Actor supports sync/async drivers, PromiseLike await, model.actor(), createActor(), and maxEffectSteps", async () => {
    interface JobState {
      phase: "idle" | "running" | "done";
      count: number;
    }
    type JobEvent = "start" | "step";
    type JobEffect = "next_step" | "notify_done";

    const model = defineMachine<JobState, JobEvent, JobEffect, JobState["phase"]>({
      transitions: {
        idle: (s, e) =>
          e === "start"
            ? [{ phase: "running", count: s.count + 1 }, ["next_step"]]
            : [s, []],
        running: (s, e) => {
          if (e === "step") {
            const count = s.count + 1;
            return count >= 3
              ? [{ phase: "done", count }, ["notify_done"]]
              : [{ phase: "running", count }, ["next_step"]];
          }
          return [s, []];
        },
      },
      events: ["start", "step"],
      phase: (s) => s.phase,
      isTerminal: (s) => s.phase === "done",
    });

    // 1. model.actor(init, driver) + direct `await actor` (PromiseLike) with sync driver.
    const seen1: JobEffect[] = [];
    const queue1: JobEvent[] = ["start"];
    const actor1 = model.actor(
      { phase: "idle", count: 0 },
      {
        nextEvent: () => queue1.shift() ?? null,
        handle: (fx) => {
          seen1.push(fx);
          if (fx === "next_step") return "step";
          if (fx === "notify_done") return "step"; // ignored once terminal
          return null;
        },
      }
    );
    const final1 = await actor1;
    expect(final1).toEqual({ phase: "done", count: 3 });
    expect(actor1.isTerminal).toBe(true);
    expect(actor1.phase).toBe("done");
    expect(seen1).toEqual(["next_step", "next_step", "notify_done"]);

    // 2. createActor() + `await actor.run()` with async driver and clean exit on null.
    const seen2: JobEffect[] = [];
    const queue2: JobEvent[] = ["start"];
    const actor2 = createActor<JobState, JobEvent, JobEffect, JobState["phase"]>(
      { phase: "idle", count: 0 },
      {
        async nextEvent() {
          await Promise.resolve();
          return queue2.shift() ?? null;
        },
        async handle(fx) {
          await Promise.resolve();
          seen2.push(fx);
          return fx === "next_step" ? ["step"] : [];
        },
      },
      {
        transition: (s, e) => {
          if (s.phase === "idle" && e === "start") {
            return [{ phase: "running", count: 1 }, ["next_step"]];
          }
          if (s.phase === "running" && e === "step") {
            const count = s.count + 1;
            return count >= 3
              ? [{ phase: "done", count }, ["notify_done"]]
              : [{ phase: "running", count }, ["next_step"]];
          }
          return [s, []];
        },
        phase: (s) => s.phase,
        isTerminal: (s) => s.phase === "done",
      }
    );
    const final2 = await actor2.run();
    expect(final2).toEqual({ phase: "done", count: 3 });
    expect(seen2).toEqual(["next_step", "next_step", "notify_done"]);

    // 3. Clean exit when driver.nextEvent returns null.
    const idleActor = model.actor(
      { phase: "idle", count: 0 },
      { nextEvent: () => null, handle: () => {} }
    );
    expect(await idleActor).toEqual({ phase: "idle", count: 0 });
    expect(idleActor.isTerminal).toBe(false);

    // 4. maxEffectSteps guard catches runaway effect cycles.
    const runaway = new Actor<number, "loop", "again">(
      0,
      { nextEvent: () => "loop", handle: () => "loop" },
      { transition: (s) => [s + 1, ["again"]], maxEffectSteps: 3 }
    );
    await expect(runaway.run()).rejects.toThrow(/maxEffectSteps \(3\) exceeded/);
  });

  test("stateKey and ignore support state abstraction on verify() and defineMachine()", () => {
    type UploadPhase = "idle" | "receiving" | "done" | "failed";
    interface UploadState {
      phase: UploadPhase;
      requestId: number;
      body: string;
    }
    type UploadEvent =
      | { type: "start" }
      | { type: "chunk"; data: string }
      | { type: "finish" }
      | { type: "tick" };

    const transition = (s: UploadState, ev: UploadEvent): [UploadState, []] => {
      if (s.phase === "done" || s.phase === "failed") return [s, []];
      const next: UploadState = {
        phase: s.phase,
        requestId: s.requestId + 1,
        body: s.body,
      };
      if (s.phase === "idle" && ev.type === "start") {
        next.phase = "receiving";
      } else if (s.phase === "receiving" && ev.type === "chunk") {
        if (s.body.length + ev.data.length <= 3) {
          next.body = s.body + ev.data;
        } else {
          next.phase = "failed";
        }
      } else if (s.phase === "receiving" && ev.type === "finish") {
        next.phase = "done";
      }
      return [next, []];
    };

    const events = (s: UploadState): UploadEvent[] => {
      if (s.phase === "idle") return [{ type: "start" }, { type: "tick" }];
      if (s.phase === "receiving") {
        return [
          { type: "chunk", data: "a" },
          { type: "chunk", data: "bc" },
          { type: "finish" },
          { type: "tick" },
        ];
      }
      return [{ type: "tick" }];
    };

    const init: UploadState = { phase: "idle", requestId: 0, body: "" };

    // 1. stateKey projects (phase, body.length) while ignoring requestId and body contents.
    const report = verify<UploadState, UploadEvent, never, UploadPhase>({
      init,
      transition,
      events,
      phase: (s) => s.phase,
      isTerminal: (s) => s.phase === "done" || s.phase === "failed",
      invariants: { bodyBound: (s) => s.body.length <= 3 },
      canAlwaysReachTerminal: true,
      stateKey: (s) => [s.phase, s.body.length],
      maxStates: 100,
      fuzz: false,
    });
    expect(report.ok).toBe(true);
    expect(report.exhaustive).toBe(true);
    expect(report.statesExplored).toBeLessThanOrEqual(13);

    // 2. Invariant violation is still caught and shrunk on full state.
    const badReport = verify<UploadState, UploadEvent, never, UploadPhase>({
      init,
      transition,
      events,
      phase: (s) => s.phase,
      isTerminal: (s) => s.phase === "done" || s.phase === "failed",
      invariants: { maxOne: (s) => s.body.length <= 1 },
      stateKey: (s) => [s.phase, s.body.length],
      maxStates: 100,
      fuzz: false,
    });
    expect(badReport.ok).toBe(false);
    expect(badReport.violation?.rule).toBe("maxOne");
    expect(badReport.violation?.trace).toEqual([
      { type: "start" },
      { type: "chunk", data: "bc" },
    ]);

    // 3. ignore: ["requestId"] on defineMachine().
    interface IdState {
      phase: "open" | "done";
      requestId: number;
    }
    const idModel = defineMachine<IdState, "tick" | "finish", never, "open" | "done">({
      transition: (s, ev) => {
        if (s.phase === "done") return [s, []];
        return [
          { phase: ev === "finish" ? "done" : "open", requestId: s.requestId + 1 },
          [],
        ];
      },
      events: ["tick", "finish"],
      phase: (s) => s.phase,
      isTerminal: (s) => s.phase === "done",
      canAlwaysReachTerminal: true,
      ignore: ["requestId"],
    });
    const idReport = idModel.verify(
      { phase: "open", requestId: 0 },
      { maxStates: 50, fuzz: false }
    );
    expect(idReport.ok).toBe(true);
    expect(idReport.exhaustive).toBe(true);
    expect(idReport.statesExplored).toBe(2);

    // 4. Passing both stateKey and ignore throws.
    expect(() =>
      verify({
        init,
        transition,
        events,
        phase: (s) => s.phase,
        stateKey: (s) => s.phase,
        ignore: ["requestId"],
      })
    ).toThrow(/either `stateKey` or `ignore`/);
  });
});
