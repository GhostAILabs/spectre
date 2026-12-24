/**
 * Cross-language conformance suite (TypeScript / Node / Bun binding).
 *
 * Mirrors `crates/spectre/tests/conformance.rs` and
 * `bindings/python/tests/test_conformance.py` with an identical 3-case
 * machine so core verification metrics and shrunk counterexample traces stay
 * locked across Rust, Python, and TypeScript.
 */

import { describe, expect, test } from "bun:test";
import { Machine } from "../index";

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

function terminal(state: ConformanceState): boolean {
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

function makeConformanceModel() {
  return new Machine<ConformanceState, ConformanceEvent, unknown, undefined, string>({
    init: INIT,
    transition,
    events,
    phase,
    terminal,
  });
}

describe("cross-language conformance", () => {
  test("case (a): exhaustive pass", () => {
    const report = makeConformanceModel()
      .invariant("within_limit", (s) => s.count <= LIMIT)
      .verify({ maxStates: 100, fuzz: false });

    expect(report.ok).toBe(true);
    expect(report.exhaustive).toBe(true);
    expect(report.statesExplored).toBe(12);
    expect(report.transitionsExplored).toBe(12);
    expect(report.phasesReached).toBe(3);
    expect(report.violation).toBeUndefined();
  });

  test("case (b): bounded non-exhaustive cap", () => {
    const report = makeConformanceModel()
      .invariant("within_limit", (s) => s.count <= LIMIT)
      .verify({ maxStates: 4, fuzz: false });

    expect(report.ok).toBe(true);
    expect(report.exhaustive).toBe(false);
    expect(report.statesExplored).toBe(4);
    expect(report.transitionsExplored).toBe(6);
    expect(report.phasesReached).toBe(3);
    expect(report.violation).toBeUndefined();
  });

  test("case (c): invariant violation with shrunk counterexample", () => {
    const report = makeConformanceModel()
      .invariant("max_count", (s) => (s.count <= 2 ? true : "count exceeded 2"))
      .verify({ maxStates: 100, fuzz: false });

    expect(report.ok).toBe(false);
    expect(report.exhaustive).toBe(false);
    expect(report.violation).toBeDefined();
    expect(report.violation?.kind).toBe("invariant");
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

    const report = new Machine<JobState, JobEvent, JobEffect, undefined, string>({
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
      terminal: (s) => s.status === "done",
    })
      .post("terminal_immutable", (prev, _ev, next, fx) =>
        prev.status !== "done" ||
        (next.status === prev.status && next.step === prev.step && fx.length === 0)
          ? true
          : "terminal state mutated or emitted effects"
      )
      .verify({ maxStates: 50, fuzz: false });

    expect(report.ok).toBe(false);
    expect(report.violation).toBeDefined();
    const v = report.violation!;
    expect(v.kind).toBe("post");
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

    const pretty = report.formatPretty();
    expect(pretty).toContain("FAIL [post_condition] terminal_immutable:");
    expect(pretty).toContain("diff: prev =");
    expect(pretty).toContain("violated `terminal_immutable`");

    const compact = report.formatCompact();
    expect(compact).not.toContain("\n");
    expect(compact).toContain("FAIL [post_condition] terminal_immutable:");
    expect(compact).toContain("2 steps");

    const jsonStr = report.formatJson();
    const parsed = JSON.parse(jsonStr);
    expect(parsed.ok).toBe(false);
    expect(parsed.violation.kind).toBe("post_condition");
    expect(parsed.violation.rule).toBe("terminal_immutable");
    expect(parsed.violation.steps.length).toBe(2);
    expect(parsed.violation.steps[1].effects.length).toBe(1);
    expect(parsed.violation.steps[1].effects[0]).toContain("bad");
  });

  test("fuzzing violation populates fuzzRepro and shrunkFrom when trace shrinks", () => {
    const report = new Machine<
      { n: number; armed: boolean },
      "noop" | "arm" | "boom"
    >({
      init: { n: 0, armed: false },
      transition: (s, ev) => {
        if (ev === "noop") return [s, []];
        if (ev === "arm") return [{ n: s.n + 1, armed: true }, []];
        if (ev === "boom" && s.armed) return [{ n: -1, armed: true }, []];
        return [s, []];
      },
      events: () => ["noop", "arm", "boom"],
      phase: (s) => (s.n < 0 ? "bad" : s.armed ? "armed" : "idle"),
    })
      .invariant("non_negative", (s) => (s.n >= 0 ? true : "n went negative"))
      .verify({
        maxStates: 0,
        fuzz: { iterations: 200, maxSteps: 20, rngSeed: 42 },
      });

    expect(report.ok).toBe(false);
    const v = report.violation!;
    expect(v.kind).toBe("invariant");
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

  test("requirePhases, warnDeadEnds, missingPhases, hasLints, and custom lint()", () => {
    type Phase = "Running" | "Stalled" | "Done" | "Aborted";
    interface S {
      phase: Phase;
      retries: number;
    }
    type E = "retry" | "stall" | "finish";

    const allPhases: Phase[] = ["Running", "Stalled", "Done", "Aborted"];
    const machine = new Machine<S, E, never, undefined, Phase>({
      init: { phase: "Running", retries: 0 },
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
      terminal: (s) => s.phase === "Done" || s.phase === "Aborted",
    })
      .invariant("retry_limit", (s) => s.retries <= 2)
      .requirePhases(allPhases)
      .warnDeadEnds()
      .lint("min_states", (r) =>
        r.statesExplored >= 20
          ? true
          : `only ${r.statesExplored} states explored (expected >= 20)`
      )
      .lint("passing_lint", () => true);

    const report = machine.verify({ maxStates: 100, fuzz: false });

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
    const m = makeConformanceModel();
    expect(() => m.verify({ maxStates: 0, fuzz: { iterations: 0 } })).toThrow(RangeError);
    expect(() => m.verify({ maxStates: 0, fuzz: { maxSteps: 0 } })).toThrow(RangeError);
    expect(() => m.verify({ maxStates: 0, fuzz: { iterations: -5 } })).toThrow(RangeError);
    expect(() => m.verify({ maxStates: 0, fuzz: { maxSteps: -1 } })).toThrow(RangeError);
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

    const makeBase = () =>
      new Machine<S, E, Fx, undefined, P>({
        init: initState,
        transition: pTransition,
        events: pEvents,
        phase: pPhase,
        terminal: (s) => s.phase === "done",
      });

    const okReport = makeBase()
      .inPhase("active", "has_token", (s) => s.token !== null)
      .onEnter("active", "emits_started", (_p, _ev, _n, fx) => fx.includes("started"))
      .onExit("active", "clears_token", (_p, _ev, n) => n.token === null)
      .onTransition("active", "done", "emits_finished", (_p, _ev, _n, fx) =>
        fx.includes("finished")
      )
      .verify({ fuzz: false });
    expect(okReport.ok).toBe(true);
    expect(okReport.exhaustive).toBe(true);

    const badInPhase = makeBase()
      .inPhase("active", "count_must_be_1", (s) => s.count === 1)
      .verify({ fuzz: false });
    expect(badInPhase.ok).toBe(false);
    expect(badInPhase.violation?.kind).toBe("invariant");
    expect(badInPhase.violation?.rule).toBe("count_must_be_1");
    expect(badInPhase.violation?.trace).toEqual(["start", "tick"]);

    const badOnEnter = makeBase()
      .onEnter("active", "must_emit_wrong", (_p, _ev, _n, fx) =>
        (fx as string[]).includes("missing")
      )
      .verify({ fuzz: false });
    expect(badOnEnter.ok).toBe(false);
    expect(badOnEnter.violation?.kind).toBe("post");
    expect(badOnEnter.violation?.rule).toBe("must_emit_wrong");
    expect(badOnEnter.violation?.trace).toEqual(["start"]);

    const badOnExit = makeBase()
      .onExit("active", "keep_token_on_exit", (_p, _ev, n) => n.token !== null)
      .verify({ fuzz: false });
    expect(badOnExit.ok).toBe(false);
    expect(badOnExit.violation?.kind).toBe("post");
    expect(badOnExit.violation?.rule).toBe("keep_token_on_exit");
    expect(badOnExit.violation?.trace).toEqual(["start", "finish"]);

    const badOnTrans = makeBase()
      .onTransition("active", "done", "must_reach_count_2", (p) => p.count >= 2)
      .verify({ fuzz: false });
    expect(badOnTrans.ok).toBe(false);
    expect(badOnTrans.violation?.kind).toBe("post");
    expect(badOnTrans.violation?.rule).toBe("must_reach_count_2");
    expect(badOnTrans.violation?.trace).toEqual(["start", "finish"]);
  });

  test("canAlwaysReachTerminal: passes on DAG, catches A <-> B livelock, and emits lint when bounded", () => {
    const dagReport = makeConformanceModel()
      .canAlwaysReachTerminal()
      .verify({ maxStates: 100, fuzz: false });
    expect(dagReport.ok).toBe(true);
    expect(dagReport.exhaustive).toBe(true);
    expect(dagReport.hasLints).toBe(false);

    type LiveState = "init" | "done" | "A" | "B";
    type LiveEvent = "finish" | "enter_cycle" | "to_B" | "to_A";

    const livelockModel = new Machine<LiveState, LiveEvent, never, undefined, LiveState>({
      init: "init",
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
      terminal: (s) => s === "done",
    }).canAlwaysReachTerminal();

    const liveReport = livelockModel.verify({ maxStates: 100, fuzz: false });
    expect(liveReport.ok).toBe(false);
    expect(liveReport.violation).toBeDefined();
    expect(liveReport.violation?.kind).toBe("liveness");
    expect(liveReport.violation?.rule).toBe("can_always_reach_terminal");
    expect(liveReport.violation?.trace).toEqual(["enter_cycle"]);
    expect(liveReport.violation?.steps.length).toBeGreaterThan(0);

    const parsedLive = JSON.parse(liveReport.formatJson());
    expect(parsedLive.ok).toBe(false);
    expect(parsedLive.violation.kind).toBe("liveness");

    const boundedReport = makeConformanceModel()
      .canAlwaysReachTerminal()
      .verify({ maxStates: 4, fuzz: false });
    expect(boundedReport.ok).toBe(true);
    expect(boundedReport.exhaustive).toBe(false);
    expect(boundedReport.hasLints).toBe(true);
    expect(boundedReport.lints.map((w) => w.rule)).toEqual(["can_always_reach_terminal"]);
    expect(boundedReport.lints[0].message).toContain("not exhaustive");
  });

  test("per-phase transitions map: verify, runner, replay, and validation", () => {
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

    const model = new Machine<S, E, Fx, undefined, P>({
      init: initState,
      transitions: handlers,
      events: pEvents,
      phase: pPhase,
      terminal: pTerm,
    })
      .invariant("non_negative", (s) => s.n >= 0)
      .canAlwaysReachTerminal();

    const rep = model.verify({ maxStates: 100, fuzz: false });
    expect(rep.ok).toBe(true);
    expect(rep.exhaustive).toBe(true);
    expect(rep.phasesReached).toBe(4);

    const run = model.actor();
    expect(run.step("start")).toEqual({
      accepted: true,
      state: { phase: "Active", n: 1 },
      effects: ["started"],
    });
    expect(run.step("finish")).toEqual({
      accepted: true,
      state: { phase: "Done", n: 2 },
      effects: ["finished"],
    });
    expect(run.step("cancel")).toEqual({
      accepted: true,
      state: { phase: "Done", n: 2 },
      effects: [],
    });

    expect(model.replay(["start", "finish", "cancel"])).toEqual({
      state: { phase: "Done", n: 2 },
      effects: ["started", "finished"],
    });

    const overrideModel = new Machine<S, E, Fx, undefined, P>({
      init: initState,
      transitions: { ...handlers, Done: (s) => [s, ["ping_done"]] },
      events: pEvents,
      phase: pPhase,
      terminal: pTerm,
    });
    expect(overrideModel.replay(["start", "finish", "start"]).effects).toEqual([
      "started",
      "finished",
      "ping_done",
    ]);

    const incomplete = new Machine<S, E, Fx, undefined, P>({
      init: initState,
      transitions: { Draft: onDraft },
      events: pEvents,
      phase: pPhase,
      terminal: pTerm,
    });
    expect(() => incomplete.replay(["start", "finish"])).toThrow(
      /no transition handler registered for non-terminal phase/
    );

    expect(() =>
      new Machine<S, E, Fx, undefined, P>({
        init: initState,
        events: pEvents,
        phase: pPhase,
      })
    ).toThrow(/pass either `transition` or `transitions`/);
    expect(() =>
      new Machine<S, E, Fx, undefined, P>({
        init: initState,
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
      if (s === "start" && ev === "ping") return [s, ["pong"]];
      return [s, []];
    };

    const model = new Machine<P, E, string, undefined, P>({
      init: "start",
      transition: lTransition,
      events: lEvents,
      phase: lPhase,
      terminal: (s) => s === "done",
    })
      .inPhase("start", "start_ok", () => true)
      .inPhase("ghost", "ghost_never_reached", () => true)
      .onEnter("ghost", "enter_ghost", () => true)
      .warnVacuousRules()
      .warnHighBranching(2)
      .warnDeadEvents();

    const rep = model.verify({ fuzz: false });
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

    // Clean-passing case
    const clean = new Machine<P, E, string, undefined, P>({
      init: "start",
      transition: lTransition,
      events: (s) => (s === "start" ? ["go", "ping"] : []),
      phase: lPhase,
      terminal: (s) => s === "done",
    })
      .inPhase("start", "start_ok", () => true)
      .warnVacuousRules()
      .warnHighBranching(2)
      .warnDeadEvents(["go", "ping"])
      .verify({ fuzz: false });
    expect(clean.ok).toBe(true);
    expect(clean.maxBranching).toBe(2);
    expect(clean.hasLints).toBe(false);

    // Explicit expected events list catches ungenerated event
    const ungenerated = new Machine<P, E, string, undefined, P>({
      init: "start",
      transition: lTransition,
      events: (s) => (s === "start" ? ["go", "ping"] : []),
      phase: lPhase,
      terminal: (s) => s === "done",
    })
      .warnDeadEvents(["go", "ping", "noop"])
      .verify({ fuzz: false });
    expect(ungenerated.hasLints).toBe(true);
    expect(ungenerated.lints.some((w) => w.rule === "dead_events" && w.message.includes("noop"))).toBe(true);

    // Default fast batched BFS also populates maxBranching accurately.
    const fastRep = new Machine<P, E, string, undefined, P>({
      init: "start",
      transition: lTransition,
      events: lEvents,
      phase: lPhase,
      terminal: (s) => s === "done",
    }).verify({ fuzz: false });
    expect(fastRep.maxBranching).toBe(3);
    expect(fastRep.hasLints).toBe(false);
  });

  test("model.actor(driver) supports sync/async drivers, ctx, PromiseLike await, and maxEffectSteps", async () => {
    interface JobState {
      phase: "idle" | "running" | "done";
      count: number;
    }
    type JobEvent = "start" | "step";
    type JobEffect = "next_step" | "notify_done";

    const model = new Machine<
      JobState,
      JobEvent,
      JobEffect,
      { target: number },
      JobState["phase"]
    >({
      init: { phase: "idle", count: 0 },
      ctx: { target: 3 },
      transitions: {
        idle: (s, e) =>
          e === "start"
            ? [{ phase: "running", count: s.count + 1 }, ["next_step"]]
            : [s, []],
        running: (s, e, ctx) => {
          if (e === "step") {
            const count = s.count + 1;
            return count >= ctx.target
              ? [{ phase: "done", count }, ["notify_done"]]
              : [{ phase: "running", count }, ["next_step"]];
          }
          return [s, []];
        },
      },
      events: ["start", "step"],
      phase: (s) => s.phase,
      terminal: (s) => s.phase === "done",
    });

    // 1. model.actor(driver) + direct `await actor` (PromiseLike) with sync driver.
    const seen1: JobEffect[] = [];
    const queue1: JobEvent[] = ["start"];
    const actor1 = model.actor({
      nextEvent: () => queue1.shift() ?? null,
      handle: (fx) => {
        seen1.push(fx);
        if (fx === "next_step") return "step";
        if (fx === "notify_done") return "step"; // ignored once terminal
        return null;
      },
    });
    const final1 = await actor1;
    expect(final1).toEqual({ phase: "done", count: 3 });
    expect(actor1.isTerminal).toBe(true);
    expect(actor1.phase).toBe("done");
    expect(seen1).toEqual(["next_step", "next_step", "notify_done"]);

    // 2. async driver + `await actor.run()`
    const seen2: JobEffect[] = [];
    const queue2: JobEvent[] = ["start"];
    const actor2 = model.actor({
      async nextEvent() {
        await Promise.resolve();
        return queue2.shift() ?? null;
      },
      async handle(fx) {
        await Promise.resolve();
        seen2.push(fx);
        return fx === "next_step" ? ["step"] : [];
      },
    });
    const final2 = await actor2.run();
    expect(final2).toEqual({ phase: "done", count: 3 });
    expect(seen2).toEqual(["next_step", "next_step", "notify_done"]);

    // 3. Clean exit when driver.nextEvent returns null.
    const idleActor = model.actor({ nextEvent: () => null, handle: () => {} });
    expect(await idleActor).toEqual({ phase: "idle", count: 0 });
    expect(idleActor.isTerminal).toBe(false);

    // 4. maxEffectSteps guard catches runaway effect cycles.
    const runawayModel = new Machine<number, "loop", "again">({
      init: 0,
      transition: (s) => [s + 1, ["again"]],
      events: ["loop"],
    });
    const runaway = runawayModel.actor(
      { nextEvent: () => "loop", handle: () => "loop" },
      { maxEffectSteps: 3 }
    );
    await expect(runaway.run()).rejects.toThrow(/maxEffectSteps \(3\) exceeded/);
  });

  test("stateKey supports state abstraction on Machine", () => {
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

    const uploadTransition = (s: UploadState, ev: UploadEvent): [UploadState, []] => {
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

    const uploadEvents = (s: UploadState): UploadEvent[] => {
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

    const report = new Machine<UploadState, UploadEvent, never, undefined, UploadPhase>({
      init,
      transition: uploadTransition,
      events: uploadEvents,
      phase: (s) => s.phase,
      terminal: (s) => s.phase === "done" || s.phase === "failed",
      stateKey: (s) => [s.phase, s.body.length],
    })
      .invariant("bodyBound", (s) => s.body.length <= 3)
      .canAlwaysReachTerminal()
      .verify({ maxStates: 100, fuzz: false });
    expect(report.ok).toBe(true);
    expect(report.exhaustive).toBe(true);
    expect(report.statesExplored).toBeLessThanOrEqual(13);

    const badReport = new Machine<UploadState, UploadEvent, never, undefined, UploadPhase>({
      init,
      transition: uploadTransition,
      events: uploadEvents,
      phase: (s) => s.phase,
      terminal: (s) => s.phase === "done" || s.phase === "failed",
      stateKey: (s) => [s.phase, s.body.length],
    })
      .invariant("maxOne", (s) => s.body.length <= 1)
      .verify({ maxStates: 100, fuzz: false });
    expect(badReport.ok).toBe(false);
    expect(badReport.violation?.kind).toBe("invariant");
    expect(badReport.violation?.rule).toBe("maxOne");
    expect(badReport.violation?.trace).toEqual([
      { type: "start" },
      { type: "chunk", data: "bc" },
    ]);
  });
});
