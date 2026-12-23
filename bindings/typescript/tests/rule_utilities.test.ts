import { describe, expect, test } from "bun:test";
import { defineMachine } from "../index.js";

type UtilPhase = "Init" | "Active" | "Danger" | "Done";
interface UtilState {
  phase: UtilPhase;
  n: number;
}
type UtilEvent =
  | "Start"
  | "Step"
  | "SelfLoop"
  | "EmitAllowed"
  | "EmitForbidden"
  | "EmitMixed"
  | "GoDanger"
  | "Finish"
  | "PokeDone";
type UtilEffect = "Allowed" | "Forbidden";

const EVENTS: readonly UtilEvent[] = [
  "Start",
  "Step",
  "SelfLoop",
  "EmitAllowed",
  "EmitForbidden",
  "EmitMixed",
  "GoDanger",
  "Finish",
  "PokeDone",
];

interface UtilFlags {
  allowDanger?: boolean;
  allowActiveSelfLoop?: boolean;
  allowInitToDone?: boolean;
  emitInInit?: boolean;
  emitInDone?: boolean;
  emitForbiddenInActive?: boolean;
  emitMixedInActive?: boolean;
  emitForbiddenInInit?: boolean;
  allowStepPastLimit?: boolean;
  emitOnEnterDone?: boolean;
  emitOnExitInit?: boolean;
}

function makeModel(flags: UtilFlags = {}) {
  return defineMachine<UtilState, UtilEvent, UtilEffect, UtilPhase>({
    transition(s, ev): [UtilState, UtilEffect[]] {
      if (s.phase === "Init") {
        if (ev === "Start") {
          return [{ phase: "Active", n: s.n }, flags.emitOnExitInit ? ["Allowed"] : []];
        }
        if (ev === "EmitAllowed" && flags.emitInInit) {
          return [s, ["Allowed"]];
        }
        if (ev === "EmitForbidden" && flags.emitForbiddenInInit) {
          return [s, ["Forbidden"]];
        }
        if (ev === "Finish" && flags.allowInitToDone) {
          return [{ phase: "Done", n: 0 }, flags.emitOnEnterDone ? ["Allowed"] : []];
        }
        return [s, []];
      }
      if (s.phase === "Active") {
        if (ev === "Step" && (s.n < 2 || (flags.allowStepPastLimit && s.n < 4))) {
          return [{ phase: "Active", n: s.n + 1 }, []];
        }
        if (ev === "SelfLoop" && flags.allowActiveSelfLoop) {
          return [s, []];
        }
        if (ev === "EmitAllowed") {
          return [s, ["Allowed"]];
        }
        if (ev === "EmitForbidden" && flags.emitForbiddenInActive) {
          return [s, ["Forbidden"]];
        }
        if (ev === "EmitMixed" && flags.emitMixedInActive) {
          return [s, ["Allowed", "Forbidden", "Allowed"]];
        }
        if (ev === "GoDanger" && flags.allowDanger && s.n >= 2) {
          return [{ phase: "Danger", n: s.n }, []];
        }
        if (ev === "Finish") {
          return [{ phase: "Done", n: 0 }, flags.emitOnEnterDone ? ["Allowed"] : []];
        }
        return [s, []];
      }
      if (s.phase === "Danger") {
        if (ev === "Finish") {
          return [{ phase: "Done", n: 0 }, []];
        }
        return [s, []];
      }
      if (s.phase === "Done") {
        if (ev === "PokeDone" && flags.emitInDone) {
          return [s, ["Allowed"]];
        }
        return [s, []];
      }
      return [s, []];
    },
    events: EVENTS,
    phase: (s) => s.phase,
    isTerminal: (s) => s.phase === "Done",
  });
}

describe("RuleSet utility wrappers on MachineModel", () => {
  test("never: pass, init-state violation, multi-step counterexample, and validation", () => {
    const mOk = makeModel().never("counter_over_2", (s) => s.n > 2);
    const repOk = mOk.verify({ phase: "Init", n: 0 }, { maxStates: 1_000, fuzz: false });
    expect(repOk.ok).toBe(true);
    expect(repOk.exhaustive).toBe(true);

    const repInit = mOk.verify({ phase: "Init", n: 3 }, { maxStates: 1_000, fuzz: false });
    expect(repInit.ok).toBe(false);
    expect(repInit.violation?.kind).toBe("Invariant");
    expect(repInit.violation?.rule).toBe("counter_over_2");
    expect(repInit.violation?.trace).toEqual([]);

    const mBad = makeModel({ allowStepPastLimit: true }).never(
      "counter_over_2",
      (s) => s.n > 2
    );
    const repBad = mBad.verify({ phase: "Init", n: 0 }, { maxStates: 1_000, fuzz: false });
    expect(repBad.ok).toBe(false);
    expect(repBad.violation?.kind).toBe("Invariant");
    expect(repBad.violation?.rule).toBe("counter_over_2");
    expect(repBad.violation?.trace).toEqual(["Start", "Step", "Step", "Step"]);

    expect(() =>
      // @ts-expect-error testing runtime validation
      makeModel().never("bad", "not_a_fn")
    ).toThrow(TypeError);
  });

  test("forbidPhase: pass without vacuous-rule warning, init violation, and multi-step", () => {
    const mOk = makeModel().forbidPhase("Danger").warnVacuousRules();
    const repOk = mOk.verify({ phase: "Init", n: 0 }, { maxStates: 1_000, fuzz: false });
    expect(repOk.ok).toBe(true);
    expect(repOk.hasLints).toBe(false);

    const repInit = mOk.verify({ phase: "Danger", n: 0 }, { maxStates: 1_000, fuzz: false });
    expect(repInit.ok).toBe(false);
    expect(repInit.violation?.kind).toBe("Invariant");
    expect(repInit.violation?.rule).toBe("forbidPhase(Danger)");
    expect(repInit.violation?.message).toContain("Danger");
    expect(repInit.violation?.trace).toEqual([]);

    const mBad = makeModel({ allowDanger: true }).forbidPhase("Danger");
    const repBad = mBad.verify({ phase: "Init", n: 0 }, { maxStates: 1_000, fuzz: false });
    expect(repBad.ok).toBe(false);
    expect(repBad.violation?.kind).toBe("Invariant");
    expect(repBad.violation?.rule).toBe("forbidPhase(Danger)");
    expect(repBad.violation?.trace).toEqual(["Start", "Step", "Step", "GoDanger"]);
  });

  test("forbidTransition: pass without vacuous lint, directionality, direct, and self-loop", () => {
    const mOk = makeModel()
      .forbidTransition("Init", "Done")
      .forbidTransition("Active", "Init")
      .warnVacuousRules();
    const repOk = mOk.verify({ phase: "Init", n: 0 }, { maxStates: 1_000, fuzz: false });
    expect(repOk.ok).toBe(true);
    expect(repOk.hasLints).toBe(false);

    const mDirect = makeModel({ allowInitToDone: true }).forbidTransition("Init", "Done");
    const repDirect = mDirect.verify(
      { phase: "Init", n: 0 },
      { maxStates: 1_000, fuzz: false }
    );
    expect(repDirect.ok).toBe(false);
    expect(repDirect.violation?.kind).toBe("PostCondition");
    expect(repDirect.violation?.rule).toBe("forbidTransition(Init -> Done)");
    expect(repDirect.violation?.trace).toEqual(["Finish"]);

    const mLoop = makeModel({ allowActiveSelfLoop: true }).forbidTransition(
      "Active",
      "Active"
    );
    const repLoop = mLoop.verify(
      { phase: "Init", n: 0 },
      { maxStates: 1_000, fuzz: false }
    );
    expect(repLoop.ok).toBe(false);
    expect(repLoop.violation?.kind).toBe("PostCondition");
    expect(repLoop.violation?.rule).toBe("forbidTransition(Active -> Active)");
    expect(repLoop.violation?.trace.length).toBe(2);
    expect(repLoop.violation?.trace[0]).toBe("Start");
  });

  test("noEffectsIn: pass, violation on non-empty effects, and pre-phase semantics", () => {
    const mOk = makeModel().noEffectsIn("Init").noEffectsIn("Done");
    const repOk = mOk.verify({ phase: "Init", n: 0 }, { maxStates: 1_000, fuzz: false });
    expect(repOk.ok).toBe(true);

    const mDone = makeModel({ emitInDone: true }).noEffectsIn("Done");
    const repDone = mDone.verify(
      { phase: "Init", n: 0 },
      { maxStates: 1_000, fuzz: false }
    );
    expect(repDone.ok).toBe(false);
    expect(repDone.violation?.kind).toBe("PostCondition");
    expect(repDone.violation?.rule).toBe("noEffectsIn(Done)");
    expect(repDone.violation?.trace).toEqual(["Start", "Finish", "PokeDone"]);

    const mExit = makeModel({ emitOnExitInit: true }).noEffectsIn("Init");
    const repExit = mExit.verify(
      { phase: "Init", n: 0 },
      { maxStates: 1_000, fuzz: false }
    );
    expect(repExit.ok).toBe(false);
    expect(repExit.violation?.rule).toBe("noEffectsIn(Init)");
    expect(repExit.violation?.trace).toEqual(["Start"]);

    const mEnter = makeModel({ emitOnEnterDone: true }).noEffectsIn("Done");
    const repEnter = mEnter.verify(
      { phase: "Init", n: 0 },
      { maxStates: 1_000, fuzz: false }
    );
    expect(repEnter.ok).toBe(true);
  });

  test("forbidEffectIn: pass, single forbidden, mixed effects, runner, and validation", () => {
    const mOk = makeModel({ emitForbiddenInInit: true }).forbidEffectIn(
      "Active",
      "no_forbidden_in_active",
      (fx) => fx === "Forbidden"
    );
    const repOk = mOk.verify({ phase: "Init", n: 0 }, { maxStates: 1_000, fuzz: false });
    expect(repOk.ok).toBe(true);

    const mSingle = makeModel({ emitForbiddenInActive: true }).forbidEffectIn(
      "Active",
      "no_forbidden_in_active",
      (fx) => fx === "Forbidden"
    );
    const repSingle = mSingle.verify(
      { phase: "Init", n: 0 },
      { maxStates: 1_000, fuzz: false }
    );
    expect(repSingle.ok).toBe(false);
    expect(repSingle.violation?.kind).toBe("PostCondition");
    expect(repSingle.violation?.rule).toBe("no_forbidden_in_active");
    expect(repSingle.violation?.trace).toEqual(["Start", "EmitForbidden"]);

    const mMixed = makeModel({ emitMixedInActive: true }).forbidEffectIn(
      "Active",
      "no_forbidden_in_active",
      (fx) => fx === "Forbidden"
    );
    const repMixed = mMixed.verify(
      { phase: "Init", n: 0 },
      { maxStates: 1_000, fuzz: false }
    );
    expect(repMixed.ok).toBe(false);
    expect(repMixed.violation?.kind).toBe("PostCondition");
    expect(repMixed.violation?.rule).toBe("no_forbidden_in_active");
    expect(repMixed.violation?.trace).toEqual(["Start", "EmitMixed"]);

    const r = mMixed.runner({ phase: "Init", n: 0 });
    r.step("Start");
    r.step("EmitAllowed");
    expect(() => r.step("EmitMixed")).toThrow(/no_forbidden_in_active/);

    expect(() =>
      // @ts-expect-error testing runtime validation
      makeModel().forbidEffectIn("Active", "bad", 123)
    ).toThrow(TypeError);
  });
});
