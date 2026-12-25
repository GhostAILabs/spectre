import { describe, expect, test } from "bun:test";
import { Machine } from "../index.js";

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

function makeModel(
  flags: UtilFlags = {},
  init: UtilState = { phase: "Init", n: 0 }
) {
  return new Machine<UtilState, UtilEvent, UtilEffect, undefined, UtilPhase>({
    init,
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
    terminal: (s) => s.phase === "Done",
  });
}

describe("RuleSet utility wrappers on Machine", () => {
  test("never: pass, init-state violation, multi-step counterexample, and validation", () => {
    const mOk = makeModel().never("counter_over_2", (s) => s.n > 2);
    const repOk = mOk.verify({ maxStates: 1_000, fuzz: false });
    expect(repOk.ok).toBe(true);
    expect(repOk.exhaustive).toBe(true);

    const repInit = makeModel({}, { phase: "Init", n: 3 })
      .never("counter_over_2", (s) => s.n > 2)
      .verify({ maxStates: 1_000, fuzz: false });
    expect(repInit.ok).toBe(false);
    expect(repInit.violation?.kind).toBe("invariant");
    expect(repInit.violation?.rule).toBe("counter_over_2");
    expect(repInit.violation?.trace).toEqual([]);

    const mBad = makeModel({ allowStepPastLimit: true }).never(
      "counter_over_2",
      (s) => s.n > 2
    );
    const repBad = mBad.verify({ maxStates: 1_000, fuzz: false });
    expect(repBad.ok).toBe(false);
    expect(repBad.violation?.kind).toBe("invariant");
    expect(repBad.violation?.rule).toBe("counter_over_2");
    expect(repBad.violation?.trace).toEqual(["Start", "Step", "Step", "Step"]);

    expect(() =>
      // @ts-expect-error testing runtime validation
      makeModel().never("bad", "not_a_fn")
    ).toThrow(TypeError);
  });

  test("forbidPhase: pass without vacuous-rule warning, init violation, and multi-step", () => {
    const mOk = makeModel().forbidPhase("Danger").warnVacuousRules();
    const repOk = mOk.verify({ maxStates: 1_000, fuzz: false });
    expect(repOk.ok).toBe(true);
    expect(repOk.hasLints).toBe(false);

    const repInit = makeModel({}, { phase: "Danger", n: 0 })
      .forbidPhase("Danger")
      .verify({ maxStates: 1_000, fuzz: false });
    expect(repInit.ok).toBe(false);
    expect(repInit.violation?.kind).toBe("invariant");
    expect(repInit.violation?.rule).toBe("forbidPhase(Danger)");
    expect(repInit.violation?.message).toContain("Danger");
    expect(repInit.violation?.trace).toEqual([]);

    const mBad = makeModel({ allowDanger: true }).forbidPhase("Danger");
    const repBad = mBad.verify({ maxStates: 1_000, fuzz: false });
    expect(repBad.ok).toBe(false);
    expect(repBad.violation?.kind).toBe("invariant");
    expect(repBad.violation?.rule).toBe("forbidPhase(Danger)");
    expect(repBad.violation?.trace).toEqual(["Start", "Step", "Step", "GoDanger"]);
  });

  test("forbidTransition: pass without vacuous lint, directionality, direct, and self-loop", () => {
    const mOk = makeModel()
      .forbidTransition("Init", "Done")
      .forbidTransition("Active", "Init")
      .warnVacuousRules();
    const repOk = mOk.verify({ maxStates: 1_000, fuzz: false });
    expect(repOk.ok).toBe(true);
    expect(repOk.hasLints).toBe(false);

    const mDirect = makeModel({ allowInitToDone: true }).forbidTransition("Init", "Done");
    const repDirect = mDirect.verify({ maxStates: 1_000, fuzz: false });
    expect(repDirect.ok).toBe(false);
    expect(repDirect.violation?.kind).toBe("post");
    expect(repDirect.violation?.rule).toBe('forbid_transition("Init" -> "Done")');
    expect(repDirect.violation?.trace).toEqual(["Finish"]);

    const mLoop = makeModel({ allowActiveSelfLoop: true }).forbidTransition(
      "Active",
      "Active"
    );
    const repLoop = mLoop.verify({ maxStates: 1_000, fuzz: false });
    expect(repLoop.ok).toBe(false);
    expect(repLoop.violation?.kind).toBe("post");
    expect(repLoop.violation?.rule).toBe('forbid_transition("Active" -> "Active")');
    expect(repLoop.violation?.trace.length).toBe(2);
    expect(repLoop.violation?.trace[0]).toBe("Start");
  });

  test("allowPhaseTransitions: tuple allowlist and predicate forms", () => {
    const mOk = makeModel().allowPhaseTransitions([
      ["Init", "Init"],
      ["Init", "Active"],
      ["Active", "Active"],
      ["Active", "Done"],
      ["Done", "Done"],
    ]);
    expect(mOk.verify(1_000).assertOk().ok).toBe(true);

    const mFail = makeModel({ allowInitToDone: true }).allowPhaseTransitions([
      ["Init", "Init"],
      ["Init", "Active"],
      ["Active", "Active"],
      ["Active", "Done"],
      ["Done", "Done"],
    ]);
    const repFail = mFail.verify({ maxStates: 1_000, fuzz: false });
    expect(repFail.ok).toBe(false);
    expect(repFail.violation?.kind).toBe("post");
    expect(repFail.violation?.trace).toEqual(["Finish"]);

    const mPred = makeModel().allowPhaseTransitions(
      (from, to) => from === to || (from === "Init" && to === "Active") || (from === "Active" && to === "Done")
    );
    expect(mPred.verify(1_000).assertOk().ok).toBe(true);
  });

  test("noEffectsIn: pass, violation on non-empty effects, and pre-phase semantics", () => {
    const mOk = makeModel().noEffectsIn("Init").noEffectsIn("Done");
    const repOk = mOk.verify({ maxStates: 1_000, fuzz: false });
    expect(repOk.ok).toBe(true);

    const mDone = makeModel({ emitInDone: true }).noEffectsIn("Done");
    const repDone = mDone.verify({ maxStates: 1_000, fuzz: false });
    expect(repDone.ok).toBe(false);
    expect(repDone.violation?.kind).toBe("post");
    expect(repDone.violation?.rule).toBe('no_effects_in("Done")');
    expect(repDone.violation?.trace).toEqual(["Start", "Finish", "PokeDone"]);

    const mExit = makeModel({ emitOnExitInit: true }).noEffectsIn("Init");
    const repExit = mExit.verify({ maxStates: 1_000, fuzz: false });
    expect(repExit.ok).toBe(false);
    expect(repExit.violation?.rule).toBe('no_effects_in("Init")');
    expect(repExit.violation?.trace).toEqual(["Start"]);

    const mEnter = makeModel({ emitOnEnterDone: true }).noEffectsIn("Done");
    const repEnter = mEnter.verify({ maxStates: 1_000, fuzz: false });
    expect(repEnter.ok).toBe(true);
  });

  test("forbidEffectIn: pass, single forbidden, mixed effects, runner, and validation", () => {
    const mOk = makeModel({ emitForbiddenInInit: true }).forbidEffectIn(
      "Active",
      "no_forbidden_in_active",
      (fx) => fx === "Forbidden"
    );
    const repOk = mOk.verify({ maxStates: 1_000, fuzz: false });
    expect(repOk.ok).toBe(true);

    const mSingle = makeModel({ emitForbiddenInActive: true }).forbidEffectIn(
      "Active",
      "no_forbidden_in_active",
      (fx) => fx === "Forbidden"
    );
    const repSingle = mSingle.verify({ maxStates: 1_000, fuzz: false });
    expect(repSingle.ok).toBe(false);
    expect(repSingle.violation?.kind).toBe("post");
    expect(repSingle.violation?.rule).toBe("no_forbidden_in_active");
    expect(repSingle.violation?.trace).toEqual(["Start", "EmitForbidden"]);

    const mMixed = makeModel({ emitMixedInActive: true }).forbidEffectIn(
      "Active",
      "no_forbidden_in_active",
      (fx) => fx === "Forbidden"
    );
    const repMixed = mMixed.verify({ maxStates: 1_000, fuzz: false });
    expect(repMixed.ok).toBe(false);
    expect(repMixed.violation?.kind).toBe("post");
    expect(repMixed.violation?.rule).toBe("no_forbidden_in_active");
    expect(repMixed.violation?.trace).toEqual(["Start", "EmitMixed"]);

    const r = mMixed.actor({ checkRules: true });
    r.step("Start");
    r.step("EmitAllowed");
    expect(() => r.step("EmitMixed")).toThrow(/no_forbidden_in_active/);

    expect(() =>
      // @ts-expect-error testing runtime validation
      makeModel().forbidEffectIn("Active", "bad", 123)
    ).toThrow(TypeError);
  });

  test("canAlwaysReach: terminating and cyclic pass & fail", () => {
    const mPass = makeModel().canAlwaysReach("reach_done", (s) => s.phase === "Done");
    const repPass = mPass.verify({ maxStates: 1_000, fuzz: false });
    expect(repPass.ok).toBe(true);
    expect(repPass.exhaustive).toBe(true);

    const mTrap = new Machine<{ phase: string }, string, never, undefined, string>({
      init: { phase: "Init" },
      transition: (s, ev) => {
        if (s.phase === "Init" && ev === "Go") return [{ phase: "Done" }, []];
        if (s.phase === "Init" && ev === "Trap") return [{ phase: "Trapped" }, []];
        return [s, []];
      },
      events: ["Go", "Trap"],
      phase: (s) => s.phase,
      terminal: (s) => s.phase === "Done",
    }).canAlwaysReach("reach_done", (s) => s.phase === "Done");
    const repTrap = mTrap.verify({ maxStates: 1_000, fuzz: false });
    expect(repTrap.ok).toBe(false);
    expect(repTrap.violation?.kind).toBe("reachability");
    expect(repTrap.violation?.rule).toBe("reach_done");
    expect(repTrap.violation?.trace).toEqual(["Trap"]);

    const mCycleOk = new Machine<{ phase: string }, string, never, undefined, string>({
      init: { phase: "Idle" },
      transition: (s, ev) => {
        if (s.phase === "Idle" && ev === "Work") return [{ phase: "Busy" }, []];
        if (s.phase === "Busy" && ev === "Reset") return [{ phase: "Idle" }, []];
        return [s, []];
      },
      events: ["Work", "Reset"],
      phase: (s) => s.phase,
    }).canAlwaysReach("return_idle", (s) => s.phase === "Idle");
    const repCycleOk = mCycleOk.verify({ maxStates: 1_000, fuzz: false });
    expect(repCycleOk.ok).toBe(true);
    expect(repCycleOk.exhaustive).toBe(true);

    const mCycleFail = new Machine<{ phase: string }, string, never, undefined, string>({
      init: { phase: "Idle" },
      transition: (s, ev) => {
        if (s.phase === "Idle" && ev === "Work") return [{ phase: "Busy" }, []];
        if (s.phase === "Busy" && ev === "Reset") return [{ phase: "Idle" }, []];
        if (s.phase === "Busy" && ev === "Leak") return [{ phase: "StuckA" }, []];
        if (s.phase === "StuckA" && ev === "Work") return [{ phase: "StuckB" }, []];
        if (s.phase === "StuckB" && ev === "Reset") return [{ phase: "StuckA" }, []];
        return [s, []];
      },
      events: ["Work", "Reset", "Leak"],
      phase: (s) => s.phase,
    }).canAlwaysReach("return_idle", (s) => s.phase === "Idle");
    const repCycleFail = mCycleFail.verify({ maxStates: 1_000, fuzz: false });
    expect(repCycleFail.ok).toBe(false);
    expect(repCycleFail.violation?.kind).toBe("reachability");
    expect(repCycleFail.violation?.rule).toBe("return_idle");
    expect(repCycleFail.violation?.trace).toEqual(["Work", "Leak"]);
  });

  test("countTransitions and trackMax: values, lint visibility, and validation", () => {
    let lintCounters: Record<string, number> | undefined;
    let lintMaxima: Record<string, number> | undefined;
    const m = makeModel()
      .countTransitions("inc_steps", (prev, ev, next) => ev === "Step" && next.n > prev.n)
      .countTransitions("never_matches", () => false)
      .trackMax("max_n", (s) => s.n)
      .lint("capture_stats", (r) => {
        lintCounters = { ...r.counters };
        lintMaxima = { ...r.maxima };
        return true;
      });

    const rep = m.verify({ maxStates: 1_000, fuzz: false });
    expect(rep.ok).toBe(true);
    expect(rep.counters).toEqual({ inc_steps: 2, never_matches: 0 });
    expect(rep.maxima).toEqual({ max_n: 2 });
    expect(lintCounters).toEqual({ inc_steps: 2, never_matches: 0 });
    expect(lintMaxima).toEqual({ max_n: 2 });

    expect(() =>
      makeModel()
        .countTransitions("dup", () => true)
        .countTransitions("dup", () => false)
    ).toThrow(/duplicate/i);
    expect(() =>
      makeModel()
        .trackMax("dup", (s) => s.n)
        .trackMax("dup", () => 0)
    ).toThrow(/duplicate/i);

    expect(() =>
      makeModel()
        .trackMax("neg", () => -1)
        .verify({ maxStates: 1_000, fuzz: false })
    ).toThrow(/non-negative safe integer/i);
    expect(() =>
      makeModel()
        .trackMax("frac", () => 1.5)
        .verify({ maxStates: 1_000, fuzz: false })
    ).toThrow(/non-negative safe integer/i);
    expect(() =>
      makeModel()
        .trackMax("unsafe", () => Number.MAX_SAFE_INTEGER + 2)
        .verify({ maxStates: 1_000, fuzz: false })
    ).toThrow(/non-negative safe integer/i);
  });

  test("empty counters and maxima normalize to empty objects", () => {
    const repOk = makeModel().verify({ maxStates: 1_000, fuzz: false });
    expect(repOk.ok).toBe(true);
    expect(repOk.counters).toEqual({});
    expect(repOk.maxima).toEqual({});

    const repFail = makeModel()
      .forbidPhase("Done")
      .verify({ maxStates: 1_000, fuzz: false });
    expect(repFail.ok).toBe(false);
    expect(repFail.counters).toEqual({});
    expect(repFail.maxima).toEqual({});
  });

  test("fail-closed phase validation rejects unknown phases immediately", () => {
    const phases = ["SignedOut", "Viewer", "Editor", "Revoked"] as const;
    const makeRbac = () =>
      new Machine<string, string, string, undefined, string>({
        init: "SignedOut",
        transition: (s) => [s, []],
        events: ["Noop"],
        phase: (s) => s,
        phases,
        terminal: (s) => s === "Revoked",
      });

    expect(() => makeRbac().inPhase("Veiwer", "r", () => true)).toThrow(
      "unknown phase 'Veiwer'"
    );
    expect(() => makeRbac().onEnter("Veiwer", "r", () => true)).toThrow(
      "unknown phase 'Veiwer'"
    );
    expect(() => makeRbac().onExit("Veiwer", "r", () => true)).toThrow(
      "unknown phase 'Veiwer'"
    );
    expect(() =>
      makeRbac().onTransition("Veiwer", "Editor", "r", () => true)
    ).toThrow("unknown phase 'Veiwer'");
    expect(() => makeRbac().forbidPhase("Veiwer")).toThrow(
      "unknown phase 'Veiwer'"
    );
    expect(() => makeRbac().forbidTransition("Veiwer", "Editor")).toThrow(
      "unknown phase 'Veiwer'"
    );
    expect(() => makeRbac().noEffectsIn("Veiwer")).toThrow(
      "unknown phase 'Veiwer'"
    );
    expect(() =>
      makeRbac().forbidEffectIn("Veiwer", "r", () => false)
    ).toThrow("unknown phase 'Veiwer'");
    expect(() =>
      makeRbac().allowPhaseTransitions([["SignedOut", "Veiwer"]])
    ).toThrow("unknown phase 'Veiwer'");
    expect(() => makeRbac().requirePhases(["SignedOut", "Veiwer"])).toThrow(
      "unknown phase 'Veiwer'"
    );
  });

  test("fail-closed rule return values reject undefined and null", () => {
    const forgotReturn = (() => {
      // intentionally returns undefined
    }) as unknown as () => boolean;
    const returnsNull = (() => null) as unknown as () => boolean;

    const mFast = new Machine<UtilState, UtilEvent, UtilEffect, undefined, UtilPhase>({
      init: { phase: "Init", n: 0 },
      transition: (s) => [s, []],
      events: ["Start"],
      phase: (s) => s.phase,
    }).invariant("forgot", forgotReturn);
    expect(() => mFast.verify({ maxStates: 100, fuzz: false })).toThrow(
      /must return boolean or string/
    );

    const mRustUndef = makeModel().inPhase("Init", "forgot", forgotReturn);
    expect(() => mRustUndef.verify({ maxStates: 100, fuzz: false })).toThrow(
      /must return boolean or string/
    );

    const mRustNull = makeModel().inPhase("Init", "null_ret", returnsNull);
    expect(() => mRustNull.verify({ maxStates: 100, fuzz: false })).toThrow(
      /must return boolean or string/
    );

    expect(() => mFast.actor({ checkRules: true })).toThrow(TypeError);
  });

  test("terminalImmutable: passes on clean terminal, catches mutation & effects", () => {
    const repOk = makeModel().terminalImmutable().verify(1_000).assertOk();
    expect(repOk.ok).toBe(true);

    const repFx = makeModel({ emitInDone: true })
      .terminalImmutable()
      .verify({ maxStates: 1_000, fuzz: false });
    expect(repFx.ok).toBe(false);
    expect(repFx.violation?.kind).toBe("post");
    expect(repFx.violation?.rule).toBe("terminal_immutable");
    expect(repFx.violation?.trace).toEqual(["Start", "Finish", "PokeDone"]);

    const mMut = new Machine<UtilState, "Finish" | "PokeDone", never, undefined, UtilPhase>({
      init: { phase: "Init", n: 0 },
      transition: (s, ev) => {
        if (s.phase === "Done" && ev === "PokeDone") {
          return [{ phase: "Done", n: s.n + 1 }, []];
        }
        if (s.phase === "Init" && ev === "Finish") {
          return [{ phase: "Done", n: 0 }, []];
        }
        return [s, []];
      },
      events: ["Finish", "PokeDone"],
      phase: (s) => s.phase,
      terminal: (s) => s.phase === "Done",
    }).terminalImmutable();
    const repMut = mMut.verify({ maxStates: 100, fuzz: false });
    expect(repMut.ok).toBe(false);
    expect(repMut.violation?.rule).toBe("terminal_immutable");
    expect(repMut.violation?.trace).toEqual(["Finish", "PokeDone"]);

    const r = mMut.actor({ checkRules: true });
    r.step("Finish");
    expect(() => r.step("PokeDone")).toThrow(/terminal_immutable/);
  });

  test("effectRequires: passes when allowed and catches violations", () => {
    const mOk = makeModel().effectRequires(
      "allowed_only_in_active",
      (fx) => fx === "Allowed",
      (prev, ev) => prev.phase === "Active" && ev === "EmitAllowed"
    );
    const repOk = mOk.verify(1_000).assertOk();
    expect(repOk.ok).toBe(true);

    const mBad = makeModel({ emitInInit: true }).effectRequires(
      "allowed_only_in_active",
      (fx) => fx === "Allowed",
      (prev, ev) =>
        (prev.phase === "Active" && ev === "EmitAllowed") ||
        "Allowed emitted outside Active"
    );
    const repBad = mBad.verify({ maxStates: 1_000, fuzz: false });
    expect(repBad.ok).toBe(false);
    expect(repBad.violation?.kind).toBe("post");
    expect(repBad.violation?.rule).toBe("allowed_only_in_active");
    expect(repBad.violation?.message).toContain("Allowed emitted outside Active");
    expect(repBad.violation?.trace).toEqual(["EmitAllowed"]);

    const r = mBad.actor({ checkRules: true });
    expect(() => r.step("EmitAllowed")).toThrow(/allowed_only_in_active/);
  });

  test("warnVacuousRules catches unreachable source phase on forbidTransition, noEffectsIn, forbidEffectIn and assertOk() throws", () => {
    const mFt = makeModel().forbidTransition("Danger", "Done").warnVacuousRules();
    const repFt = mFt.verify({ maxStates: 1_000, fuzz: false });
    expect(repFt.ok).toBe(true);
    expect(repFt.lints.some((w) => w.rule === "vacuous_rule")).toBe(true);

    const mNe = makeModel().noEffectsIn("Danger").warnVacuousRules();
    const repNe = mNe.verify({ maxStates: 1_000, fuzz: false });
    expect(repNe.ok).toBe(true);
    expect(repNe.lints.some((w) => w.rule === "vacuous_rule")).toBe(true);

    const mFe = makeModel()
      .forbidEffectIn("Danger", "no_fx_danger", (fx) => fx === "Forbidden")
      .warnVacuousRules();
    const repFe = mFe.verify({ maxStates: 1_000, fuzz: false });
    expect(repFe.ok).toBe(true);
    expect(repFe.lints.some((w) => w.rule === "vacuous_rule")).toBe(true);

    expect(() => mFt.verify(1_000).assertOk()).toThrow(/lint warning/);
    expect(() =>
      makeModel({ allowInitToDone: true })
        .forbidTransition("Init", "Done")
        .verify(1_000)
        .assertOk()
    ).toThrow(/FAIL \[post\]/);
    expect(() => makeModel().verify(1).assertOk()).toThrow(
      /exhaustive verification required/
    );
  });

  test("graph() extracts PhaseGraph with Mermaid, DOT, and LaTeX export", () => {
    const g = makeModel().graph();
    expect(g.initial).toBe("Init");
    expect(g.phases).toEqual(["Init", "Active", "Done"]);
    expect(g.terminals).toEqual(["Done"]);
    expect(g.edges.length).toBeGreaterThan(0);
    expect(g.toMermaid()).toContain("stateDiagram-v2");
    expect(g.toDot()).toContain("digraph PhaseGraph");
    expect(g.toLatex()).toContain("\\begin{tikzpicture}");
  });
});
