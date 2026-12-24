/**
 * Compile-time TypeScript ergonomics & inference tests.
 * Checked via `tsc -p bindings/typescript/tsconfig.json` (`strict: true`, `noEmit: true`).
 */

import {
  Actor,
  BuiltIn,
  ConformanceReport,
  Cvc5,
  Machine,
  Network,
  SmtBackend,
  SmtProof,
  SmtReport,
  SymBool,
  SymInt,
  System,
  Z3,
  checkLockOrder,
  type ConformanceMismatch,
  type Driver,
  type LintReport,
  type NarrowState,
  type PhaseTransitions,
  type SmtConfig,
  type SmtStatus,
  type TransitionFn,
  type VerifyReport,
} from "../index";

type Equal<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2
    ? true
    : false;
type Expect<T extends true> = T;

// ---------------------------------------------------------------------------
// 1. Zero-boilerplate inference on `new Machine({ ... })` (no `<S, E, Fx, Ctx, Phase>`)
// ---------------------------------------------------------------------------

{
  type Job = { retries: number; done: boolean };
  const EVENTS = ["retry", "finish"] as const;

  const model = new Machine({
    init: { retries: 0, done: false } as Job,
    events: EVENTS,
    phase: (job) => (job.done ? "done" : "running"),
    terminal: (job) => job.done,
    transition(job, event) {
      type _S = Expect<Equal<typeof job, Job>>;
      type _E = Expect<Equal<typeof event, "retry" | "finish">>;
      if (event === "finish") return [{ ...job, done: true }, []] as const;
      if (!job.done && job.retries < 2) {
        return [{ ...job, retries: job.retries + 1 }, []];
      }
      return null;
    },
  })
    .invariant("retryLimit", (job) => {
      type _S = Expect<Equal<typeof job, Job>>;
      return job.retries <= 2;
    })
    .postAccepted("monotonicRetries", (prev, ev, next) => {
      type _Prev = Expect<Equal<typeof prev, Job>>;
      type _Ev = Expect<Equal<typeof ev, "retry" | "finish">>;
      type _Next = Expect<Equal<typeof next, Job>>;
      return next.retries >= prev.retries;
    })
    .inPhase("done", "done flag set", (job) => job.done)
    .forbidTransition("done", "running");

  const report = model.verify(100);
  if (!report.ok) {
    // `violation` is optional on failed reports because `verify(0)` fails with no violation.
    const rule: string | undefined = report.violation?.rule;
    const trace: ("retry" | "finish")[] | undefined = report.violation?.trace;
    void rule;
    void trace;
    // @ts-expect-error violation may be undefined on empty-exploration failure (e.g. verify(0))
    const _mustCheck: string = report.violation.rule;
    void _mustCheck;
  } else {
    const undef: undefined = report.violation;
    void undef;
  }

  const okReport = model.verify(100).assertOk();
  type _OkTrue = Expect<Equal<typeof okReport.ok, true>>;

  const runner = model.actor();
  type _Phase = Expect<Equal<typeof runner.phase, "running" | "done">>;
  runner.step("retry");
  // @ts-expect-error invalid event rejected
  runner.step("bogus");

  // @ts-expect-error invalid phase rejected
  model.forbidTransition("done", "nonexistent");
}

// ---------------------------------------------------------------------------
// 2. Sound discriminated-union narrowing via `phase: "phase"` (property key)
// ---------------------------------------------------------------------------

{
  type TurnState =
    | { phase: "Idle" }
    | { phase: "Thinking"; turnId: number; prompt: string }
    | { phase: "ToolRunning"; turnId: number; tool: string; attempt: number }
    | { phase: "Done"; turnId: number; output: string };

  type TurnEvent =
    | { type: "Start"; prompt: string }
    | { type: "CallTool"; tool: string }
    | { type: "ToolOk"; result: string }
    | { type: "ToolErr" }
    | { type: "Finish"; output: string };

  type TurnEffect =
    | { type: "InvokeModel"; prompt: string }
    | { type: "RunTool"; tool: string; attempt: number }
    | { type: "EmitReply"; output: string };

  interface TurnCtx {
    maxAttempts: number;
  }

  const ALL_EVENTS: readonly TurnEvent[] = [
    { type: "Start", prompt: "hi" },
    { type: "CallTool", tool: "read" },
    { type: "ToolOk", result: "ok" },
    { type: "ToolErr" },
    { type: "Finish", output: "done" },
  ];

  const ALL_PHASES = ["Idle", "Thinking", "ToolRunning", "Done"] as const;
  type TurnPhase = (typeof ALL_PHASES)[number];

  // Pattern A: typed `PhaseTransitions` with `PhaseKey = "phase"` + zero generics on `new Machine(...)`
  const transitions: PhaseTransitions<
    TurnState,
    TurnEvent,
    TurnEffect,
    TurnCtx,
    TurnPhase,
    "phase"
  > = {
    Idle(s, ev) {
      type _S = Expect<Equal<typeof s, { phase: "Idle" }>>;
      if (ev.type === "Start") {
        return [
          { phase: "Thinking", turnId: 1, prompt: ev.prompt },
          [{ type: "InvokeModel", prompt: ev.prompt }],
        ];
      }
      return null;
    },
    Thinking(s, ev) {
      type _S = Expect<
        Equal<typeof s, { phase: "Thinking"; turnId: number; prompt: string }>
      >;
      if (ev.type === "CallTool") {
        return [
          { phase: "ToolRunning", turnId: s.turnId, tool: ev.tool, attempt: 1 },
          [{ type: "RunTool", tool: ev.tool, attempt: 1 }],
        ];
      }
      if (ev.type === "Finish") {
        return [
          { phase: "Done", turnId: s.turnId, output: ev.output },
          [{ type: "EmitReply", output: ev.output }],
        ];
      }
      return null;
    },
    ToolRunning(s, ev, ctx) {
      type _S = Expect<
        Equal<
          typeof s,
          { phase: "ToolRunning"; turnId: number; tool: string; attempt: number }
        >
      >;
      type _Ctx = Expect<Equal<typeof ctx, TurnCtx>>;
      if (ev.type === "ToolOk") {
        return [
          { phase: "Thinking", turnId: s.turnId, prompt: ev.result },
          [{ type: "InvokeModel", prompt: ev.result }],
        ];
      }
      if (ev.type === "ToolErr" && s.attempt < ctx.maxAttempts) {
        const nextAttempt = s.attempt + 1;
        return [
          { ...s, attempt: nextAttempt },
          [{ type: "RunTool", tool: s.tool, attempt: nextAttempt }],
        ];
      }
      return null;
    },
  };

  // Zero explicit generic parameters on `new Machine(...)`!
  const turnModel = new Machine({
    init: { phase: "Idle" } as TurnState,
    ctx: { maxAttempts: 2 } as TurnCtx,
    events: () => ALL_EVENTS,
    phase: "phase",
    phases: ALL_PHASES,
    terminal: (s) => s.phase === "Done",
    transitions,
  })
    .inPhase("ToolRunning", "attempt within bounds", (s) => {
      type _S = Expect<
        Equal<
          typeof s,
          { phase: "ToolRunning"; turnId: number; tool: string; attempt: number }
        >
      >;
      return s.attempt >= 1 && s.attempt <= 2;
    })
    .onEnter("Done", "reply emitted on Done", (_prev, _ev, next, fx) => {
      type _Next = Expect<
        Equal<typeof next, { phase: "Done"; turnId: number; output: string }>
      >;
      type _Fx = Expect<Equal<typeof fx, TurnEffect[]>>;
      return next.output.length > 0 && fx.some((e) => e.type === "EmitReply");
    })
    .onExit("Thinking", "leaving Thinking has prompt", (prev) => {
      type _Prev = Expect<
        Equal<typeof prev, { phase: "Thinking"; turnId: number; prompt: string }>
      >;
      return prev.prompt.length > 0;
    })
    .onTransition(
      "Thinking",
      "ToolRunning",
      "tool starts at attempt 1",
      (prev, _ev, next) => {
        type _Prev = Expect<
          Equal<typeof prev, { phase: "Thinking"; turnId: number; prompt: string }>
        >;
        type _Next = Expect<
          Equal<
            typeof next,
            { phase: "ToolRunning"; turnId: number; tool: string; attempt: number }
          >
        >;
        return prev.turnId === next.turnId && next.attempt === 1;
      }
    )
    .lint("check-stats", (report) => {
      type _R = Expect<Equal<typeof report, LintReport<TurnPhase>>>;
      // @ts-expect-error LintReport does not expose formatPretty()
      report.formatPretty();
      return report.statesExplored > 0;
    });

  // Narrowed state forbids accessing fields from other phases:
  turnModel.inPhase("Idle", "bad field", (s) => {
    // @ts-expect-error `attempt` does not exist on `{ phase: "Idle" }`
    return s.attempt > 0;
  });

  // Pattern B: inline `transitions` with `phase: "phase"` and ZERO annotations anywhere
  // (doesn't even need `phases` to narrow `s`!)
  const inlineModel = new Machine({
    init: { phase: "Idle" } as TurnState,
    events: ALL_EVENTS,
    phase: "phase",
    transitions: {
      Idle(s, ev) {
        type _S = Expect<Equal<typeof s, { phase: "Idle" }>>;
        return ev.type === "Start"
          ? [{ phase: "Thinking", turnId: 1, prompt: ev.prompt }, []]
          : null;
      },
      Thinking(s, ev) {
        type _S = Expect<
          Equal<typeof s, { phase: "Thinking"; turnId: number; prompt: string }>
        >;
        return ev.type === "Finish"
          ? [{ phase: "Done", turnId: s.turnId, output: ev.output }, []]
          : null;
      },
    },
  });
  void inlineModel;

  // Pattern C: custom `phase` function does NOT unsafely guess narrowing!
  const customPhaseModel = new Machine({
    init: { phase: "Idle" } as TurnState,
    events: ALL_EVENTS,
    phase: (s) => (s.phase === "Idle" ? "Done" : "Idle"),
    transition: (s) => [s, []],
  });
  customPhaseModel.inPhase("Done", "un-narrowed for custom phase fn", (s) => {
    type _S = Expect<Equal<typeof s, TurnState>>;
    return s.phase === "Idle" || s.phase === "Done";
  });

  // Actor driver supports readonly follow-up arrays:
  const driver: Driver<TurnState, TurnEvent, TurnEffect> = {
    nextEvent: () => null,
    handle: () => [{ type: "ToolOk", result: "ok" }] as const,
  };
  const actor = turnModel.actor(driver);
  void actor;
}

// ---------------------------------------------------------------------------
// 3. `NarrowState` works for ANY discriminant field name and falls back cleanly
// ---------------------------------------------------------------------------

{
  type PayState =
    | { status: "Draft"; amount: number }
    | { status: "Captured"; captured: number };
  type _Status = Expect<
    Equal<
      NarrowState<PayState, "Captured", "status">,
      { status: "Captured"; captured: number }
    >
  >;

  // Custom discriminant name (`stage`) works too
  type CustomState =
    | { stage: "Init"; seed: number }
    | { stage: "Ready"; url: string };
  type _Custom = Expect<
    Equal<
      NarrowState<CustomState, "Ready", "stage">,
      { stage: "Ready"; url: string }
    >
  >;

  // Default PhaseKey = never leaves S untouched (sound for custom phase functions)
  type _NoKey = Expect<Equal<NarrowState<PayState, "Captured">, PayState>>;

  // Non-discriminated interface falls back cleanly to S
  interface FlatState {
    status: "Draft" | "Captured";
    amount: number;
  }
  type _Flat = Expect<Equal<NarrowState<FlatState, "Draft", "status">, FlatState>>;

  // Overlapping discriminant union members are KEPT (never unsafely dropped)
  type OverlapState =
    | { phase: "A"; a: number }
    | { phase: "A" | "B"; shared: boolean }
    | { phase?: "A"; opt: string }
    | { phase: "C"; c: number };
  type _Overlap = Expect<
    Equal<
      NarrowState<OverlapState, "A", "phase">,
      | { phase: "A"; a: number }
      | { phase: "A" | "B"; shared: boolean }
      | { phase?: "A"; opt: string }
    >
  >;

  // Union of property keys falls back safely to S
  type DualKeyState =
    | { phase: "A"; status: "B" }
    | { phase: "B"; status: "A" };
  type _UnionKey = Expect<
    Equal<NarrowState<DualKeyState, "A", "phase" | "status">, DualKeyState>
  >;

  // Explicitly bound PhaseKey rejects a custom phase function
  new Machine<PayState, "go", never, undefined, "Draft" | "Captured", "status">({
    init: { status: "Draft", amount: 1 },
    // @ts-expect-error custom phase function rejected when PhaseKey is explicitly "status"
    phase: () => "Draft",
    transition: (s) => [s, []],
  });
}

// ---------------------------------------------------------------------------
// 4. `TransitionFn` optional `ctx` when `Ctx = undefined`, required when defined
// ---------------------------------------------------------------------------

{
  const fnNoCtx: TransitionFn<number, number, never> = (s, ev) => [s + ev, []];
  fnNoCtx(1, 2);
  fnNoCtx(1, 2, undefined);

  const fnWithCtx: TransitionFn<number, number, never, { limit: number }> = (
    s,
    ev,
    ctx
  ) => (s + ev <= ctx.limit ? [s + ev, []] : null);
  fnWithCtx(1, 2, { limit: 10 });
  // @ts-expect-error ctx is required when Ctx is non-undefined
  fnWithCtx(1, 2);

  // Required `ctx` enforced on Machine, Actor, and checkLockOrder
  new Machine<number, number, never, { limit: number }>({
    init: 0,
    ctx: { limit: 5 },
    transition: (s, ev, ctx) => (s + ev <= ctx.limit ? [s + ev, []] : null),
  });
  // @ts-expect-error omitting required non-undefined ctx on Machine
  new Machine<number, number, never, { limit: number }>({
    init: 0,
    transition: (s, ev, ctx) => (s + ev <= ctx.limit ? [s + ev, []] : null),
  });

  new Actor<number, number, never, { limit: number }>(
    0,
    { nextEvent: () => null, handle: () => undefined },
    // @ts-expect-error omitting required non-undefined ctx on Actor
    {
      transition: (s, ev, ctx) => (s + ev <= ctx.limit ? [s + ev, []] : null),
    }
  );

  // @ts-expect-error omitting required non-undefined ctx on checkLockOrder
  checkLockOrder<number, string, never, string, { limit: number }>({
    init: 0,
    events: () => ["A"],
    transition: (s, _ev, ctx) => (s < ctx.limit ? [s + 1, []] : null),
    held: () => [],
    requested: (_s, ev) => [ev],
  });
}

// ---------------------------------------------------------------------------
// 5. Mutual exclusion of `transition` vs `transitions` & required `phase`
// ---------------------------------------------------------------------------

{
  // @ts-expect-error must provide either `transition` or `transitions`
  new Machine({ init: 0 });

  new Machine({
    init: 0,
    // @ts-expect-error cannot pass both `transition` and `transitions`
    transition: (s, ev: number) => [s + ev, []],
    transitions: {},
  });

  // @ts-expect-error `phase` is required when using `transitions`
  new Machine({
    init: { phase: "A" as const },
    transitions: { A: (s) => [s, []] },
  });
}

// ---------------------------------------------------------------------------
// 6. `Actor` constructor & `checkLockOrder` inference
// ---------------------------------------------------------------------------

{
  const actor = new Actor(
    0,
    { nextEvent: () => null, handle: () => undefined },
    {
      transition: (s, ev: number) => [s + ev, []],
      terminal: (s) => s >= 5,
    }
  );
  type _ActorState = Expect<Equal<typeof actor.state, number>>;

  const lockRes = checkLockOrder({
    init: { held: [] as string[] },
    events: () => ["A", "B"] as const,
    transition: (s, ev) => [{ held: [...s.held, ev] }, []],
    held: (s) => s.held,
    requested: (_s, ev) => [ev],
  });
  if (lockRes.ok) {
    const edges: [string, string][] = lockRes.edges;
    void edges;
  } else {
    const cycle: string[] = lockRes.cycle;
    void cycle;
  }
}

// Keep backwards-compatible 4-arg VerifyReport signature valid
type _CompatReport = VerifyReport<string, number, never, "a" | "b">;
void (null as unknown as _CompatReport);

// ---------------------------------------------------------------------------
// SMT Symbolic Inductive Safety Prover types
// ---------------------------------------------------------------------------
{
  const count: SymInt = SymInt.var("count");
  const active: SymBool = SymBool.var("active");
  const cfg: SmtConfig = { timeoutMs: 2_000, heuristicProbes: 64, rngSeed: 42n };
  const backend: SmtBackend = new SmtBackend.BuiltIn();
  const z3: Z3 = SmtBackend.Z3.withBinary("z3");
  const cvc5: Cvc5 = SmtBackend.Cvc5.withBinary("cvc5");
  void z3;
  void cvc5;
  void BuiltIn;
  void Cvc5;

  const report: SmtReport = new SmtProof()
    .var("count", 0, 1_000)
    .boolVar("active")
    .init(count.eq(0).and(active.not()))
    .assume("count_bounded", count.le(1_000))
    .invariant("non_negative", count.ge(0))
    .transition("activate", active.not(), { active: true })
    .transition("inc", active.and(count.lt(1_000)), { count: count.add(1) })
    .verify(backend, cfg)
    .assertOk();

  const status: SmtStatus = report.status;
  const smtAssumptions: string[] = report.assumptions;
  const cex: Record<string, number | bigint> | null = report.counterexample;
  const pretty: string = report.formatPretty();
  void status;
  void smtAssumptions;
  void cex;
  void pretty;

  const assumedMachine = new Machine<number, number>({
    init: 0,
    events: () => [1, 2],
    transition: (s, ev) => [s + ev, []],
  }).assume("small", (_s, ev) => ev <= 1);
  const bfsAssumptions: string[] = assumedMachine.verify(10).assumptions;
  void bfsAssumptions;

  const confReport: ConformanceReport = new SmtProof()
    .var("count", 0, 10)
    .init(count.eq(0))
    .invariant("non_negative", count.ge(0))
    .transition("inc", count.lt(10), { count: count.add(1) })
    .checkConformance(assumedMachine, {
      extract: (s) => ({ count: s }),
      mapEvent: (ev) => (ev === 1 ? ["inc", {}] : null),
      maxStates: 100,
    });
  const confOk: boolean = confReport.ok;
  const confBounded: ConformanceReport = confReport.assertOkBounded();
  const confStates: number = confReport.statesChecked;
  const confTxs: number = confReport.transitionsChecked;
  const confExh: boolean = confReport.exhaustive;
  const confMm: ConformanceMismatch | null = confReport.mismatch;
  const confPretty: string = confReport.formatPretty();
  void confOk;
  void confBounded;
  void confStates;
  void confTxs;
  void confExh;
  void confMm;
  void confPretty;

  const net: Network = Network.fifo(4).withCrash(true).withPartition(true);
  const unrel: Network = Network.unreliable(4)
    .withDrop(true)
    .withDuplicate(true)
    .withReorder(true);
  const sys = System.create({
    machines: { a: assumedMachine, b: assumedMachine },
    route: () => [],
    network: net,
    externalEvents: [["a", 1]],
    onCrash: { a: (s) => s },
  }).invariant("has_nodes", (s) => "nodes" in s);
  const sys2 = new System({
    machines: { a: assumedMachine },
    route: () => [],
    network: unrel,
  });
  const sysReport = sys.verify(64);
  void sys2;
  void sysReport;
}
