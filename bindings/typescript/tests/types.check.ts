/**
 * Compile-time TypeScript ergonomics & inference tests.
 * Checked via `tsc -p bindings/typescript/tsconfig.json` (`strict: true`, `noEmit: true`).
 */

import {
  Actor,
  Model,
  checkLockOrder,
  type Driver,
  type LintReport,
  type NarrowStateForPhase,
  type PhaseTransitions,
  type TransitionFn,
  type VerifyReport,
} from "../index";

type Equal<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2
    ? true
    : false;
type Expect<T extends true> = T;

// ---------------------------------------------------------------------------
// 1. Zero-boilerplate inference on `new Model({ ... })` (no `<S, E, Fx, Ctx, Phase>`)
// ---------------------------------------------------------------------------

{
  type Job = { retries: number; done: boolean };
  const EVENTS = ["retry", "finish"] as const;

  const model = new Model({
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
    .inPhase("done", "done flag set", (job) => job.done)
    .forbidTransition("done", "running");

  const report = model.verify(100);
  if (!report.ok) {
    // Discriminated union narrows `violation` to non-undefined when `ok === false`.
    const rule: string = report.violation.rule;
    const trace: ("retry" | "finish")[] = report.violation.trace;
    void rule;
    void trace;
  } else {
    const undef: undefined = report.violation;
    void undef;
  }

  // @ts-expect-error violation is possibly undefined before narrowing `report.ok`
  const _unqualifiedRule: string = report.violation.rule;
  void _unqualifiedRule;

  const okReport = model.verify(100).assertOk();
  type _OkTrue = Expect<Equal<typeof okReport.ok, true>>;

  const runner = model.runner();
  type _Phase = Expect<Equal<typeof runner.phase, "running" | "done">>;
  runner.step("retry");
  // @ts-expect-error invalid event rejected
  runner.step("bogus");

  // @ts-expect-error invalid phase rejected
  model.forbidTransition("done", "nonexistent");
}

// ---------------------------------------------------------------------------
// 2. Discriminated-union state narrowing in `transitions` and phase rule helpers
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

  // Pattern A: typed `PhaseTransitions` with automatic discriminated-union state narrowing
  // and zero generic parameters on `new Model(...)`!
  const transitions: PhaseTransitions<
    TurnState,
    TurnEvent,
    TurnEffect,
    TurnCtx,
    TurnPhase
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

  // Zero explicit generic parameters on `new Model(...)`!
  const turnModel = new Model({
    init: { phase: "Idle" } as TurnState,
    ctx: { maxAttempts: 2 } as TurnCtx,
    events: () => ALL_EVENTS,
    phase: (s) => s.phase,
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

  // Pattern B: inline `transitions` with zero annotations anywhere also narrows `s`!
  const inlineModel = new Model({
    init: { phase: "Idle" } as TurnState,
    events: ALL_EVENTS,
    phase: (s) => s.phase,
    phases: ALL_PHASES,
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

  // Narrowed state forbids accessing fields from other phases:
  turnModel.inPhase("Idle", "bad field", (s) => {
    // @ts-expect-error `attempt` does not exist on `{ phase: "Idle" }`
    return s.attempt > 0;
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
// 3. `NarrowStateForPhase` edge cases (status discriminant, direct union, ambiguous fallback)
// ---------------------------------------------------------------------------

{
  // Direct string-literal union state
  type Role = "SignedOut" | "Viewer" | "Editor";
  type _Direct = Expect<Equal<NarrowStateForPhase<Role, "Viewer">, "Viewer">>;

  // `status` discriminant
  type PayState =
    | { status: "Draft"; amount: number }
    | { status: "Captured"; captured: number };
  type _Status = Expect<
    Equal<
      NarrowStateForPhase<PayState, "Captured">,
      { status: "Captured"; captured: number }
    >
  >;

  // Non-discriminated interface falls back cleanly to S
  interface FlatState {
    status: "Draft" | "Captured";
    amount: number;
  }
  type _Flat = Expect<Equal<NarrowStateForPhase<FlatState, "Draft">, FlatState>>;

  // Ambiguous dual-key union falls back safely to S instead of guessing
  type Ambiguous =
    | { phase: "A"; status: "B"; aOnly: number }
    | { phase: "B"; status: "A"; bOnly: string };
  type _Amb = Expect<Equal<NarrowStateForPhase<Ambiguous, "A">, Ambiguous>>;
}

// ---------------------------------------------------------------------------
// 4. `TransitionFn` optional `ctx` when `Ctx = undefined`, required when defined
// ---------------------------------------------------------------------------

{
  const fnNoCtx: TransitionFn<number, number, never> = (s, ev) => [s + ev, []];
  // Callable with 2 args (no bogus TS2554!) AND 3 args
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
}

// ---------------------------------------------------------------------------
// 5. Mutual exclusion of `transition` vs `transitions` & required `phase`
// ---------------------------------------------------------------------------

{
  // @ts-expect-error must provide either `transition` or `transitions`
  new Model({ init: 0 });

  new Model({
    init: 0,
    // @ts-expect-error cannot pass both `transition` and `transitions`
    transition: (s, ev: number) => [s + ev, []],
    transitions: {},
  });

  // @ts-expect-error `phase` is required when using `transitions`
  new Model({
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
