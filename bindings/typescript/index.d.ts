/**
 * Return value for invariant / pre-condition / post-condition / lint callbacks:
 * - `true`: rule passed
 * - `false`: rule violated (uses default message)
 * - `string`: rule violated with the returned message
 */
export type RuleResult = boolean | string;

type DiscriminantKey = "phase" | "status" | "type" | "kind" | "tag";

type MatchingDiscriminantKeys<S, P> = {
  [K in DiscriminantKey]: [Extract<S, Record<K, P>>] extends [never] ? never : K;
}[DiscriminantKey];

type IsUnion<T, U = T> = T extends unknown
  ? [U] extends [T]
    ? false
    : true
  : never;

/**
 * Narrows a discriminated-union state `S` to the member(s) matching phase `P`.
 *
 * Matches when `S` itself is a union containing `P` (e.g. string-literal states)
 * or when `S` has a single unambiguous discriminant field among
 * `phase | status | type | kind | tag` matching `P`. Otherwise falls back to `S`.
 */
export type NarrowStateForPhase<S, P> = [Extract<S, P>] extends [never]
  ? [MatchingDiscriminantKeys<S, P>] extends [never]
    ? S
    : IsUnion<MatchingDiscriminantKeys<S, P>> extends true
      ? S
      : Extract<S, Record<MatchingDiscriminantKeys<S, P>, P>>
  : Extract<S, P>;

export type TransitionResult<S, Fx = unknown> =
  | readonly [S, readonly Fx[]]
  | null;

export type TransitionFn<S, E, Fx = unknown, Ctx = undefined, NextS = S> =
  undefined extends Ctx
    ? (state: S, event: E, ctx?: Ctx) => TransitionResult<NextS, Fx>
    : (state: S, event: E, ctx: Ctx) => TransitionResult<NextS, Fx>;

export type PhaseTransitions<
  S,
  E,
  Fx = unknown,
  Ctx = undefined,
  Phase = unknown,
> = [Phase] extends [string | number]
  ? {
      [P in Phase]?: TransitionFn<
        NarrowStateForPhase<S, P>,
        E,
        Fx,
        Ctx,
        S
      >;
    }
  : Partial<Record<string, TransitionFn<S, E, Fx, Ctx, S>>>;

export type InvariantFn<S> = (state: S) => RuleResult;

export type PreConditionFn<S, E> = (state: S, event: E) => RuleResult;

export type PostConditionFn<S, E, Fx, NextS = S> = (
  prevState: S,
  event: E,
  nextState: NextS,
  effects: Fx[]
) => RuleResult;

export type ViolationKind = "invariant" | "pre" | "post" | "liveness" | "lint";

export interface TraceStep<S = unknown, E = unknown, Fx = unknown> {
  step: number;
  event: E;
  prevState: S;
  nextState: S;
  effects: Fx[];
}

export interface LintWarning {
  rule: string;
  message: string;
}

/**
 * Snapshot passed to custom `Model.lint()` callbacks after exploration finishes.
 */
export interface LintReport<Phase = unknown> {
  ok: boolean;
  statesExplored: number;
  transitionsExplored: number;
  phasesReached: number;
  exhaustive: boolean;
  lints: LintWarning[];
  reachedPhases: Phase[];
  deadEndStates: number;
  maxBranching: number;
  counters: Record<string, number>;
  maxima: Record<string, number>;
  hasLints: boolean;
  missingPhases(expected: readonly Phase[]): Phase[];
}

export type LintFn<
  _E = unknown,
  _S = unknown,
  _Fx = unknown,
  Phase = unknown,
> = (report: LintReport<Phase>) => RuleResult;

export interface Violation<E, S = unknown, Fx = unknown> {
  kind: ViolationKind;
  rule: string;
  message: string;
  trace: E[];
  seedIndex: number;
  steps: TraceStep<S, E, Fx>[];
  shrunkFrom?: number;
  fuzzRepro?: [number, number, number];
}

export interface AssertOkOptions {
  exhaustive?: boolean;
  allowLints?: boolean;
}

export interface VerifyReportBase<
  E,
  S = unknown,
  Fx = unknown,
  Phase = unknown,
> extends LintReport<Phase> {
  assertOk(options?: AssertOkOptions): VerifyReportOk<E, S, Fx, Phase>;
  formatPretty(): string;
  formatCompact(): string;
  formatJson(): string;
}

export interface VerifyReportOk<
  E,
  S = unknown,
  Fx = unknown,
  Phase = unknown,
> extends VerifyReportBase<E, S, Fx, Phase> {
  ok: true;
  violation?: undefined;
}

export interface VerifyReportFail<
  E,
  S = unknown,
  Fx = unknown,
  Phase = unknown,
> extends VerifyReportBase<E, S, Fx, Phase> {
  ok: false;
  violation: Violation<E, S, Fx>;
}

export type VerifyReport<
  E,
  S = unknown,
  Fx = unknown,
  Phase = unknown,
> = VerifyReportOk<E, S, Fx, Phase> | VerifyReportFail<E, S, Fx, Phase>;

export interface FuzzOptions {
  iterations?: number;
  maxSteps?: number;
  rngSeed?: number;
}

export interface VerifyOptions<S = unknown> {
  maxStates?: number;
  maxDepth?: number;
  fuzz?: boolean | FuzzOptions;
  seeds?: readonly S[];
}

export interface StepOutcome<S, Fx = unknown> {
  state: S;
  effects: Fx[];
}

export interface PreviewOutcome<S, Fx = unknown, E = unknown> {
  event: E;
  next: S;
  effects: Fx[];
  revision: number;
}

export interface RunnerOptions<S = unknown> {
  init?: S;
  historyLimit?: number;
  checkRules?: boolean;
}

export interface PhaseGraphEdge<Phase = unknown> {
  from: Phase;
  to: Phase;
  events: string[];
}

export interface PhaseGraph<Phase = unknown> {
  initial: Phase;
  phases: Phase[];
  terminals: Phase[];
  edges: PhaseGraphEdge<Phase>[];
  toMermaid(): string;
  toDot(): string;
  toLatex(): string;
}

export interface MachineRunner<S, E, Fx = unknown, Phase = unknown> {
  readonly state: S;
  readonly phase: Phase;
  readonly trace: E[];
  step(event: E): StepOutcome<S, Fx>;
  preview(event: E): PreviewOutcome<S, Fx, E>;
  commit(preview: PreviewOutcome<S, Fx, E>): void;
  rollback(prevState: S): void;
  validate(state: S): void;
}

interface ModelOptionsBase<S, E, Ctx, Phase> {
  init: S;
  events?: ((state: NoInfer<S>) => readonly E[]) | readonly E[];
  phases?: readonly Phase[];
  terminal?: (state: NoInfer<S>) => boolean;
  ctx?: Ctx;
  stateKey?: (state: NoInfer<S>) => unknown;
}

export type ModelOptions<
  S,
  E,
  Fx = unknown,
  Ctx = undefined,
  Phase = unknown,
> =
  | (ModelOptionsBase<S, E, Ctx, Phase> & {
      transition: TransitionFn<S, E, Fx, Ctx>;
      transitions?: never;
      phase?: (state: NoInfer<S>) => Phase;
    })
  | (ModelOptionsBase<S, E, Ctx, Phase> & {
      transitions: PhaseTransitions<S, E, Fx, Ctx, Phase>;
      transition?: never;
      phase: (state: NoInfer<S>) => Phase;
    });

export interface ActorOptions {
  maxEffectSteps?: number;
}

export type ActorConstructorOptions<
  S,
  E,
  Fx = unknown,
  Ctx = undefined,
  Phase = unknown,
> =
  | (ActorOptions & {
      transition: TransitionFn<S, E, Fx, Ctx>;
      transitions?: never;
      phase?: (state: NoInfer<S>) => Phase;
      terminal?: (state: NoInfer<S>) => boolean;
      ctx?: Ctx;
    })
  | (ActorOptions & {
      transitions: PhaseTransitions<S, E, Fx, Ctx, Phase>;
      transition?: never;
      phase: (state: NoInfer<S>) => Phase;
      terminal?: (state: NoInfer<S>) => boolean;
      ctx?: Ctx;
    });

export interface Driver<S, E, Fx = unknown> {
  nextEvent(
    state: S
  ): PromiseLike<E | null | undefined | void> | E | null | undefined | void;
  handle(
    effect: Fx
  ):
    | PromiseLike<E | readonly E[] | void | null | undefined>
    | E
    | readonly E[]
    | void
    | null
    | undefined;
}

export class Actor<
  S,
  E,
  Fx = unknown,
  Ctx = undefined,
  Phase = unknown,
> implements PromiseLike<S>
{
  constructor(
    initialState: S,
    driver: Driver<S, E, Fx>,
    options: ActorConstructorOptions<S, E, Fx, Ctx, Phase>
  );
  readonly state: S;
  readonly phase: Phase | undefined;
  readonly isTerminal: boolean;
  readonly ctx: Ctx | undefined;
  readonly driver: Driver<S, E, Fx>;
  run(): Promise<S>;
  then<TResult1 = S, TResult2 = never>(
    onfulfilled?: ((value: S) => TResult1 | PromiseLike<TResult1>) | null,
    onrejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null
  ): Promise<TResult1 | TResult2>;
}

export class Model<
  S,
  E,
  Fx = unknown,
  Ctx = undefined,
  Phase = unknown,
> {
  constructor(options: ModelOptions<S, E, Fx, Ctx, Phase>);

  // Layer 0 primitives
  invariant(name: string, fn: InvariantFn<S>): this;
  pre(name: string, fn: PreConditionFn<S, E>): this;
  post(name: string, fn: PostConditionFn<S, E, Fx>): this;
  canAlwaysReach(name: string, pred: (state: S) => boolean): this;
  countTransitions(
    name: string,
    pred: (prevState: S, event: E, nextState: S, effects: Fx[]) => boolean
  ): this;
  trackMax(name: string, value: (state: S) => number): this;
  lint(name: string, fn: LintFn<E, S, Fx, Phase>): this;

  // Layer 1 derived helpers
  never(name: string, pred: (state: S) => boolean): this;
  inPhase<P extends Phase>(
    phase: P,
    name: string,
    pred: InvariantFn<NarrowStateForPhase<S, P>>
  ): this;
  onEnter<P extends Phase>(
    phase: P,
    name: string,
    pred: PostConditionFn<S, E, Fx, NarrowStateForPhase<S, P>>
  ): this;
  onExit<P extends Phase>(
    phase: P,
    name: string,
    pred: PostConditionFn<NarrowStateForPhase<S, P>, E, Fx, S>
  ): this;
  onTransition<From extends Phase, To extends Phase>(
    fromPhase: From,
    toPhase: To,
    name: string,
    pred: PostConditionFn<
      NarrowStateForPhase<S, From>,
      E,
      Fx,
      NarrowStateForPhase<S, To>
    >
  ): this;
  forbidPhase(phase: Phase): this;
  forbidTransition(fromPhase: Phase, toPhase: Phase): this;
  noEffectsIn(phase: Phase): this;
  forbidEffectIn(
    phase: Phase,
    name: string,
    isEffect: (effect: Fx) => boolean
  ): this;
  effectRequires(
    name: string,
    isEffect: (effect: Fx) => boolean,
    allowedWhen: (prevState: S, event: E, nextState: S) => RuleResult
  ): this;
  allowPhaseTransitions(
    allowed:
      | ReadonlyArray<readonly [Phase, Phase]>
      | ((from: Phase, to: Phase) => boolean)
  ): this;
  allowPhaseTransitions(
    name: string,
    allow: (from: Phase, to: Phase) => boolean
  ): this;
  canAlwaysReachTerminal(): this;
  terminalImmutable(): this;
  requirePhases(phases: readonly Phase[]): this;
  warnVacuousRules(): this;
  warnHighBranching(maxBranching: number): this;
  warnDeadEvents(events?: readonly E[]): this;
  warnDeadEnds(): this;

  // Verification & runtime
  verify(
    maxStatesOrOptions?: number | VerifyOptions<S>
  ): VerifyReport<E, S, Fx, Phase>;
  graph(maxStates?: number): PhaseGraph<Phase>;
  replay(trace: Iterable<E>): StepOutcome<S, Fx>;
  runner(options?: RunnerOptions<S>): MachineRunner<S, E, Fx, Phase>;
  actor(
    driver: Driver<S, E, Fx>,
    options?: ActorOptions
  ): Actor<S, E, Fx, Ctx, Phase>;
}

interface CheckLockOrderOptionsBase<S, E, Resource, Ctx> {
  init: S;
  events: (state: NoInfer<S>) => readonly E[];
  terminal?: (state: NoInfer<S>) => boolean;
  ctx?: Ctx;
  stateKey?: (state: NoInfer<S>) => unknown;
  held: (state: NoInfer<S>, event: NoInfer<E>) => readonly Resource[];
  requested: (state: NoInfer<S>, event: NoInfer<E>) => readonly Resource[];
  maxStates?: number;
}

export type CheckLockOrderOptions<
  S,
  E,
  Fx = unknown,
  Resource = string,
  Ctx = undefined,
  Phase = unknown,
> =
  | (CheckLockOrderOptionsBase<S, E, Resource, Ctx> & {
      transition: TransitionFn<S, E, Fx, Ctx>;
      transitions?: never;
      phase?: (state: NoInfer<S>) => Phase;
    })
  | (CheckLockOrderOptionsBase<S, E, Resource, Ctx> & {
      transitions: PhaseTransitions<S, E, Fx, Ctx, Phase>;
      transition?: never;
      phase: (state: NoInfer<S>) => Phase;
    });

export type LockOrderResult<Resource> =
  | {
      ok: true;
      edges: [Resource, Resource][];
      statesExplored: number;
      isExhaustive: boolean;
    }
  | {
      ok: false;
      cycle: Resource[];
      statesExplored: number;
      isExhaustive: boolean;
    };

export function checkLockOrder<
  S,
  E,
  Fx = unknown,
  Resource = string,
  Ctx = undefined,
  Phase = unknown,
>(
  options: CheckLockOrderOptions<S, E, Fx, Resource, Ctx, Phase>
): LockOrderResult<Resource>;
