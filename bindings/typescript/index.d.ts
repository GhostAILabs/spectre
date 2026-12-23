/**
 * Return value for invariant / pre-condition / post-condition / lint callbacks:
 * - `true`: rule passed
 * - `false`: rule violated (uses default message)
 * - `string`: rule violated with the returned message
 */
export type RuleResult = boolean | string;

type IsUnion<T, U = T> = T extends unknown
  ? [U] extends [T]
    ? false
    : true
  : never;

type MembersMatchingPhase<S, P, K extends keyof S> = S extends unknown
  ? [Extract<S[K], P>] extends [never]
    ? never
    : S
  : never;

/**
 * Soundly narrows a discriminated-union state `S` to the member(s) whose
 * `S[PhaseKey]` property overlaps phase `P`.
 *
 * Only narrows when `PhaseKey` is a single literal property key of `S` bound
 * via `phase: "phase"` (or similar), keeping any union member whose property
 * type overlaps `P` (including broader unions or optional fields) and falling
 * back to `S` for union keys or custom `phase` functions.
 */
export type NarrowState<S, P, PhaseKey = never> = [PhaseKey] extends [never]
  ? S
  : IsUnion<PhaseKey> extends true
    ? S
    : [PhaseKey] extends [keyof S]
      ? [MembersMatchingPhase<S, P, PhaseKey>] extends [never]
        ? S
        : MembersMatchingPhase<S, P, PhaseKey>
      : S;

type ResolvedPhase<S, Phase, PhaseKey> = [PhaseKey] extends [never]
  ? Phase
  : [PhaseKey] extends [keyof S]
    ? S[PhaseKey]
    : Phase;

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
  PhaseKey = never,
> = [Phase] extends [string | number]
  ? {
      [P in Phase]?: TransitionFn<
        NoInfer<NarrowState<S, P, PhaseKey>>,
        E,
        Fx,
        Ctx,
        NoInfer<S>
      >;
    }
  : Partial<Record<string, TransitionFn<NoInfer<S>, E, Fx, Ctx, NoInfer<S>>>>;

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

/**
 * Failed verification report. Note that `violation` may be `undefined` when
 * verification failed due to empty exploration (e.g. `verify(0)`).
 */
export interface VerifyReportFail<
  E,
  S = unknown,
  Fx = unknown,
  Phase = unknown,
> extends VerifyReportBase<E, S, Fx, Phase> {
  ok: false;
  violation?: Violation<E, S, Fx>;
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

type ContextOptions<C> = undefined extends C ? { ctx?: C } : { ctx: C };

interface ModelOptionsBase<S, E, Phase> {
  init: S;
  events?: ((state: NoInfer<S>) => readonly E[]) | readonly E[];
  phases?: readonly Phase[];
  terminal?: (state: NoInfer<S>) => boolean;
  stateKey?: (state: NoInfer<S>) => unknown;
}

type PhaseSelector<S, Phase, PhaseKey> = [PhaseKey] extends [never]
  ? (state: NoInfer<S>) => Phase
  : [PhaseKey] extends [keyof S]
    ? PhaseKey & keyof S & string
    : (PhaseKey & keyof S & string) | ((state: NoInfer<S>) => Phase);

export type ModelOptions<
  S,
  E,
  Fx = unknown,
  Ctx = undefined,
  Phase = unknown,
  PhaseKey = never,
> =
  | (ModelOptionsBase<S, E, ResolvedPhase<S, Phase, PhaseKey>> &
      ContextOptions<Ctx> & {
        transition: TransitionFn<S, E, Fx, Ctx>;
        transitions?: never;
        phase?: PhaseSelector<S, Phase, PhaseKey>;
      })
  | (ModelOptionsBase<S, E, ResolvedPhase<S, Phase, PhaseKey>> &
      ContextOptions<Ctx> & {
        transitions: PhaseTransitions<
          S,
          E,
          Fx,
          Ctx,
          ResolvedPhase<S, Phase, PhaseKey>,
          PhaseKey
        >;
        transition?: never;
        phase: PhaseSelector<S, Phase, PhaseKey>;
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
  PhaseKey = never,
> =
  | (ActorOptions &
      ContextOptions<Ctx> & {
        transition: TransitionFn<S, E, Fx, Ctx>;
        transitions?: never;
        phase?: PhaseSelector<S, Phase, PhaseKey>;
        terminal?: (state: NoInfer<S>) => boolean;
      })
  | (ActorOptions &
      ContextOptions<Ctx> & {
        transitions: PhaseTransitions<
          S,
          E,
          Fx,
          Ctx,
          ResolvedPhase<S, Phase, PhaseKey>,
          PhaseKey
        >;
        transition?: never;
        phase: PhaseSelector<S, Phase, PhaseKey>;
        terminal?: (state: NoInfer<S>) => boolean;
      });

export interface Driver<S, E, Fx = unknown> {
  nextEvent(
    state: S
  ): PromiseLike<E | null | undefined | void> | E | null | undefined | void;
  onCommit?(nextState: S, effects: readonly Fx[]): PromiseLike<void> | void;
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
  PhaseKey = never,
> implements PromiseLike<S>
{
  constructor(
    initialState: S,
    driver: Driver<S, E, Fx>,
    options: ActorConstructorOptions<S, E, Fx, Ctx, Phase, PhaseKey>
  );
  readonly state: S;
  readonly phase: ResolvedPhase<S, Phase, PhaseKey> | undefined;
  readonly isTerminal: boolean;
  readonly ctx: Ctx | undefined;
  readonly driver: Driver<S, E, Fx>;
  readonly pendingEffects: Fx[];
  readonly pendingEvents: E[];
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
  PhaseKey = never,
> {
  constructor(options: ModelOptions<S, E, Fx, Ctx, Phase, PhaseKey>);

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
  lint(name: string, fn: LintFn<E, S, Fx, ResolvedPhase<S, Phase, PhaseKey>>): this;

  // Layer 1 derived helpers
  never(name: string, pred: (state: S) => boolean): this;
  inPhase<P extends ResolvedPhase<S, Phase, PhaseKey>>(
    phase: P,
    name: string,
    pred: InvariantFn<NarrowState<S, P, PhaseKey>>
  ): this;
  onEnter<P extends ResolvedPhase<S, Phase, PhaseKey>>(
    phase: P,
    name: string,
    pred: PostConditionFn<S, E, Fx, NarrowState<S, P, PhaseKey>>
  ): this;
  onExit<P extends ResolvedPhase<S, Phase, PhaseKey>>(
    phase: P,
    name: string,
    pred: PostConditionFn<NarrowState<S, P, PhaseKey>, E, Fx, S>
  ): this;
  onTransition<
    From extends ResolvedPhase<S, Phase, PhaseKey>,
    To extends ResolvedPhase<S, Phase, PhaseKey>,
  >(
    fromPhase: From,
    toPhase: To,
    name: string,
    pred: PostConditionFn<
      NarrowState<S, From, PhaseKey>,
      E,
      Fx,
      NarrowState<S, To, PhaseKey>
    >
  ): this;
  forbidPhase(phase: ResolvedPhase<S, Phase, PhaseKey>): this;
  forbidTransition(
    fromPhase: ResolvedPhase<S, Phase, PhaseKey>,
    toPhase: ResolvedPhase<S, Phase, PhaseKey>
  ): this;
  noEffectsIn(phase: ResolvedPhase<S, Phase, PhaseKey>): this;
  forbidEffectIn(
    phase: ResolvedPhase<S, Phase, PhaseKey>,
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
      | ReadonlyArray<
          readonly [
            ResolvedPhase<S, Phase, PhaseKey>,
            ResolvedPhase<S, Phase, PhaseKey>,
          ]
        >
      | ((
          from: ResolvedPhase<S, Phase, PhaseKey>,
          to: ResolvedPhase<S, Phase, PhaseKey>
        ) => boolean)
  ): this;
  allowPhaseTransitions(
    name: string,
    allow: (
      from: ResolvedPhase<S, Phase, PhaseKey>,
      to: ResolvedPhase<S, Phase, PhaseKey>
    ) => boolean
  ): this;
  canAlwaysReachTerminal(): this;
  terminalImmutable(): this;
  requirePhases(phases: readonly ResolvedPhase<S, Phase, PhaseKey>[]): this;
  warnVacuousRules(): this;
  warnHighBranching(maxBranching: number): this;
  warnDeadEvents(events?: readonly E[]): this;
  warnDeadEnds(): this;

  // Verification & runtime
  verify(
    maxStatesOrOptions?: number | VerifyOptions<S>
  ): VerifyReport<E, S, Fx, ResolvedPhase<S, Phase, PhaseKey>>;
  graph(maxStates?: number): PhaseGraph<ResolvedPhase<S, Phase, PhaseKey>>;
  replay(trace: Iterable<E>): StepOutcome<S, Fx>;
  runner(
    options?: RunnerOptions<S>
  ): MachineRunner<S, E, Fx, ResolvedPhase<S, Phase, PhaseKey>>;
  actor(
    driver: Driver<S, E, Fx>,
    options?: ActorOptions
  ): Actor<S, E, Fx, Ctx, ResolvedPhase<S, Phase, PhaseKey>>;
}

interface CheckLockOrderOptionsBase<S, E, Resource> {
  init: S;
  events: (state: NoInfer<S>) => readonly E[];
  terminal?: (state: NoInfer<S>) => boolean;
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
  PhaseKey = never,
> =
  | (CheckLockOrderOptionsBase<S, E, Resource> &
      ContextOptions<Ctx> & {
        transition: TransitionFn<S, E, Fx, Ctx>;
        transitions?: never;
        phase?: PhaseSelector<S, Phase, PhaseKey>;
      })
  | (CheckLockOrderOptionsBase<S, E, Resource> &
      ContextOptions<Ctx> & {
        transitions: PhaseTransitions<
          S,
          E,
          Fx,
          Ctx,
          ResolvedPhase<S, Phase, PhaseKey>,
          PhaseKey
        >;
        transition?: never;
        phase: PhaseSelector<S, Phase, PhaseKey>;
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
  PhaseKey = never,
>(
  options: CheckLockOrderOptions<S, E, Fx, Resource, Ctx, Phase, PhaseKey>
): LockOrderResult<Resource>;
