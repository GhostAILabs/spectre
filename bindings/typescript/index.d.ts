/**
 * Return value for invariant / pre-condition / post-condition / lint callbacks:
 * - `true`: rule passed
 * - `false`: rule violated (uses default message)
 * - `string`: rule violated with the returned message
 */
export type RuleResult = boolean | string;

export type TransitionFn<S, E, Fx = unknown, Ctx = undefined> = (
  state: S,
  event: E,
  ctx: Ctx
) => [S, Fx[]] | null;

export type PhaseTransitions<
  S,
  E,
  Fx = unknown,
  Ctx = undefined,
  Phase = unknown,
> = Partial<
  Record<
    Phase extends string | number ? Phase : string,
    TransitionFn<S, E, Fx, Ctx>
  >
>;

export type InvariantFn<S> = (state: S) => RuleResult;

export type PreConditionFn<S, E> = (state: S, event: E) => RuleResult;

export type PostConditionFn<S, E, Fx> = (
  prevState: S,
  event: E,
  nextState: S,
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

export type LintFn<
  E = unknown,
  S = unknown,
  Fx = unknown,
  Phase = unknown,
> = (report: VerifyReport<E, S, Fx, Phase>) => RuleResult;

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

export interface VerifyReport<
  E,
  S = unknown,
  Fx = unknown,
  Phase = unknown,
> {
  ok: boolean;
  statesExplored: number;
  transitionsExplored: number;
  phasesReached: number;
  exhaustive: boolean;
  violation?: Violation<E, S, Fx>;
  lints: LintWarning[];
  reachedPhases: Phase[];
  deadEndStates: number;
  maxBranching: number;
  counters: Record<string, number>;
  maxima: Record<string, number>;
  hasLints: boolean;
  assertOk(options?: AssertOkOptions): VerifyReport<E, S, Fx, Phase>;
  formatPretty(): string;
  formatCompact(): string;
  formatJson(): string;
  missingPhases(expected: readonly Phase[]): Phase[];
}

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

export interface ModelOptions<
  S,
  E,
  Fx = unknown,
  Ctx = undefined,
  Phase = unknown,
> {
  init: S;
  transition?: TransitionFn<S, E, Fx, Ctx>;
  transitions?: PhaseTransitions<S, E, Fx, Ctx, Phase>;
  events?: ((state: S) => E[]) | readonly E[];
  phase?: (state: S) => Phase;
  phases?: readonly Phase[];
  terminal?: (state: S) => boolean;
  ctx?: Ctx;
  stateKey?: (state: S) => unknown;
}

export interface ActorOptions {
  maxEffectSteps?: number;
}

export interface Driver<S, E, Fx = unknown> {
  nextEvent(
    state: S
  ): Promise<E | null | undefined | void> | E | null | undefined | void;
  handle(
    effect: Fx
  ):
    | Promise<E | E[] | void | null | undefined>
    | E
    | E[]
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
  inPhase(phase: Phase, name: string, pred: InvariantFn<S>): this;
  onEnter(phase: Phase, name: string, pred: PostConditionFn<S, E, Fx>): this;
  onExit(phase: Phase, name: string, pred: PostConditionFn<S, E, Fx>): this;
  onTransition(
    fromPhase: Phase,
    toPhase: Phase,
    name: string,
    pred: PostConditionFn<S, E, Fx>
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

export interface CheckLockOrderOptions<
  S,
  E,
  Fx = unknown,
  Resource = string,
> {
  init: S;
  transition?: TransitionFn<S, E, Fx>;
  transitions?: PhaseTransitions<S, E, Fx>;
  events: (state: S) => E[];
  phase?: (state: S) => unknown;
  terminal?: (state: S) => boolean;
  held: (state: S, event: E) => Resource[];
  requested: (state: S, event: E) => Resource[];
  maxStates?: number;
}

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

export function checkLockOrder<S, E, Fx = unknown, Resource = string>(
  options: CheckLockOrderOptions<S, E, Fx, Resource>
): LockOrderResult<Resource>;
