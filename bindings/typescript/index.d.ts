/**
 * Return value for invariant / pre-condition / post-condition callbacks:
 * - `true`: rule passed
 * - `false`: rule violated (uses default message)
 * - `string`: rule violated with the returned message
 */
export type RuleResult = boolean | string;

export type TransitionFn<State, Event, Effect = unknown> = (
  state: State,
  event: Event
) => [State, Effect[]];

export type PhaseTransitions<
  State,
  Event,
  Effect = unknown,
  Phase = unknown,
> = Partial<
  Record<
    Phase extends string | number ? Phase : string,
    TransitionFn<State, Event, Effect>
  >
>;

export type InvariantFn<State> = (state: State) => RuleResult;

export type PreConditionFn<State, Event> = (
  state: State,
  event: Event
) => RuleResult;

export type PostConditionFn<State, Event, Effect> = (
  prevState: State,
  event: Event,
  nextState: State,
  effects: Effect[]
) => RuleResult;

export interface NamedRule<Fn> {
  name: string;
  check: Fn;
}

export type RuleCollection<Fn> = Record<string, Fn> | Array<NamedRule<Fn>>;

export interface PhaseRule<Phase, Fn> {
  phase: Phase;
  name: string;
  check: Fn;
}

export interface TransitionRule<Phase, Fn> {
  from: Phase;
  to: Phase;
  name: string;
  check: Fn;
}

export type ViolationKind =
  | "Invariant"
  | "PreCondition"
  | "PostCondition"
  | "Liveness";

export interface TraceStep<State = unknown, Event = unknown, Effect = unknown> {
  step: number;
  event: Event;
  prevState: State;
  nextState: State;
  effects: Effect[];
}

export interface LintWarning {
  rule: string;
  message: string;
}

export type LintFn<
  Event = unknown,
  State = unknown,
  Effect = unknown,
  Phase = unknown,
> = (report: VerifyReport<Event, State, Effect, Phase>) => RuleResult;

export interface Violation<
  Event,
  State = unknown,
  Effect = unknown,
> {
  kind: ViolationKind;
  rule: string;
  message: string;
  trace: Event[];
  seedIndex: number;
  steps: TraceStep<State, Event, Effect>[];
  shrunkFrom?: number;
  fuzzRepro?: [number, number, number];
}

export interface VerifyReport<
  Event,
  State = unknown,
  Effect = unknown,
  Phase = unknown,
> {
  ok: boolean;
  statesExplored: number;
  transitionsExplored: number;
  phasesReached: number;
  exhaustive: boolean;
  violation?: Violation<Event, State, Effect>;
  lints: LintWarning[];
  reachedPhases: Phase[];
  deadEndStates: number;
  maxBranching: number;
  counters: Record<string, number>;
  maxima: Record<string, number>;
  hasLints: boolean;
  pretty: string;
  compact: string;
  json: string;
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

export interface VerifyOptions<
  State,
  Event,
  Effect = unknown,
  Phase = unknown,
> {
  init?: State;
  seeds?: State[];
  transition?: TransitionFn<State, Event, Effect>;
  transitions?: PhaseTransitions<State, Event, Effect, Phase>;
  events: (state: State) => Event[];
  phase: (state: State) => Phase;
  invariants?: RuleCollection<InvariantFn<State>>;
  pre?: RuleCollection<PreConditionFn<State, Event>>;
  post?: RuleCollection<PostConditionFn<State, Event, Effect>>;
  inPhase?: Array<PhaseRule<Phase, InvariantFn<State>>>;
  onEnter?: Array<PhaseRule<Phase, PostConditionFn<State, Event, Effect>>>;
  onExit?: Array<PhaseRule<Phase, PostConditionFn<State, Event, Effect>>>;
  onTransition?: Array<
    TransitionRule<Phase, PostConditionFn<State, Event, Effect>>
  >;
  canAlwaysReachTerminal?: boolean;
  canAlwaysReach?: RuleCollection<(state: State) => boolean>;
  countTransitions?: RuleCollection<
    (prevState: State, event: Event, nextState: State, effects: Effect[]) => boolean
  >;
  trackMax?: RuleCollection<(state: State) => number>;
  isTerminal?: (state: State) => boolean;
  maxStates?: number;
  maxDepth?: number;
  fuzz?: boolean | FuzzOptions;
  requirePhases?: readonly Phase[];
  warnDeadEnds?: boolean;
  warnVacuousRules?: boolean;
  warnHighBranching?: number;
  warnDeadEvents?: boolean;
  lints?: RuleCollection<LintFn<Event, State, Effect, Phase>>;
  stateKey?: (state: State) => unknown;
  ignore?: readonly string[];
}

export interface CheckLockOrderOptions<
  State,
  Event,
  Effect = unknown,
  Resource = string,
> {
  init: State;
  transition?: TransitionFn<State, Event, Effect>;
  transitions?: PhaseTransitions<State, Event, Effect>;
  events: (state: State) => Event[];
  phase?: (state: State) => unknown;
  isTerminal?: (state: State) => boolean;
  held: (state: State, event: Event) => Resource[];
  requested: (state: State, event: Event) => Resource[];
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

export function verify<State, Event, Effect = unknown, Phase = unknown>(
  options: VerifyOptions<State, Event, Effect, Phase>
): VerifyReport<Event, State, Effect, Phase>;

export function checkLockOrder<
  State,
  Event,
  Effect = unknown,
  Resource = string,
>(
  options: CheckLockOrderOptions<State, Event, Effect, Resource>
): LockOrderResult<Resource>;

export function canonicalize(value: unknown): string;

export interface AssertVerifiedOptions {
  exhaustive?: boolean;
}

export function formatReport<
  Event,
  State = unknown,
  Effect = unknown,
  Phase = unknown,
>(report: VerifyReport<Event, State, Effect, Phase>): string;

export function assertVerified<
  Event,
  State = unknown,
  Effect = unknown,
  Phase = unknown,
>(
  report: VerifyReport<Event, State, Effect, Phase>,
  options?: AssertVerifiedOptions
): VerifyReport<Event, State, Effect, Phase>;

export interface StepOutcome<State, Effect = unknown> {
  state: State;
  effects: Effect[];
}

export interface MachineSpec<
  State,
  Event,
  Effect = unknown,
  Phase = unknown,
> {
  transition?: TransitionFn<State, Event, Effect>;
  transitions?: PhaseTransitions<State, Event, Effect, Phase>;
  events: ((state: State) => Event[]) | readonly Event[];
  phase: (state: State) => Phase;
  phases?: readonly Phase[];
  invariants?: RuleCollection<InvariantFn<State>>;
  pre?: RuleCollection<PreConditionFn<State, Event>>;
  post?: RuleCollection<PostConditionFn<State, Event, Effect>>;
  inPhase?: Array<PhaseRule<Phase, InvariantFn<State>>>;
  onEnter?: Array<PhaseRule<Phase, PostConditionFn<State, Event, Effect>>>;
  onExit?: Array<PhaseRule<Phase, PostConditionFn<State, Event, Effect>>>;
  onTransition?: Array<
    TransitionRule<Phase, PostConditionFn<State, Event, Effect>>
  >;
  terminalImmutable?: boolean;
  canAlwaysReachTerminal?: boolean;
  canAlwaysReach?: RuleCollection<(state: State) => boolean>;
  countTransitions?: RuleCollection<
    (prevState: State, event: Event, nextState: State, effects: Effect[]) => boolean
  >;
  trackMax?: RuleCollection<(state: State) => number>;
  isTerminal?: (state: State) => boolean;
  requirePhases?: readonly Phase[];
  warnDeadEnds?: boolean;
  warnVacuousRules?: boolean;
  warnHighBranching?: number;
  warnDeadEvents?: boolean;
  lints?: RuleCollection<LintFn<Event, State, Effect, Phase>>;
  stateKey?: (state: State) => unknown;
  ignore?: readonly string[];
}

export interface ModelVerifyOptions<
  State,
  Event = unknown,
  Effect = unknown,
  Phase = unknown,
> {
  seeds?: State[];
  maxStates?: number;
  maxDepth?: number;
  fuzz?: boolean | FuzzOptions;
  requirePhases?: readonly Phase[];
  warnDeadEnds?: boolean;
  warnVacuousRules?: boolean;
  warnHighBranching?: number;
  warnDeadEvents?: boolean;
  canAlwaysReachTerminal?: boolean;
  lints?: RuleCollection<LintFn<Event, State, Effect, Phase>>;
  stateKey?: (state: State) => unknown;
  ignore?: readonly string[];
}

export interface MachineRunner<
  State,
  Event,
  Effect = unknown,
  Phase = unknown,
> {
  readonly state: State;
  readonly phase: Phase;
  readonly trace: Event[];
  step(event: Event): StepOutcome<State, Effect>;
}

export interface MachineModel<
  State,
  Event,
  Effect = unknown,
  Phase = unknown,
> {
  inPhase(
    phase: Phase,
    name: string,
    check: InvariantFn<State>
  ): MachineModel<State, Event, Effect, Phase>;
  onEnter(
    phase: Phase,
    name: string,
    check: PostConditionFn<State, Event, Effect>
  ): MachineModel<State, Event, Effect, Phase>;
  onExit(
    phase: Phase,
    name: string,
    check: PostConditionFn<State, Event, Effect>
  ): MachineModel<State, Event, Effect, Phase>;
  onTransition(
    from: Phase,
    to: Phase,
    name: string,
    check: PostConditionFn<State, Event, Effect>
  ): MachineModel<State, Event, Effect, Phase>;
  never(
    name: string,
    pred: (state: State) => boolean
  ): MachineModel<State, Event, Effect, Phase>;
  forbidPhase(phase: Phase): MachineModel<State, Event, Effect, Phase>;
  forbidTransition(
    fromPhase: Phase,
    toPhase: Phase
  ): MachineModel<State, Event, Effect, Phase>;
  noEffectsIn(phase: Phase): MachineModel<State, Event, Effect, Phase>;
  forbidEffectIn(
    phase: Phase,
    name: string,
    pred: (effect: Effect) => boolean
  ): MachineModel<State, Event, Effect, Phase>;
  effectRequires(
    name: string,
    isEffect: (effect: Effect) => boolean,
    allowedWhen: (prevState: State, event: Event, nextState: State) => RuleResult
  ): MachineModel<State, Event, Effect, Phase>;
  terminalImmutable(): MachineModel<State, Event, Effect, Phase>;
  requirePhases(
    phases: readonly Phase[]
  ): MachineModel<State, Event, Effect, Phase>;
  canAlwaysReachTerminal(): MachineModel<State, Event, Effect, Phase>;
  canAlwaysReach(
    name: string,
    pred: (state: State) => boolean
  ): MachineModel<State, Event, Effect, Phase>;
  countTransitions(
    name: string,
    pred: (
      prevState: State,
      event: Event,
      nextState: State,
      effects: Effect[]
    ) => boolean
  ): MachineModel<State, Event, Effect, Phase>;
  trackMax(
    name: string,
    metric: (state: State) => number
  ): MachineModel<State, Event, Effect, Phase>;
  warnVacuousRules(): MachineModel<State, Event, Effect, Phase>;
  warnHighBranching(limit: number): MachineModel<State, Event, Effect, Phase>;
  warnDeadEvents(): MachineModel<State, Event, Effect, Phase>;
  check(
    init: State,
    maxStates?: number,
    options?: Omit<ModelVerifyOptions<State, Event, Effect, Phase>, "maxStates" | "fuzz">
  ): VerifyReport<Event, State, Effect, Phase>;
  verify(
    init: State,
    options?: ModelVerifyOptions<State, Event, Effect, Phase>
  ): VerifyReport<Event, State, Effect, Phase>;
  replay(init: State, trace: Iterable<Event>): StepOutcome<State, Effect>;
  runner(init: State): MachineRunner<State, Event, Effect, Phase>;
  driver<Ctx = unknown>(
    init: State,
    options?: ModelDriverOptions<Ctx>
  ): AsyncDriver<State, Event, Effect, Phase, Ctx>;
  actor<Ctx = unknown>(
    init: State,
    driver: Driver<State, Event, Effect>,
    options?: ModelDriverOptions<Ctx>
  ): Actor<State, Event, Effect, Phase, Ctx>;
}

export interface ModelDriverOptions<Ctx = unknown> {
  ctx?: Ctx;
  maxEffectSteps?: number;
}

export type DriverTransitionFn<
  State,
  Event,
  Effect = unknown,
  Ctx = unknown,
> = (state: State, event: Event, ctx?: Ctx) => [State, Effect[]];

export type DriverPhaseTransitions<
  State,
  Event,
  Effect = unknown,
  Phase = unknown,
  Ctx = unknown,
> = Partial<
  Record<
    Phase extends string | number ? Phase : string,
    DriverTransitionFn<State, Event, Effect, Ctx>
  >
>;

export interface AsyncDriverOptions<
  State,
  Event,
  Effect = unknown,
  Phase = unknown,
  Ctx = unknown,
> {
  transition?: DriverTransitionFn<State, Event, Effect, Ctx>;
  transitions?: DriverPhaseTransitions<State, Event, Effect, Phase, Ctx>;
  phase?: (state: State) => Phase;
  isTerminal?: (state: State) => boolean;
  ctx?: Ctx;
  maxEffectSteps?: number;
}

export type AsyncEffectHandler<Effect, Event> = (
  effect: Effect
) =>
  | Promise<Event | Event[] | void | null | undefined>
  | Event
  | Event[]
  | void
  | null
  | undefined;

export type AsyncObserveFn<State, Event> = (
  state: State
) => Promise<Event | null | undefined | void> | Event | null | undefined | void;

export interface ReconcileOnceOutcome<State> {
  reconciled: boolean;
  state: State;
  transitions: number;
  effectsHandled: number;
}

export class AsyncDriver<
  State,
  Event,
  Effect = unknown,
  Phase = unknown,
  Ctx = unknown,
> {
  constructor(
    initialState: State,
    options: AsyncDriverOptions<State, Event, Effect, Phase, Ctx>
  );
  readonly state: State;
  readonly phase: Phase | undefined;
  readonly isTerminal: boolean;
  readonly ctx: Ctx | undefined;
  dispatch(
    event: Event,
    handleEffect?: AsyncEffectHandler<Effect, Event>
  ): Promise<State>;
  reconcileOnce(
    observe: AsyncObserveFn<State, Event>,
    handleEffect?: AsyncEffectHandler<Effect, Event>
  ): Promise<ReconcileOnceOutcome<State>>;
}

export interface Driver<State, Event, Effect = unknown> {
  nextEvent(
    state: State
  ): Promise<Event | null | undefined | void> | Event | null | undefined | void;
  handle(
    effect: Effect
  ):
    | Promise<Event | Event[] | void | null | undefined>
    | Event
    | Event[]
    | void
    | null
    | undefined;
}

export class Actor<
  State,
  Event,
  Effect = unknown,
  Phase = unknown,
  Ctx = unknown,
> implements PromiseLike<State>
{
  constructor(
    initialState: State,
    driver: Driver<State, Event, Effect>,
    options: AsyncDriverOptions<State, Event, Effect, Phase, Ctx>
  );
  readonly state: State;
  readonly phase: Phase | undefined;
  readonly isTerminal: boolean;
  readonly ctx: Ctx | undefined;
  readonly driver: Driver<State, Event, Effect>;
  run(): Promise<State>;
  then<TResult1 = State, TResult2 = never>(
    onfulfilled?: ((value: State) => TResult1 | PromiseLike<TResult1>) | null,
    onrejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null
  ): Promise<TResult1 | TResult2>;
}

export function createActor<
  State,
  Event,
  Effect = unknown,
  Phase = unknown,
  Ctx = unknown,
>(
  initialState: State,
  driver: Driver<State, Event, Effect>,
  options: AsyncDriverOptions<State, Event, Effect, Phase, Ctx>
): Actor<State, Event, Effect, Phase, Ctx>;

export function createDriver<
  State,
  Event,
  Effect = unknown,
  Phase = unknown,
  Ctx = unknown,
>(
  initialState: State,
  options: AsyncDriverOptions<State, Event, Effect, Phase, Ctx>
): AsyncDriver<State, Event, Effect, Phase, Ctx>;

export function defineMachine<
  State,
  Event,
  Effect = unknown,
  Phase = unknown,
>(
  spec: MachineSpec<State, Event, Effect, Phase>
): MachineModel<State, Event, Effect, Phase>;
