/**
 * Return value for invariant / pre-condition / post-condition callbacks:
 * - `true`, `null`, or `undefined`: rule passed
 * - `false`: rule violated (uses default message)
 * - `string`: rule violated with the returned message
 */
export type RuleResult = boolean | string | null | undefined | void;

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

export type ViolationKind = "Invariant" | "PreCondition" | "PostCondition";

export interface Violation<Event> {
  kind: ViolationKind;
  rule: string;
  message: string;
  trace: Event[];
  seedIndex: number;
}

export interface VerifyReport<Event> {
  ok: boolean;
  statesExplored: number;
  transitionsExplored: number;
  phasesReached: number;
  exhaustive: boolean;
  violation?: Violation<Event>;
}

export interface FuzzOptions {
  iterations?: number;
  maxSteps?: number;
  rngSeed?: number;
}

export interface VerifyOptions<State, Event, Effect = unknown> {
  init?: State;
  seeds?: State[];
  transition: (state: State, event: Event) => [State, Effect[]];
  events: (state: State) => Event[];
  phase: (state: State) => unknown;
  invariants?: RuleCollection<InvariantFn<State>>;
  pre?: RuleCollection<PreConditionFn<State, Event>>;
  post?: RuleCollection<PostConditionFn<State, Event, Effect>>;
  isTerminal?: (state: State) => boolean;
  maxStates?: number;
  maxDepth?: number;
  fuzz?: boolean | FuzzOptions;
}

export interface CheckLockOrderOptions<
  State,
  Event,
  Effect = unknown,
  Resource = string,
> {
  init: State;
  transition: (state: State, event: Event) => [State, Effect[]];
  events: (state: State) => Event[];
  phase?: (state: State) => unknown;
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

export function verify<State, Event, Effect = unknown>(
  options: VerifyOptions<State, Event, Effect>
): VerifyReport<Event>;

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

export function formatReport<Event>(report: VerifyReport<Event>): string;

export function assertVerified<Event>(
  report: VerifyReport<Event>,
  options?: AssertVerifiedOptions
): VerifyReport<Event>;

export interface StepOutcome<State, Effect = unknown> {
  state: State;
  effects: Effect[];
}

export interface MachineSpec<State, Event, Effect = unknown> {
  transition: (state: State, event: Event) => [State, Effect[]];
  events: ((state: State) => Event[]) | readonly Event[];
  phase: (state: State) => unknown;
  invariants?: RuleCollection<InvariantFn<State>>;
  pre?: RuleCollection<PreConditionFn<State, Event>>;
  post?: RuleCollection<PostConditionFn<State, Event, Effect>>;
  isTerminal?: (state: State) => boolean;
}

export interface ModelVerifyOptions<State> {
  seeds?: State[];
  maxStates?: number;
  maxDepth?: number;
  fuzz?: boolean | FuzzOptions;
}

export interface MachineRunner<State, Event, Effect = unknown> {
  readonly state: State;
  readonly phase: unknown;
  readonly trace: Event[];
  step(event: Event): StepOutcome<State, Effect>;
}

export interface MachineModel<State, Event, Effect = unknown> {
  verify(
    init: State,
    options?: ModelVerifyOptions<State>
  ): VerifyReport<Event>;
  replay(init: State, trace: Iterable<Event>): StepOutcome<State, Effect>;
  runner(init: State): MachineRunner<State, Event, Effect>;
}

export function defineMachine<State, Event, Effect = unknown>(
  spec: MachineSpec<State, Event, Effect>
): MachineModel<State, Event, Effect>;
