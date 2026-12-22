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
}

export interface VerifyReport<Event> {
  ok: boolean;
  statesExplored: number;
  transitionsExplored: number;
  phasesReached: number;
  exhaustive: boolean;
  violation?: Violation<Event>;
}

export interface VerifyBfsOptions<State, Event, Effect = unknown> {
  init: State;
  transition: (state: State, event: Event) => [State, Effect[]];
  events: (state: State) => Event[];
  phase: (state: State) => unknown;
  invariants?: RuleCollection<InvariantFn<State>>;
  pre?: RuleCollection<PreConditionFn<State, Event>>;
  post?: RuleCollection<PostConditionFn<State, Event, Effect>>;
  isTerminal?: (state: State) => boolean;
  maxStates?: number;
  maxDepth?: number;
}

export interface VerifyHybridOptions<State, Event, Effect = unknown>
  extends VerifyBfsOptions<State, Event, Effect> {
  seed?: number;
  iterations?: number;
  maxSteps?: number;
}

export interface CheckDeadlockFreeOptions<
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

export type DeadlockResult<Resource> =
  | { ok: true; edges: [Resource, Resource][] }
  | { ok: false; cycle: Resource[] };

export function verifyBfs<State, Event, Effect = unknown>(
  options: VerifyBfsOptions<State, Event, Effect>
): VerifyReport<Event>;

export function verifyHybrid<State, Event, Effect = unknown>(
  options: VerifyHybridOptions<State, Event, Effect>
): VerifyReport<Event>;

export function checkDeadlockFree<
  State,
  Event,
  Effect = unknown,
  Resource = string,
>(
  options: CheckDeadlockFreeOptions<State, Event, Effect, Resource>
): DeadlockResult<Resource>;

export function canonicalize(value: unknown): string;
