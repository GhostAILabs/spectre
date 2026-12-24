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

export type ViolationKind = "invariant" | "pre" | "post" | "liveness";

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
 * Snapshot passed to custom `Machine.lint()` callbacks after exploration finishes.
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
  assumptions: string[];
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
  accepted: boolean;
  state: S;
  effects: Fx[];
}

export interface ReplayOutcome<S, Fx = unknown> {
  state: S;
  effects: Fx[];
}

export interface PreviewOutcome<S, Fx = unknown, E = unknown> {
  accepted: boolean;
  event: E;
  next: S;
  effects: Fx[];
  revision: number;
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

type ContextOptions<C> = undefined extends C ? { ctx?: C } : { ctx: C };

interface MachineOptionsBase<S, E, Phase> {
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

export type MachineOptions<
  S,
  E,
  Fx = unknown,
  Ctx = undefined,
  Phase = unknown,
  PhaseKey = never,
> =
  | (MachineOptionsBase<S, E, ResolvedPhase<S, Phase, PhaseKey>> &
      ContextOptions<Ctx> & {
        transition: TransitionFn<S, E, Fx, Ctx>;
        transitions?: never;
        phase?: PhaseSelector<S, Phase, PhaseKey>;
      })
  | (MachineOptionsBase<S, E, ResolvedPhase<S, Phase, PhaseKey>> &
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

export interface ActorOptions<S = unknown> {
  init?: S;
  historyLimit?: number;
  checkRules?: boolean;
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
  | (ActorOptions<S> &
      ContextOptions<Ctx> & {
        transition: TransitionFn<S, E, Fx, Ctx>;
        transitions?: never;
        phase?: PhaseSelector<S, Phase, PhaseKey>;
        terminal?: (state: NoInfer<S>) => boolean;
      })
  | (ActorOptions<S> &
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
    driver: Driver<S, E, Fx> | null | undefined,
    options: ActorConstructorOptions<S, E, Fx, Ctx, Phase, PhaseKey>
  );
  readonly state: S;
  readonly phase: ResolvedPhase<S, Phase, PhaseKey>;
  readonly isTerminal: boolean;
  readonly trace: E[];
  readonly ctx: Ctx | undefined;
  readonly driver: Driver<S, E, Fx>;
  readonly pendingEffects: Fx[];
  readonly pendingEvents: E[];
  step(event: E): StepOutcome<S, Fx>;
  preview(event: E): PreviewOutcome<S, Fx, E>;
  commit(preview: PreviewOutcome<S, Fx, E>): void;
  rollback(prevState: S): void;
  validate(state: S): void;
  run(): Promise<S>;
  then<TResult1 = S, TResult2 = never>(
    onfulfilled?: ((value: S) => TResult1 | PromiseLike<TResult1>) | null,
    onrejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null
  ): Promise<TResult1 | TResult2>;
}

export class Machine<
  S,
  E,
  Fx = unknown,
  Ctx = undefined,
  Phase = unknown,
  PhaseKey = never,
> {
  constructor(options: MachineOptions<S, E, Fx, Ctx, Phase, PhaseKey>);

  // Layer 0 primitives
  assume(name: string, pred: PreConditionFn<S, E>): this;
  invariant(name: string, fn: InvariantFn<S>): this;
  pre(name: string, fn: PreConditionFn<S, E>): this;
  /**
   * Add a transition post-condition checked on both accepted (`[next, effects]`)
   * and rejected (`null`) stuttering steps.
   */
  post(name: string, fn: PostConditionFn<S, E, Fx>): this;
  /**
   * Add a transition post-condition checked only on accepted transitions
   * (`[next, effects]`), skipping rejected (`null`) stuttering steps.
   */
  postAccepted(name: string, fn: PostConditionFn<S, E, Fx>): this;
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
  replay(trace: Iterable<E>): ReplayOutcome<S, Fx>;
  actor(
    options?: ActorOptions<S>
  ): Actor<S, E, Fx, Ctx, ResolvedPhase<S, Phase, PhaseKey>>;
  actor(
    driver: Driver<S, E, Fx> | null | undefined,
    options?: ActorOptions<S>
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

// ---------------------------------------------------------------------------
// SMT Symbolic Inductive Safety Prover (`spectre::smt`)
// ---------------------------------------------------------------------------

export type SmtStatus = "proved" | "counterexample" | "vacuous" | "unknown";

export type SmtBackendName = "builtin" | "built-in" | "z3" | "cvc5";

export type SymIntInput = SymInt | number | bigint;

export type SymBoolInput = SymBool | boolean;

export type SmtUpdateValue = SymInt | SymBool | number | bigint | boolean;

export type SmtTransitionParams = Record<
  string,
  readonly [number | bigint, number | bigint] | null
>;

export interface SmtConfig {
  /** Overall wall-clock timeout in milliseconds (default: 5000). */
  timeoutMs?: number;
  /** Number of deterministic random probes in Stage 1 (default: 256). */
  heuristicProbes?: number;
  /** Seed for the deterministic SplitMix64 PRNG in Stage 1. */
  rngSeed?: number | bigint;
}

/** Symbolic integer expression over unbounded mathematical integers (`Int`). */
export declare class SymInt {
  private constructor();

  /** Reference a symbolic integer state variable by name. */
  static var(name: string): SymInt;

  /** Construct a symbolic integer constant. */
  static const(value: number | bigint): SymInt;

  /** Alias for `SymInt.const(value)` matching Rust's `SymInt::constant`. */
  static constant(value: number | bigint): SymInt;

  /** Conditional expression: `cond ? thenExpr : elseExpr`. */
  static ite(
    cond: SymBoolInput,
    thenExpr: SymIntInput,
    elseExpr: SymIntInput
  ): SymInt;

  /** Minimum of two symbolic integers. */
  static min(a: SymIntInput, b: SymIntInput): SymInt;

  /** Maximum of two symbolic integers. */
  static max(a: SymIntInput, b: SymIntInput): SymInt;

  add(other: SymIntInput): SymInt;
  sub(other: SymIntInput): SymInt;
  mul(other: SymIntInput): SymInt;
  div(other: SymIntInput): SymInt;
  mod(other: SymIntInput): SymInt;
  neg(): SymInt;

  eq(other: SymIntInput): SymBool;
  ne(other: SymIntInput): SymBool;
  lt(other: SymIntInput): SymBool;
  le(other: SymIntInput): SymBool;
  gt(other: SymIntInput): SymBool;
  ge(other: SymIntInput): SymBool;
}

/** Symbolic boolean formula over `SymInt` expressions. */
export declare class SymBool {
  private constructor();

  /** Construct a boolean constant (`true` or `false`). */
  static const(value: boolean): SymBool;

  /** Alias for `SymBool.const(value)` matching Rust's `SymBool::constant`. */
  static constant(value: boolean): SymBool;

  /** Reference a symbolic boolean variable declared with `SmtProof.boolVar(name)`. */
  static var(name: string): SymBool;

  and(other: SymBoolInput): SymBool;
  or(other: SymBoolInput): SymBool;
  not(): SymBool;
  implies(other: SymBoolInput): SymBool;
}

/** Pure-Rust, zero-dependency SMT solver backend. */
export declare class BuiltIn {
  constructor();
  readonly name: "built-in";
}

/** External Z3 SMT solver backend (`z3 -in -smt2`). */
export declare class Z3 {
  constructor(binary?: string);
  static withBinary(binary: string): Z3;
  static cachedBinaryPath(): string | null;
  static ensureInstalled(): Z3;
  readonly name: "z3";
  readonly binary: string;
}

/** External cvc5 SMT solver backend (`cvc5 --lang smt2 --produce-models`). */
export declare class Cvc5 {
  constructor(binary?: string);
  static withBinary(binary: string): Cvc5;
  static cachedBinaryPath(): string | null;
  static ensureInstalled(): Cvc5;
  readonly name: "cvc5";
  readonly binary: string;
}

export type SmtBackend = BuiltIn | Z3 | Cvc5 | SmtBackendName;

export declare const SmtBackend: {
  readonly BuiltIn: typeof BuiltIn;
  readonly Z3: typeof Z3;
  readonly Cvc5: typeof Cvc5;
};

/** Summary report returned by `SmtProof.verify`. */
export declare class SmtReport {
  private constructor();

  readonly status: SmtStatus;
  readonly isProved: boolean;
  readonly isCounterexample: boolean;
  readonly isInductiveStep: boolean;
  readonly isVacuous: boolean;
  readonly isUnknown: boolean;
  readonly method: string | null;
  readonly phase: string | null;
  readonly invariant: string | null;
  readonly reason: string | null;
  readonly counterexample: Record<string, number | bigint> | null;
  readonly obligationsChecked: number;
  readonly elapsedMs: number;
  readonly assumptions: string[];

  assertOk(): this;
  formatPretty(): string;
  formatCompact(): string;
  formatJson(): string;
  toString(): string;
}

/** Options for `SmtProof.forMachine`. */
export interface ForMachineOptions<S, E, Fx = unknown, Ctx = undefined> {
  events: Record<string, unknown> | readonly (readonly [string, unknown])[];
  step?: (state: S, event: E, ctx: Ctx) => smt.Step<S, Fx>;
}

/** Typed inductive proof builder derived from a `Machine` using `smt.*` types. */
export declare class SmtProofBuilder<S> {
  private constructor();

  invariant(name: string, pred: (state: S) => smt.Bool | boolean): this;
  assume(name: string, pred: (state: S) => smt.Bool | boolean): this;
  toSmtlib2Base(): string;
  toSmtlib2Step(transitionIdx: number): string;
  verify(backend?: SmtBackend, config?: SmtConfig): SmtReport;
  asProof(): SmtProof;
  intoProof(): SmtProof;
}

/** Inductive safety proof builder over symbolic integer and boolean variables. */
export declare class SmtProof {
  constructor();

  static forMachine<S, E, Fx = unknown, Ctx = undefined, Phase = unknown>(
    machine: Machine<S, E, Fx, Ctx, Phase>,
    options: ForMachineOptions<S, E, Fx, Ctx>
  ): SmtProofBuilder<S>;

  var(name: string, min: number | bigint, max: number | bigint): this;
  unboundedVar(name: string): this;
  boolVar(name: string): this;
  init(expr: SymBoolInput): this;
  assume(name: string, expr: SymBoolInput): this;
  invariant(name: string, expr: SymBoolInput): this;
  transition(
    name: string,
    guard: SymBoolInput,
    updates: Record<string, SmtUpdateValue>,
    params?: SmtTransitionParams
  ): this;
  transitionAlways(
    name: string,
    updates: Record<string, SmtUpdateValue>,
    params?: SmtTransitionParams
  ): this;

  toSmtlib2Base(): string;
  toSmtlib2Step(transitionIdx: number): string;
  verify(backend?: SmtBackend, config?: SmtConfig): SmtReport;
}

export interface SmtIntValue<Self extends SmtIntValue<Self>> {
  readonly isSymbolic: boolean;
  get(): bigint;
  asSym(): SymInt;
  add(other: SmtIntValue<any> | number | bigint | SymInt): Self;
  sub(other: SmtIntValue<any> | number | bigint | SymInt): Self;
  mul(other: SmtIntValue<any> | number | bigint | SymInt): Self;
  div(other: SmtIntValue<any> | number | bigint | SymInt): Self;
  mod(other: SmtIntValue<any> | number | bigint | SymInt): Self;
  neg(): Self;
  eq(other: SmtIntValue<any> | number | bigint | SymInt): smt.Bool;
  ne(other: SmtIntValue<any> | number | bigint | SymInt): smt.Bool;
  lt(other: SmtIntValue<any> | number | bigint | SymInt): smt.Bool;
  le(other: SmtIntValue<any> | number | bigint | SymInt): smt.Bool;
  gt(other: SmtIntValue<any> | number | bigint | SymInt): smt.Bool;
  ge(other: SmtIntValue<any> | number | bigint | SymInt): smt.Bool;
}

export interface SmtIntConstructor<T extends SmtIntValue<T>> {
  new (value: number | bigint): T;
  (value: number | bigint): T;
  ite(
    cond: smt.Bool | boolean,
    thenVal: T | number | bigint,
    elseVal: T | number | bigint
  ): T;
}

export declare namespace smt {
  export interface Bool {
    readonly isSymbolic: boolean;
    get(): boolean;
    asSym(): SymBool;
    and(other: Bool | boolean | SymBool): Bool;
    or(other: Bool | boolean | SymBool): Bool;
    not(): Bool;
    implies(other: Bool | boolean | SymBool): Bool;
    eq(other: Bool | boolean | SymBool): Bool;
    ne(other: Bool | boolean | SymBool): Bool;
  }
  export const Bool: {
    new (value: boolean): Bool;
    (value: boolean): Bool;
  };

  export interface I64 extends SmtIntValue<I64> {}
  export const I64: SmtIntConstructor<I64>;

  export interface U64 extends SmtIntValue<U64> {}
  export const U64: SmtIntConstructor<U64>;

  export interface I32 extends SmtIntValue<I32> {}
  export const I32: SmtIntConstructor<I32>;

  export interface U32 extends SmtIntValue<U32> {}
  export const U32: SmtIntConstructor<U32>;

  export interface Int extends SmtIntValue<Int> {}
  export const Int: SmtIntConstructor<Int>;

  export interface Enum<T extends string | number = string> {
    readonly isSymbolic: boolean;
    readonly variants: readonly T[];
    get(): T;
    asSym(): SymInt;
    eq(other: Enum<T> | T): Bool;
    ne(other: Enum<T> | T): Bool;
    is(variant: T): Bool;
  }
  export const Enum: {
    new <T extends string | number>(value: T, variants: readonly T[]): Enum<T>;
    <T extends string | number>(value: T, variants: readonly T[]): Enum<T>;
  };

  export class Step<S, Fx = never> {
    static reject<S = never, Fx = never>(): Step<S, Fx>;
    orElse(other: Step<S, Fx>): Step<S, Fx>;
  }

  export function when<S, Fx = never>(cond: Bool | boolean, nextState: S): Step<S, Fx>;
  export function whenWith<S, Fx>(
    cond: Bool | boolean,
    nextState: S,
    effects: readonly Fx[]
  ): Step<S, Fx>;
  export function run<S, Fx = never>(step: Step<S, Fx>): [S, Fx[]] | null;

  export {
    SmtProofBuilder,
    SymInt,
    SymBool,
    SmtProof,
    SmtReport,
    BuiltIn,
    Z3,
    Cvc5,
  };
}

/** Options configuring a `Network` fault model and capacity bound. */
export interface NetworkOptions {
  maxInFlight?: number;
  drop?: boolean;
  duplicate?: boolean;
  reorder?: boolean;
  crash?: boolean;
  partition?: boolean;
}

/** Fault model and capacity bounds for a multi-machine `System`. */
export declare class Network {
  readonly maxInFlight: number;
  readonly drop: boolean;
  readonly duplicate: boolean;
  readonly reorder: boolean;
  readonly crash: boolean;
  readonly partition: boolean;

  constructor(options?: NetworkOptions);

  static fifo(
    maxInFlight?: number,
    options?: Omit<NetworkOptions, "maxInFlight">
  ): Network;

  static unreliable(
    maxInFlight?: number,
    options?: Omit<NetworkOptions, "maxInFlight">
  ): Network;

  withDrop(enabled: boolean): Network;
  withDuplicate(enabled: boolean): Network;
  withReorder(enabled: boolean): Network;
  withCrash(enabled: boolean): Network;
  withPartition(enabled: boolean): Network;
}

/** Per-node snapshot inside a `SystemState`. */
export interface SystemNodeState<S = any> {
  state: S;
  alive: boolean;
}

/** In-flight network envelope inside a `SystemState`. */
export interface SystemEnvelope<E = any> {
  from: string;
  to: string;
  event: E;
}

/** Global snapshot of a multi-machine `System`. */
export interface SystemState<S = any, E = any> {
  nodes: Record<string, SystemNodeState<S>>;
  network: SystemEnvelope<E>[];
  partitioned: [string, string][];
}

/** Events applied to a multi-machine `System`. */
export type SystemEvent<E = any> =
  | { type: "inject"; to: string; event: E }
  | { type: "deliver"; index: number }
  | { type: "drop"; index: number }
  | { type: "duplicate"; index: number }
  | { type: "crash"; node: string }
  | { type: "restart"; node: string }
  | { type: "partition"; a: string; b: string }
  | { type: "heal"; a: string; b: string };

/** Specification for composing heterogeneous `Machine`s into a `System`. */
export interface SystemSpec<S = any, E = any, Fx = any> {
  machines: Record<string, Machine<any, any, any, any, any>>;
  route: (sender: string, effect: Fx) => readonly (readonly [string, E])[];
  network?: Network;
  externalEvents?: readonly (readonly [string, E])[];
  onCrash?: Record<string, (state: S) => S>;
}

/** Pure, deterministic multi-machine composer extending `Machine`. */
export declare class System<
  S = any,
  E = any,
  Fx = any,
> extends Machine<
  SystemState<S, E>,
  SystemEvent<E>,
  [string, Fx],
  undefined,
  string
> {
  constructor(spec: SystemSpec<S, E, Fx>);
  static create<S = any, E = any, Fx = any>(
    spec: SystemSpec<S, E, Fx>
  ): System<S, E, Fx>;
}
