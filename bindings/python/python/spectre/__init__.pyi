from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Generator, Iterable, Iterator, Mapping, Sequence
from typing import Any, Generic, Literal, Protocol, TypeVar, overload

S = TypeVar("S")
E = TypeVar("E")
Fx = TypeVar("Fx")
Ctx = TypeVar("Ctx")
Phase = TypeVar("Phase")
S_contra = TypeVar("S_contra", contravariant=True)
E_co = TypeVar("E_co", covariant=True)
Fx_contra = TypeVar("Fx_contra", contravariant=True)

RuleResult = bool | str
TransitionFn = Callable[..., tuple[S, Iterable[Fx]] | None]
PhaseTransitions = Mapping[Phase, TransitionFn[S, Fx]]
InvariantFn = Callable[[S], RuleResult]
PreConditionFn = Callable[[S, E], RuleResult]
PostConditionFn = Callable[[S, E, S, list[Fx]], RuleResult]
LintFn = Callable[[VerifyReport[S, E, Fx]], RuleResult]

ViolationKind = Literal["invariant", "pre", "post", "liveness"]
SmtStatus = Literal["proved", "counterexample", "vacuous", "unknown"]
SmtBackendName = Literal["builtin", "built-in", "z3", "cvc5"]
SmtBackend = SmtBackendName | BuiltIn | Z3 | Cvc5
SmtUpdateValue = SymInt | SymBool | int | bool
SmtUpdates = Mapping[str, SmtUpdateValue] | Iterable[tuple[str, SmtUpdateValue]]


class FuzzOptions:
    """Configuration for deterministic random-walk fuzzing."""

    iterations: int
    max_steps: int
    rng_seed: int

    def __init__(
        self,
        *,
        iterations: int = 500,
        max_steps: int = 64,
        rng_seed: int = 0x5EED_C0DE,
    ) -> None: ...


class TraceStep(Generic[S, E, Fx]):
    """A single replayed transition step in a counterexample trajectory."""

    @property
    def step(self) -> int: ...

    @property
    def event(self) -> E: ...

    @property
    def prev_state(self) -> S: ...

    @property
    def next_state(self) -> S: ...

    @property
    def effects(self) -> list[Fx]: ...


class LintWarning:
    """Advisory warning emitted by a post-verification lint hook."""

    @property
    def rule(self) -> str: ...

    @property
    def message(self) -> str: ...

    def __str__(self) -> str: ...


class Violation(Generic[S, E, Fx]):
    """Counterexample produced when a verification rule fails."""

    @property
    def kind(self) -> ViolationKind: ...

    @property
    def rule(self) -> str: ...

    @property
    def message(self) -> str: ...

    @property
    def trace(self) -> list[E]: ...

    @property
    def seed_index(self) -> int: ...

    @property
    def steps(self) -> list[TraceStep[S, E, Fx]]: ...

    @property
    def shrunk_from(self) -> int | None: ...

    @property
    def fuzz_repro(self) -> tuple[int, int, int] | None: ...

    def format_pretty(self) -> str: ...

    def format_compact(self) -> str: ...

    def format_json(self) -> str: ...

    def __str__(self) -> str: ...


class VerifyReport(Generic[S, E, Fx]):
    """Summary returned by `Machine.verify`."""

    @property
    def ok(self) -> bool: ...

    @property
    def states_explored(self) -> int: ...

    @property
    def transitions_explored(self) -> int: ...

    @property
    def phases_reached(self) -> int: ...

    @property
    def exhaustive(self) -> bool: ...

    @property
    def violation(self) -> Violation[S, E, Fx] | None: ...

    @property
    def lints(self) -> list[LintWarning]: ...

    @property
    def reached_phases(self) -> list[Any]: ...

    @property
    def dead_end_states(self) -> int: ...

    @property
    def max_branching(self) -> int: ...

    @property
    def counters(self) -> dict[str, int]: ...

    @property
    def maxima(self) -> dict[str, int]: ...

    @property
    def assumptions(self) -> list[str]: ...

    def has_lints(self) -> bool: ...

    def missing_phases(self, expected: Iterable[Phase]) -> list[Phase]: ...

    def format_pretty(self) -> str: ...

    def format_compact(self) -> str: ...

    def format_json(self) -> str: ...

    def assert_ok(
        self, *, exhaustive: bool = True, allow_lints: bool = False
    ) -> VerifyReport[S, E, Fx]: ...

    def __str__(self) -> str: ...


class PhaseGraph(Generic[Phase]):
    """Directed graph of coarse machine phases extracted via `Machine.graph`."""

    @property
    def initial(self) -> Phase: ...

    @property
    def phases(self) -> list[Phase]: ...

    @property
    def terminals(self) -> list[Phase]: ...

    @property
    def edges(self) -> dict[tuple[Phase, Phase], list[str]]: ...

    def to_mermaid(self) -> str: ...

    def to_dot(self) -> str: ...

    def to_latex(self) -> str: ...

    def __str__(self) -> str: ...


class StepOutcome(Generic[S, Fx]):
    """Result of applying a single event via `Actor.step(event)` or `AsyncioDriver.step(event)`."""

    def __init__(self, accepted: bool, state: S, effects: list[Fx]) -> None: ...

    @property
    def accepted(self) -> bool: ...

    @property
    def state(self) -> S: ...

    @property
    def effects(self) -> list[Fx]: ...


class Preview(Generic[S, E, Fx]):
    """Result of a non-mutating `Actor.preview(event)` evaluation."""

    @property
    def accepted(self) -> bool: ...

    @property
    def event(self) -> E: ...

    @property
    def next(self) -> S: ...

    @property
    def effects(self) -> list[Fx]: ...

    @property
    def revision(self) -> int: ...

    def __len__(self) -> int: ...

    def __getitem__(self, idx: int) -> Any: ...

    def __iter__(self) -> Iterator[Any]: ...


class Driver(Protocol[S_contra, E_co, Fx_contra]):
    """Protocol for unverified I/O drivers passed to `Actor`.

    Drivers may also define an optional `on_commit(next_state, effects)` method
    (sync or async) that runs before `Actor` advances its state or queues effects.
    """

    def next_event(self, state: S_contra) -> E_co | None | Awaitable[E_co | None]: ...

    def handle(
        self, effect: Fx_contra
    ) -> Iterable[E_co] | None | Awaitable[Iterable[E_co] | None]: ...


class Actor(Generic[S, E, Fx]):
    """Pairs a verified `Machine` with an optional `Driver` object."""

    @overload
    def __init__(
        self,
        machine: Machine[S, E, Fx, Any, Any],
        driver: Driver[S, E, Fx] | None = None,
        *,
        init: S | None = None,
        history_limit: int = 1024,
        check_rules: bool = True,
        max_effect_steps: int = 1000,
    ) -> None: ...

    @overload
    def __init__(
        self,
        machine: Machine[S, E, Fx, Any, Any],
        init: S,
        driver: Driver[S, E, Fx] | None,
        *,
        history_limit: int = 1024,
        check_rules: bool = True,
        max_effect_steps: int = 1000,
    ) -> None: ...

    @overload
    def __init__(
        self,
        init: S,
        driver: Driver[S, E, Fx] | None,
        *,
        transition: TransitionFn[S, Fx] | None = None,
        transitions: PhaseTransitions[S, Fx, Any] | None = None,
        phase: Callable[[S], Any] | None = None,
        terminal: Callable[[S], bool] | None = None,
        history_limit: int = 1024,
        check_rules: bool = True,
        max_effect_steps: int = 1000,
    ) -> None: ...

    @property
    def state(self) -> S: ...

    @property
    def phase(self) -> Any: ...

    @property
    def is_terminal(self) -> bool: ...

    @property
    def trace(self) -> list[E]: ...

    @property
    def driver(self) -> Driver[S, E, Fx]: ...

    @property
    def pending_effects(self) -> list[Fx]: ...

    @property
    def pending_events(self) -> list[E]: ...

    def step(self, event: E) -> StepOutcome[S, Fx]: ...

    def preview(self, event: E) -> Preview[S, E, Fx]: ...

    def commit(self, preview: Preview[S, E, Fx]) -> None: ...

    def rollback(self, prev_state: S) -> None: ...

    def validate(self, state: S) -> None: ...

    async def run(self) -> S: ...

    def __await__(self) -> Generator[Any, None, S]: ...


class AsyncioDriver(Generic[S, E, Fx]):
    """Asyncio state-machine driver with optional periodic tick events."""

    def __init__(
        self,
        init: S,
        transition: TransitionFn[S, Fx] | None = None,
        *,
        transitions: PhaseTransitions[S, Fx, Any] | None = None,
        phase: Callable[[S], Any] | None = None,
        terminal: Callable[[S], bool] | None = None,
        max_effect_steps: int = 1000,
    ) -> None: ...

    @property
    def state(self) -> S: ...

    @property
    def is_terminal(self) -> bool: ...

    def step(self, event: E) -> StepOutcome[S, Fx]: ...

    def on_tick(
        self,
        interval_seconds: float,
        make_event: Callable[[], E],
    ) -> AsyncioDriver[S, E, Fx]: ...

    async def step_async(
        self,
        event: E,
        handle_effect: Callable[[Fx], Iterable[E] | None | Awaitable[Iterable[E] | None]],
    ) -> None: ...

    async def run(
        self,
        queue: asyncio.Queue[E | None],
        handle_effect: Callable[[Fx], Iterable[E] | None | Awaitable[Iterable[E] | None]],
    ) -> S: ...


class Machine(Generic[S, E, Fx, Ctx, Phase]):
    """Reusable state machine model bundling initial state, transition, events, phase, and rules."""

    @overload
    def __new__(
        cls,
        init: S,
        transition: Callable[[S, E], tuple[S, Iterable[Fx]] | None] | None = None,
        events: Callable[[S], Iterable[E]] | Sequence[E] | None = None,
        *,
        phase: Callable[[S], Phase] | None = None,
        phases: Iterable[Phase] | None = None,
        terminal: Callable[[S], bool] | Iterable[Phase] | None = None,
        ctx: None = None,
        state_key: Callable[[S], Any] | None = None,
        transitions: Mapping[Phase, Callable[[S, E], tuple[S, Iterable[Fx]] | None]]
        | None = None,
    ) -> Machine[S, E, Fx, None, Phase]: ...

    @overload
    def __new__(
        cls,
        init: S,
        transition: Callable[[S, E, Ctx], tuple[S, Iterable[Fx]] | None]
        | Callable[[S, E], tuple[S, Iterable[Fx]] | None]
        | None = None,
        events: Callable[[S], Iterable[E]] | Sequence[E] | None = None,
        *,
        phase: Callable[[S], Phase] | None = None,
        phases: Iterable[Phase] | None = None,
        terminal: Callable[[S], bool] | Iterable[Phase] | None = None,
        ctx: Ctx,
        state_key: Callable[[S], Any] | None = None,
        transitions: Mapping[
            Phase,
            Callable[[S, E, Ctx], tuple[S, Iterable[Fx]] | None]
            | Callable[[S, E], tuple[S, Iterable[Fx]] | None],
        ]
        | None = None,
    ) -> Machine[S, E, Fx, Ctx, Phase]: ...

    # Layer 0 primitives

    def assume(self, name: str, fn: PreConditionFn[S, E]) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def invariant(self, name: str, fn: InvariantFn[S]) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def pre(self, name: str, fn: PreConditionFn[S, E]) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def post(self, name: str, fn: PostConditionFn[S, E, Fx]) -> Machine[S, E, Fx, Ctx, Phase]:
        """Add a transition post-condition checked on both accepted and rejected (`None`) steps."""
        ...

    def post_accepted(
        self, name: str, fn: PostConditionFn[S, E, Fx]
    ) -> Machine[S, E, Fx, Ctx, Phase]:
        """Add a transition post-condition checked only on accepted transitions (skips rejected `None` steps)."""
        ...

    def can_always_reach(
        self, name: str, pred: Callable[[S], bool]
    ) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def count_transitions(
        self,
        name: str,
        pred: Callable[[S, E, S, list[Fx]], bool],
    ) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def track_max(
        self, name: str, value: Callable[[S], int]
    ) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def lint(self, name: str, fn: LintFn[S, E, Fx]) -> Machine[S, E, Fx, Ctx, Phase]: ...

    # Layer 1 helpers

    def never(self, name: str, pred: Callable[[S], bool]) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def in_phase(
        self, phase: Phase, name: str, pred: InvariantFn[S]
    ) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def on_enter(
        self, phase: Phase, name: str, pred: PostConditionFn[S, E, Fx]
    ) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def on_exit(
        self, phase: Phase, name: str, pred: PostConditionFn[S, E, Fx]
    ) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def on_transition(
        self,
        from_phase: Phase,
        to_phase: Phase,
        name: str,
        pred: PostConditionFn[S, E, Fx],
    ) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def forbid_phase(self, phase: Phase) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def forbid_transition(
        self, from_phase: Phase, to_phase: Phase
    ) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def no_effects_in(self, phase: Phase) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def forbid_effect_in(
        self,
        phase: Phase,
        name: str,
        is_effect: Callable[[Fx], bool],
    ) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def effect_requires(
        self,
        name: str,
        is_effect: Callable[[Fx], bool],
        allowed_when: Callable[[S, E, S], RuleResult],
    ) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def allow_phase_transitions(
        self,
        allowed: Callable[[Phase, Phase], bool]
        | Mapping[Phase, Iterable[Phase]]
        | Iterable[tuple[Phase, Phase]],
    ) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def can_always_reach_terminal(self) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def terminal_immutable(self) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def require_phases(self, phases: Iterable[Phase]) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def warn_vacuous_rules(self) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def warn_high_branching(self, max_branching: int) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def warn_dead_events(
        self, events: Iterable[E] | None = None
    ) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def warn_dead_ends(self) -> Machine[S, E, Fx, Ctx, Phase]: ...

    def state_key(self, fn: Callable[[S], Any]) -> Machine[S, E, Fx, Ctx, Phase]: ...

    # Verification & runtime methods

    def verify(
        self,
        max_states: int = 10_000,
        *,
        max_depth: int | None = None,
        fuzz: bool | FuzzOptions | None = False,
        seeds: Iterable[S] | None = None,
    ) -> VerifyReport[S, E, Fx]: ...

    def graph(self, max_states: int = 10_000) -> PhaseGraph[Phase]: ...

    def replay(
        self,
        trace: Iterable[E],
        *,
        init: S | None = None,
    ) -> tuple[S, list[Fx]]: ...

    def actor(
        self,
        driver: Driver[S, E, Fx] | None = None,
        *,
        init: S | None = None,
        history_limit: int = 1024,
        check_rules: bool = True,
        max_effect_steps: int = 1000,
    ) -> Actor[S, E, Fx]: ...

    @property
    def init(self) -> S: ...

    @property
    def ctx(self) -> Ctx: ...

    @property
    def transition(self) -> TransitionFn[S, Fx]: ...

    @property
    def phase(self) -> Callable[[S], Phase]: ...

    @property
    def terminal(self) -> Callable[[S], bool] | None: ...


class LockOrderReport:
    """Result returned by `check_lock_order`."""

    @property
    def ok(self) -> bool: ...

    @property
    def cycle(self) -> list[str] | None: ...

    @property
    def states_explored(self) -> int: ...

    @property
    def is_exhaustive(self) -> bool: ...

    def __str__(self) -> str: ...


def check_lock_order(
    init: S,
    transition: TransitionFn[S, Any] | None = None,
    events: Callable[[S], Iterable[E]] | None = None,
    phase: Callable[[S], Phase] | None = None,
    held: Callable[[S, E], Iterable[str]] | None = None,
    requested: Callable[[S, E], Iterable[str]] | None = None,
    *,
    transitions: PhaseTransitions[S, Any, Phase] | None = None,
    terminal: Callable[[S], bool] | None = None,
    max_states: int = 10_000,
) -> LockOrderReport:
    """Verify resource acquisition order is acyclic and report exploration completeness."""
    ...


class SymInt:
    """Symbolic integer expression over unbounded mathematical integers."""

    @staticmethod
    def var(name: str) -> SymInt: ...

    @staticmethod
    def const(val: int) -> SymInt: ...

    @staticmethod
    def constant(val: int) -> SymInt: ...

    @staticmethod
    def ite(
        cond: SymBool | bool,
        then_expr: SymInt | int,
        else_expr: SymInt | int,
    ) -> SymInt: ...

    @staticmethod
    def min(a: SymInt | int, b: SymInt | int) -> SymInt: ...

    @staticmethod
    def max(a: SymInt | int, b: SymInt | int) -> SymInt: ...

    def add(self, other: SymInt | int) -> SymInt: ...

    def sub(self, other: SymInt | int) -> SymInt: ...

    def mul(self, other: SymInt | int) -> SymInt: ...

    def div(self, other: SymInt | int) -> SymInt: ...

    def mod(self, other: SymInt | int) -> SymInt: ...

    def neg(self) -> SymInt: ...

    def eq(self, other: SymInt | int) -> SymBool: ...

    def ne(self, other: SymInt | int) -> SymBool: ...

    def lt(self, other: SymInt | int) -> SymBool: ...

    def le(self, other: SymInt | int) -> SymBool: ...

    def gt(self, other: SymInt | int) -> SymBool: ...

    def ge(self, other: SymInt | int) -> SymBool: ...

    def __add__(self, other: SymInt | int) -> SymInt: ...

    def __radd__(self, other: SymInt | int) -> SymInt: ...

    def __sub__(self, other: SymInt | int) -> SymInt: ...

    def __rsub__(self, other: SymInt | int) -> SymInt: ...

    def __mul__(self, other: SymInt | int) -> SymInt: ...

    def __rmul__(self, other: SymInt | int) -> SymInt: ...

    def __floordiv__(self, other: SymInt | int) -> SymInt: ...

    def __rfloordiv__(self, other: SymInt | int) -> SymInt: ...

    def __mod__(self, other: SymInt | int) -> SymInt: ...

    def __rmod__(self, other: SymInt | int) -> SymInt: ...

    def __neg__(self) -> SymInt: ...

    def __eq__(self, other: SymInt | int) -> SymBool: ...  # type: ignore[override]

    def __ne__(self, other: SymInt | int) -> SymBool: ...  # type: ignore[override]

    def __lt__(self, other: SymInt | int) -> SymBool: ...

    def __le__(self, other: SymInt | int) -> SymBool: ...

    def __gt__(self, other: SymInt | int) -> SymBool: ...

    def __ge__(self, other: SymInt | int) -> SymBool: ...

    def __repr__(self) -> str: ...


class SymBool:
    """Symbolic boolean formula over `SymInt` expressions."""

    @staticmethod
    def const(val: bool) -> SymBool: ...

    @staticmethod
    def constant(val: bool) -> SymBool: ...

    @staticmethod
    def var(name: str) -> SymBool: ...

    def and_(self, other: SymBool | bool) -> SymBool: ...

    def or_(self, other: SymBool | bool) -> SymBool: ...

    def not_(self) -> SymBool: ...

    def implies(self, other: SymBool | bool) -> SymBool: ...

    def __and__(self, other: SymBool | bool) -> SymBool: ...

    def __rand__(self, other: SymBool | bool) -> SymBool: ...

    def __or__(self, other: SymBool | bool) -> SymBool: ...

    def __ror__(self, other: SymBool | bool) -> SymBool: ...

    def __invert__(self) -> SymBool: ...

    def __eq__(self, other: SymBool | bool) -> SymBool: ...  # type: ignore[override]

    def __ne__(self, other: SymBool | bool) -> SymBool: ...  # type: ignore[override]

    def __repr__(self) -> str: ...


class BuiltIn:
    """Pure-Rust, zero-dependency SMT solver backend."""

    def __init__(self) -> None: ...

    @property
    def name(self) -> str: ...

    def __repr__(self) -> str: ...


class Z3:
    """External Z3 SMT solver backend (`z3 -in -smt2`)."""

    def __init__(self, binary: str | None = None) -> None: ...

    @staticmethod
    def with_binary(binary: str) -> Z3: ...

    @staticmethod
    def cached_binary_path() -> str | None: ...

    @staticmethod
    def ensure_installed() -> Z3: ...

    @property
    def name(self) -> str: ...

    @property
    def binary(self) -> str: ...

    def __repr__(self) -> str: ...


class Cvc5:
    """External cvc5 SMT solver backend (`cvc5 --lang smt2 --produce-models`)."""

    def __init__(self, binary: str | None = None) -> None: ...

    @staticmethod
    def with_binary(binary: str) -> Cvc5: ...

    @staticmethod
    def cached_binary_path() -> str | None: ...

    @staticmethod
    def ensure_installed() -> Cvc5: ...

    @property
    def name(self) -> str: ...

    @property
    def binary(self) -> str: ...

    def __repr__(self) -> str: ...


class SmtConfig:
    """Configuration for `SmtProof.verify`."""

    timeout_ms: int
    heuristic_probes: int
    rng_seed: int

    def __init__(
        self,
        *,
        timeout_ms: int = 5_000,
        heuristic_probes: int = 256,
        rng_seed: int = 0x5EED_5A17,
    ) -> None: ...

    def __repr__(self) -> str: ...


class SmtReport:
    """Summary report returned by `SmtProof.verify`."""

    @property
    def status(self) -> SmtStatus: ...

    @property
    def is_proved(self) -> bool: ...

    @property
    def is_counterexample(self) -> bool: ...

    @property
    def is_inductive_step(self) -> bool: ...

    @property
    def is_vacuous(self) -> bool: ...

    @property
    def is_unknown(self) -> bool: ...

    @property
    def method(self) -> str | None: ...

    @property
    def phase(self) -> str | None: ...

    @property
    def invariant(self) -> str | None: ...

    @property
    def reason(self) -> str | None: ...

    @property
    def counterexample(self) -> dict[str, int] | None: ...

    @property
    def obligations_checked(self) -> int: ...

    @property
    def elapsed_ms(self) -> int: ...

    @property
    def assumptions(self) -> list[str]: ...

    def assert_ok(self) -> SmtReport: ...

    def format_pretty(self) -> str: ...

    def format_compact(self) -> str: ...

    def format_json(self) -> str: ...

    def __str__(self) -> str: ...

    def __repr__(self) -> str: ...


class SmtProof:
    """Inductive safety proof builder over symbolic integer and boolean variables."""

    def __init__(self) -> None: ...

    @classmethod
    def for_machine(
        cls,
        machine: Machine[S, E, Fx, Any, Any],
        *,
        events: Sequence[tuple[str, Any]] | Mapping[str, Any],
        step: Callable[[Any, Any], _SmtStep[S, Fx]] | None = None,
    ) -> SmtProofBuilder[S]: ...

    def var(self, name: str, min: int, max: int) -> SmtProof: ...

    def unbounded_var(self, name: str) -> SmtProof: ...

    def bool_var(self, name: str) -> SmtProof: ...

    def init(self, expr: SymBool | bool) -> SmtProof: ...

    def assume(self, name: str, expr: SymBool | bool) -> SmtProof: ...

    def invariant(self, name: str, expr: SymBool | bool) -> SmtProof: ...

    def transition(
        self,
        name: str,
        guard: SymBool | bool,
        updates: SmtUpdates,
        params: Mapping[str, tuple[int, int] | None] | None = None,
    ) -> SmtProof: ...

    def transition_always(
        self,
        name: str,
        updates: SmtUpdates,
        params: Mapping[str, tuple[int, int] | None] | None = None,
    ) -> SmtProof: ...

    def to_smtlib2_base(self) -> str: ...

    def to_smtlib2_step(self, transition_idx: int) -> str: ...

    def verify(
        self,
        backend: SmtBackend | None = None,
        *,
        config: SmtConfig | None = None,
        timeout_ms: int | None = None,
        heuristic_probes: int | None = None,
        rng_seed: int | None = None,
    ) -> SmtReport: ...


class SmtProofBuilder(Generic[S]):
    """Typed inductive proof builder derived from a Python `Machine` using `smt.*` types."""

    def invariant(self, name: str, pred: Callable[[S], _SmtBool | bool]) -> SmtProofBuilder[S]: ...

    def assume(self, name: str, pred: Callable[[S], _SmtBool | bool]) -> SmtProofBuilder[S]: ...

    def to_smtlib2_base(self) -> str: ...

    def to_smtlib2_step(self, transition_idx: int) -> str: ...

    def verify(
        self,
        backend: SmtBackend | None = None,
        *,
        config: SmtConfig | None = None,
        timeout_ms: int | None = None,
        heuristic_probes: int | None = None,
        rng_seed: int | None = None,
    ) -> SmtReport: ...

    def as_proof(self) -> SmtProof: ...

    def into_proof(self) -> SmtProof: ...


_SmtT = TypeVar("_SmtT")
_IntSelf = TypeVar("_IntSelf", bound="_SmtIntField")


class _SmtBool:
    def __init__(self, value: bool) -> None: ...
    @property
    def is_symbolic(self) -> bool: ...
    def get(self) -> bool: ...
    def as_sym(self) -> SymBool: ...
    def __bool__(self) -> bool: ...
    def __and__(self, other: _SmtBool | bool | SymBool) -> _SmtBool: ...
    def __rand__(self, other: _SmtBool | bool | SymBool) -> _SmtBool: ...
    def __or__(self, other: _SmtBool | bool | SymBool) -> _SmtBool: ...
    def __ror__(self, other: _SmtBool | bool | SymBool) -> _SmtBool: ...
    def __invert__(self) -> _SmtBool: ...
    def implies(self, other: _SmtBool | bool | SymBool) -> _SmtBool: ...
    def eq(self, other: _SmtBool | bool | SymBool) -> _SmtBool: ...
    def ne(self, other: _SmtBool | bool | SymBool) -> _SmtBool: ...


class _SmtIntField:
    def __init__(self, value: int) -> None: ...
    @property
    def is_symbolic(self) -> bool: ...
    def get(self) -> int: ...
    def as_sym(self) -> SymInt: ...
    def __add__(self: _IntSelf, other: _SmtIntField | int | SymInt) -> _IntSelf: ...
    def __radd__(self: _IntSelf, other: _SmtIntField | int | SymInt) -> _IntSelf: ...
    def __sub__(self: _IntSelf, other: _SmtIntField | int | SymInt) -> _IntSelf: ...
    def __rsub__(self: _IntSelf, other: _SmtIntField | int | SymInt) -> _IntSelf: ...
    def __mul__(self: _IntSelf, other: _SmtIntField | int | SymInt) -> _IntSelf: ...
    def __rmul__(self: _IntSelf, other: _SmtIntField | int | SymInt) -> _IntSelf: ...
    def __floordiv__(self: _IntSelf, other: _SmtIntField | int | SymInt) -> _IntSelf: ...
    def __rfloordiv__(self: _IntSelf, other: _SmtIntField | int | SymInt) -> _IntSelf: ...
    def __mod__(self: _IntSelf, other: _SmtIntField | int | SymInt) -> _IntSelf: ...
    def __rmod__(self: _IntSelf, other: _SmtIntField | int | SymInt) -> _IntSelf: ...
    def div(self: _IntSelf, other: _SmtIntField | int | SymInt) -> _IntSelf: ...
    def mod(self: _IntSelf, other: _SmtIntField | int | SymInt) -> _IntSelf: ...
    def __neg__(self: _IntSelf) -> _IntSelf: ...
    @classmethod
    def ite(
        cls: type[_IntSelf],
        cond: _SmtBool | bool,
        then_val: _IntSelf | int,
        else_val: _IntSelf | int,
    ) -> _IntSelf: ...
    def eq(self, other: _SmtIntField | int | SymInt) -> _SmtBool: ...
    def ne(self, other: _SmtIntField | int | SymInt) -> _SmtBool: ...
    def lt(self, other: _SmtIntField | int | SymInt) -> _SmtBool: ...
    def le(self, other: _SmtIntField | int | SymInt) -> _SmtBool: ...
    def gt(self, other: _SmtIntField | int | SymInt) -> _SmtBool: ...
    def ge(self, other: _SmtIntField | int | SymInt) -> _SmtBool: ...
    def __lt__(self, other: _SmtIntField | int | SymInt) -> _SmtBool: ...
    def __le__(self, other: _SmtIntField | int | SymInt) -> _SmtBool: ...
    def __gt__(self, other: _SmtIntField | int | SymInt) -> _SmtBool: ...
    def __ge__(self, other: _SmtIntField | int | SymInt) -> _SmtBool: ...


class _SmtI64(_SmtIntField): ...
class _SmtU64(_SmtIntField): ...
class _SmtI32(_SmtIntField): ...
class _SmtU32(_SmtIntField): ...
class _SmtInt(_SmtIntField): ...


class _SmtEnum(Generic[_SmtT]):
    def __init__(self, value: _SmtT, variants: Sequence[_SmtT] | None = None) -> None: ...
    @property
    def is_symbolic(self) -> bool: ...
    @property
    def variants(self) -> tuple[_SmtT, ...]: ...
    def get(self) -> _SmtT: ...
    def as_sym(self) -> SymInt: ...
    def eq(self, other: _SmtEnum[_SmtT] | _SmtT) -> _SmtBool: ...
    def ne(self, other: _SmtEnum[_SmtT] | _SmtT) -> _SmtBool: ...
    def is_variant(self, variant: _SmtT) -> _SmtBool: ...


class _SmtStep(Generic[S, Fx]):
    @classmethod
    def reject(cls) -> _SmtStep[Any, Any]: ...
    def or_else(self, other: _SmtStep[S, Fx]) -> _SmtStep[S, Fx]: ...


class Network:
    """Fault model and capacity bounds for a multi-machine `System`."""

    max_in_flight: int
    drop: bool
    duplicate: bool
    reorder: bool
    crash: bool
    partition: bool

    def __init__(
        self,
        max_in_flight: int = 4,
        *,
        drop: bool = False,
        duplicate: bool = False,
        reorder: bool = False,
        crash: bool = False,
        partition: bool = False,
    ) -> None: ...

    @classmethod
    def fifo(
        cls,
        max_in_flight: int = 4,
        *,
        drop: bool = False,
        duplicate: bool = False,
        reorder: bool = False,
        crash: bool = False,
        partition: bool = False,
    ) -> Network: ...

    @classmethod
    def unreliable(
        cls,
        max_in_flight: int = 4,
        *,
        drop: bool = True,
        duplicate: bool = True,
        reorder: bool = True,
        crash: bool = False,
        partition: bool = False,
    ) -> Network: ...

    def with_drop(self, enabled: bool) -> Network: ...

    def with_duplicate(self, enabled: bool) -> Network: ...

    def with_reorder(self, enabled: bool) -> Network: ...

    def with_crash(self, enabled: bool) -> Network: ...

    def with_partition(self, enabled: bool) -> Network: ...


class System:
    """Compose heterogeneous `Machine` instances over a deterministic `Network`."""

    def __new__(
        cls,
        machines: Mapping[str, Machine[Any, Any, Any, Any, Any]],
        route: Callable[[str, Any], Sequence[tuple[str, Any]]],
        network: Network | None = None,
        external_events: Sequence[tuple[str, Any]] = ...,
        on_crash: Mapping[str, Callable[[Any], Any]] | None = None,
    ) -> Machine[dict[str, Any], tuple[Any, ...], tuple[str, Any], None, str]: ...


class smt:
    """Namespace grouping Spectre's SMT dual-mode types, proof builders, and backends."""

    I64 = _SmtI64
    U64 = _SmtU64
    I32 = _SmtI32
    U32 = _SmtU32
    Int = _SmtInt
    Bool = _SmtBool
    Enum = _SmtEnum
    Step = _SmtStep
    @staticmethod
    def when(cond: _SmtBool | bool, next_state: S) -> _SmtStep[S, Any]: ...
    @staticmethod
    def when_with(cond: _SmtBool | bool, next_state: S, effects: Iterable[Fx]) -> _SmtStep[S, Fx]: ...
    @staticmethod
    def run(step: _SmtStep[S, Fx]) -> tuple[S, list[Fx]] | None: ...
    SmtProofBuilder: type[SmtProofBuilder[Any]]
    SymInt: type[SymInt]
    SymBool: type[SymBool]
    SmtProof: type[SmtProof]
    SmtReport: type[SmtReport]
    SmtConfig: type[SmtConfig]
    BuiltIn: type[BuiltIn]
    Z3: type[Z3]
    Cvc5: type[Cvc5]
