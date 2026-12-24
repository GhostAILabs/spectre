from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Generator, Iterable, Iterator, Mapping, Sequence
from typing import Any, Literal, Protocol, overload

RuleResult = bool | str
TransitionFn = Callable[..., tuple[Any, Iterable[Any]] | None]
PhaseTransitions = Mapping[Any, TransitionFn]
InvariantFn = Callable[[Any], RuleResult]
PreConditionFn = Callable[[Any, Any], RuleResult]
PostConditionFn = Callable[[Any, Any, Any, list[Any]], RuleResult]
LintFn = Callable[[VerifyReport], RuleResult]

ViolationKind = Literal["invariant", "pre", "post", "liveness", "lint"]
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


class TraceStep:
    """A single replayed transition step in a counterexample trajectory."""

    @property
    def step(self) -> int: ...

    @property
    def event(self) -> Any: ...

    @property
    def prev_state(self) -> Any: ...

    @property
    def next_state(self) -> Any: ...

    @property
    def effects(self) -> list[Any]: ...


class LintWarning:
    """Advisory warning emitted by a post-verification lint hook."""

    @property
    def rule(self) -> str: ...

    @property
    def message(self) -> str: ...

    def __str__(self) -> str: ...


class Violation:
    """Counterexample produced when a verification rule fails."""

    @property
    def kind(self) -> ViolationKind: ...

    @property
    def rule(self) -> str: ...

    @property
    def message(self) -> str: ...

    @property
    def trace(self) -> list[Any]: ...

    @property
    def seed_index(self) -> int: ...

    @property
    def steps(self) -> list[TraceStep]: ...

    @property
    def shrunk_from(self) -> int | None: ...

    @property
    def fuzz_repro(self) -> tuple[int, int, int] | None: ...

    def format_pretty(self) -> str: ...

    def format_compact(self) -> str: ...

    def format_json(self) -> str: ...

    def __str__(self) -> str: ...


class VerifyReport:
    """Summary returned by `Machine.verify`."""

    @property
    def ok(self) -> bool: ...

    @property
    def states_explored(self) -> int: ...

    @property
    def transitions_explored(self) -> int: ...

    @property
    def transitions_checked(self) -> int: ...

    @property
    def phases_reached(self) -> int: ...

    @property
    def exhaustive(self) -> bool: ...

    @property
    def violation(self) -> Violation | None: ...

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

    def missing_phases(self, expected: Iterable[Any]) -> list[Any]: ...

    def format_pretty(self) -> str: ...

    def format_compact(self) -> str: ...

    def format_json(self) -> str: ...

    def assert_ok(
        self, *, exhaustive: bool = True, allow_lints: bool = False
    ) -> VerifyReport: ...

    def __str__(self) -> str: ...


class PhaseGraph:
    """Directed graph of coarse machine phases extracted via `Machine.graph`."""

    @property
    def initial(self) -> Any: ...

    @property
    def phases(self) -> list[Any]: ...

    @property
    def terminals(self) -> list[Any]: ...

    @property
    def edges(self) -> dict[tuple[Any, Any], list[str]]: ...

    def to_mermaid(self) -> str: ...

    def to_dot(self) -> str: ...

    def to_latex(self) -> str: ...

    def __str__(self) -> str: ...


class StepOutcome:
    """Result of applying a single event via `Actor.step(event)`."""

    def __init__(self, accepted: bool, state: Any, effects: list[Any]) -> None: ...

    @property
    def accepted(self) -> bool: ...

    @property
    def state(self) -> Any: ...

    @property
    def effects(self) -> list[Any]: ...


class Preview:
    """Result of a non-mutating `Actor.preview(event)` evaluation."""

    @property
    def accepted(self) -> bool: ...

    @property
    def event(self) -> Any: ...

    @property
    def next(self) -> Any: ...

    @property
    def effects(self) -> list[Any]: ...

    @property
    def revision(self) -> int: ...

    def __len__(self) -> int: ...

    def __getitem__(self, idx: int) -> Any: ...

    def __iter__(self) -> Iterator[Any]: ...


class Driver(Protocol):
    """Protocol for unverified I/O drivers passed to `Actor`.

    Drivers may also define an optional `on_commit(next_state, effects)` method
    (sync or async) that runs before `Actor` advances its state or queues effects.
    """

    def next_event(self, state: Any) -> Any | Awaitable[Any]: ...

    def handle(
        self, effect: Any
    ) -> Iterable[Any] | None | Awaitable[Iterable[Any] | None]: ...


class Actor:
    """Pairs a verified `Machine` with an optional `Driver` object."""

    @overload
    def __init__(
        self,
        machine: Machine,
        driver: Driver | None = None,
        *,
        init: Any = None,
        history_limit: int = 1024,
        check_rules: bool = True,
        max_effect_steps: int = 1000,
    ) -> None: ...

    @overload
    def __init__(
        self,
        machine: Machine,
        init: Any,
        driver: Driver | None,
        *,
        history_limit: int = 1024,
        check_rules: bool = True,
        max_effect_steps: int = 1000,
    ) -> None: ...

    @overload
    def __init__(
        self,
        init: Any,
        driver: Driver | None,
        *,
        transition: TransitionFn | None = None,
        transitions: PhaseTransitions | None = None,
        phase: Callable[[Any], Any] | None = None,
        terminal: Callable[[Any], bool] | None = None,
        is_terminal: Callable[[Any], bool] | None = None,
        history_limit: int = 1024,
        check_rules: bool = True,
        max_effect_steps: int = 1000,
    ) -> None: ...

    @property
    def state(self) -> Any: ...

    @property
    def phase(self) -> Any: ...

    @property
    def is_terminal(self) -> bool: ...

    @property
    def trace(self) -> list[Any]: ...

    @property
    def driver(self) -> Any: ...

    @property
    def pending_effects(self) -> list[Any]: ...

    @property
    def pending_events(self) -> list[Any]: ...

    def step(self, event: Any) -> StepOutcome: ...

    def preview(self, event: Any) -> Preview: ...

    def commit(self, preview: Preview) -> None: ...

    def rollback(self, prev_state: Any) -> None: ...

    def validate(self, state: Any) -> None: ...

    async def run(self) -> Any: ...

    async def start(self) -> Any: ...

    def __await__(self) -> Generator[Any, None, Any]: ...


class AsyncioDriver:
    """Asyncio state-machine driver with optional periodic tick events."""

    def __init__(
        self,
        init: Any,
        transition: TransitionFn | None = None,
        *,
        transitions: PhaseTransitions | None = None,
        phase: Callable[[Any], Any] | None = None,
        terminal: Callable[[Any], bool] | None = None,
        is_terminal: Callable[[Any], bool] | None = None,
        max_effect_steps: int = 1000,
    ) -> None: ...

    @property
    def state(self) -> Any: ...

    @property
    def is_terminal(self) -> bool: ...

    def dispatch(self, event: Any) -> list[Any]: ...

    def on_tick(
        self,
        interval_seconds: float,
        make_event: Callable[[], Any],
    ) -> AsyncioDriver: ...

    async def step_async(
        self,
        event: Any,
        handle_effect: Callable[[Any], Iterable[Any] | None | Awaitable[Iterable[Any] | None]],
    ) -> None: ...

    async def run(
        self,
        queue: asyncio.Queue[Any],
        handle_effect: Callable[[Any], Iterable[Any] | None | Awaitable[Iterable[Any] | None]],
    ) -> Any: ...


class Machine:
    """Reusable state machine model bundling initial state, transition, events, phase, and rules."""

    def __init__(
        self,
        init: Any,
        transition: TransitionFn | None = None,
        events: Callable[[Any], Iterable[Any]] | Sequence[Any] | None = None,
        *,
        phase: Callable[[Any], Any] | None = None,
        phases: Iterable[Any] | None = None,
        terminal: Callable[[Any], bool] | Iterable[Any] | None = None,
        ctx: Any = None,
        state_key: Callable[[Any], Any] | None = None,
        transitions: PhaseTransitions | None = None,
    ) -> None: ...

    # Layer 0 primitives

    def assume(self, name: str, fn: PreConditionFn) -> Machine: ...

    def invariant(self, name: str, fn: InvariantFn) -> Machine: ...

    def pre(self, name: str, fn: PreConditionFn) -> Machine: ...

    def post(self, name: str, fn: PostConditionFn) -> Machine:
        """Add a transition post-condition checked on both accepted and rejected (`None`) steps."""
        ...

    def post_accepted(self, name: str, fn: PostConditionFn) -> Machine:
        """Add a transition post-condition checked only on accepted transitions (skips rejected `None` steps)."""
        ...

    def can_always_reach(self, name: str, pred: Callable[[Any], bool]) -> Machine: ...

    def count_transitions(
        self,
        name: str,
        pred: Callable[[Any, Any, Any, list[Any]], bool],
    ) -> Machine: ...

    def track_max(self, name: str, value: Callable[[Any], int]) -> Machine: ...

    def lint(self, name: str, fn: LintFn) -> Machine: ...

    # Layer 1 helpers

    def never(self, name: str, pred: Callable[[Any], bool]) -> Machine: ...

    def in_phase(self, phase: Any, name: str, pred: InvariantFn) -> Machine: ...

    def on_enter(self, phase: Any, name: str, pred: PostConditionFn) -> Machine: ...

    def on_exit(self, phase: Any, name: str, pred: PostConditionFn) -> Machine: ...

    def on_transition(
        self,
        from_phase: Any,
        to_phase: Any,
        name: str,
        pred: PostConditionFn,
    ) -> Machine: ...

    def forbid_phase(self, phase: Any) -> Machine: ...

    def forbid_transition(self, from_phase: Any, to_phase: Any) -> Machine: ...

    def no_effects_in(self, phase: Any) -> Machine: ...

    def forbid_effect_in(
        self,
        phase: Any,
        name: str,
        is_effect: Callable[[Any], bool],
    ) -> Machine: ...

    def effect_requires(
        self,
        name: str,
        is_effect: Callable[[Any], bool],
        allowed_when: Callable[[Any, Any, Any], RuleResult],
    ) -> Machine: ...

    def allow_phase_transitions(
        self,
        allowed: Callable[[Any, Any], bool]
        | Mapping[Any, Iterable[Any]]
        | Iterable[tuple[Any, Any]],
    ) -> Machine: ...

    def can_always_reach_terminal(self) -> Machine: ...

    def terminal_immutable(self) -> Machine: ...

    def require_phases(self, phases: Iterable[Any]) -> Machine: ...

    def warn_vacuous_rules(self) -> Machine: ...

    def warn_high_branching(self, max_branching: int) -> Machine: ...

    def warn_dead_events(self, events: Iterable[Any] | None = None) -> Machine: ...

    def warn_dead_ends(self) -> Machine: ...

    def state_key(self, fn: Callable[[Any], Any]) -> Machine: ...

    # Verification & runtime methods

    def verify(
        self,
        max_states: int = 10_000,
        *,
        max_depth: int | None = None,
        fuzz: bool | FuzzOptions | None = False,
        seeds: Iterable[Any] | None = None,
    ) -> VerifyReport: ...

    def graph(self, max_states: int = 10_000) -> PhaseGraph: ...

    def replay(
        self,
        trace: Iterable[Any],
        *,
        init: Any = None,
    ) -> tuple[Any, list[Any]]: ...

    def actor(
        self,
        driver: Driver | None = None,
        *,
        init: Any = None,
        history_limit: int = 1024,
        check_rules: bool = True,
        max_effect_steps: int = 1000,
    ) -> Actor: ...

    @property
    def init(self) -> Any: ...

    @property
    def ctx(self) -> Any: ...

    @property
    def transition(self) -> TransitionFn: ...

    @property
    def phase(self) -> Callable[[Any], Any]: ...

    @property
    def terminal(self) -> Callable[[Any], bool] | None: ...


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
    init: Any,
    transition: TransitionFn | None = None,
    events: Callable[[Any], Iterable[Any]] | None = None,
    phase: Callable[[Any], Any] | None = None,
    held: Callable[[Any, Any], Iterable[str]] | None = None,
    requested: Callable[[Any, Any], Iterable[str]] | None = None,
    *,
    transitions: PhaseTransitions | None = None,
    is_terminal: Callable[[Any], bool] | None = None,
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


class smt:
    """Namespace grouping Spectre's SMT symbolic inductive prover types and backends."""

    SymInt: type[SymInt]
    SymBool: type[SymBool]
    SmtProof: type[SmtProof]
    SmtReport: type[SmtReport]
    SmtConfig: type[SmtConfig]
    BuiltIn: type[BuiltIn]
    Z3: type[Z3]
    Cvc5: type[Cvc5]
