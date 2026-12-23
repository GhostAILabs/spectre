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
    """Summary returned by `Model.verify`."""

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
    """Directed graph of coarse machine phases extracted via `Model.graph`."""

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


class Preview:
    """Result of a non-mutating `Runner.preview(event)` evaluation."""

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


class Runner:
    """Stateful, rule-checked runner created via `Model.runner()`."""

    @property
    def state(self) -> Any: ...

    @property
    def phase(self) -> Any: ...

    @property
    def trace(self) -> list[Any]: ...

    def step(self, event: Any) -> tuple[Any, list[Any]]: ...

    def preview(self, event: Any) -> Preview: ...

    def commit(self, preview: Preview) -> None: ...

    def rollback(self, prev_state: Any) -> None: ...

    def validate(self, state: Any) -> None: ...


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
    """Pairs a verified state machine (or `Model`) with a `Driver` object."""

    @overload
    def __init__(
        self,
        model: Model,
        driver: Driver | None = None,
        *,
        max_effect_steps: int = 1000,
    ) -> None: ...

    @overload
    def __init__(
        self,
        model: Model,
        init: Any,
        driver: Driver | None,
        *,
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
        max_effect_steps: int = 1000,
    ) -> None: ...

    @property
    def state(self) -> Any: ...

    @property
    def phase(self) -> Any: ...

    @property
    def is_terminal(self) -> bool: ...

    @property
    def driver(self) -> Any: ...

    @property
    def pending_effects(self) -> list[Any]: ...

    @property
    def pending_events(self) -> list[Any]: ...

    async def run(self) -> Any: ...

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


class Model:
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

    def invariant(self, name: str, fn: InvariantFn) -> Model: ...

    def pre(self, name: str, fn: PreConditionFn) -> Model: ...

    def post(self, name: str, fn: PostConditionFn) -> Model: ...

    def can_always_reach(self, name: str, pred: Callable[[Any], bool]) -> Model: ...

    def count_transitions(
        self,
        name: str,
        pred: Callable[[Any, Any, Any, list[Any]], bool],
    ) -> Model: ...

    def track_max(self, name: str, value: Callable[[Any], int]) -> Model: ...

    def lint(self, name: str, fn: LintFn) -> Model: ...

    # Layer 1 helpers

    def never(self, name: str, pred: Callable[[Any], bool]) -> Model: ...

    def in_phase(self, phase: Any, name: str, pred: InvariantFn) -> Model: ...

    def on_enter(self, phase: Any, name: str, pred: PostConditionFn) -> Model: ...

    def on_exit(self, phase: Any, name: str, pred: PostConditionFn) -> Model: ...

    def on_transition(
        self,
        from_phase: Any,
        to_phase: Any,
        name: str,
        pred: PostConditionFn,
    ) -> Model: ...

    def forbid_phase(self, phase: Any) -> Model: ...

    def forbid_transition(self, from_phase: Any, to_phase: Any) -> Model: ...

    def no_effects_in(self, phase: Any) -> Model: ...

    def forbid_effect_in(
        self,
        phase: Any,
        name: str,
        is_effect: Callable[[Any], bool],
    ) -> Model: ...

    def effect_requires(
        self,
        name: str,
        is_effect: Callable[[Any], bool],
        allowed_when: Callable[[Any, Any, Any], RuleResult],
    ) -> Model: ...

    def allow_phase_transitions(
        self,
        allowed: Callable[[Any, Any], bool]
        | Mapping[Any, Iterable[Any]]
        | Iterable[tuple[Any, Any]],
    ) -> Model: ...

    def can_always_reach_terminal(self) -> Model: ...

    def terminal_immutable(self) -> Model: ...

    def require_phases(self, phases: Iterable[Any]) -> Model: ...

    def warn_vacuous_rules(self) -> Model: ...

    def warn_high_branching(self, max_branching: int) -> Model: ...

    def warn_dead_events(self, events: Iterable[Any] | None = None) -> Model: ...

    def warn_dead_ends(self) -> Model: ...

    def state_key(self, fn: Callable[[Any], Any]) -> Model: ...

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

    def runner(
        self,
        init: Any = None,
        *,
        history_limit: int = 1024,
        check_rules: bool = True,
    ) -> Runner: ...

    def actor(
        self,
        driver: Driver | None = None,
        *,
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
