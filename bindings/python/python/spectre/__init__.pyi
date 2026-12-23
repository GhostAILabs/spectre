from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Generator, Iterable, Mapping, Sequence
from typing import Any, Literal, Protocol, TypedDict, overload

RuleResult = bool | str
TransitionFn = Callable[[Any, Any], tuple[Any, Iterable[Any]]]
PhaseTransitions = Mapping[Any, TransitionFn]
InvariantFn = Callable[[Any], RuleResult]
PreConditionFn = Callable[[Any, Any], RuleResult]
PostConditionFn = Callable[[Any, Any, Any, list[Any]], RuleResult]
LintFn = Callable[[VerifyReport], RuleResult]

RuleCollection = (
    Mapping[str, Callable[..., RuleResult]]
    | Sequence[tuple[str, Callable[..., RuleResult]] | Callable[..., RuleResult]]
    | Callable[..., RuleResult]
)

ViolationKind = Literal["invariant", "pre_condition", "post_condition", "liveness"]

PhaseInvariantCollection = (
    Mapping[
        Any,
        Mapping[str, InvariantFn]
        | Sequence[tuple[str, InvariantFn] | InvariantFn]
        | InvariantFn,
    ]
    | Sequence[tuple[Any, str, InvariantFn]]
)

PhasePostCollection = (
    Mapping[
        Any,
        Mapping[str, PostConditionFn]
        | Sequence[tuple[str, PostConditionFn] | PostConditionFn]
        | PostConditionFn,
    ]
    | Sequence[tuple[Any, str, PostConditionFn]]
)

TransitionPostCollection = (
    Mapping[
        tuple[Any, Any],
        Mapping[str, PostConditionFn]
        | Sequence[tuple[str, PostConditionFn] | PostConditionFn]
        | PostConditionFn,
    ]
    | Sequence[tuple[Any, Any, str, PostConditionFn]]
)


class FuzzConfigDict(TypedDict, total=False):
    iterations: int
    max_steps: int
    rng_seed: int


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
    """Summary returned by verify."""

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

    def assert_ok(self, *, exhaustive: bool = False) -> VerifyReport: ...

    def __str__(self) -> str: ...


class Runner:
    """Stateful, rule-checked runner created via `Model.runner(init)`."""

    @property
    def state(self) -> Any: ...

    @property
    def phase(self) -> Any: ...

    @property
    def trace(self) -> list[Any]: ...

    def step(self, event: Any) -> tuple[Any, list[Any]]: ...


class Driver(Protocol):
    """Protocol for unverified I/O drivers passed to `Actor`."""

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
        init: Any,
        driver: Driver,
        *,
        max_effect_steps: int = 1000,
    ) -> None: ...

    @overload
    def __init__(
        self,
        init: Any,
        driver: Driver,
        *,
        transition: TransitionFn | None = None,
        transitions: PhaseTransitions | None = None,
        phase: Callable[[Any], Any] | None = None,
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
        is_terminal: Callable[[Any], bool] | None = None,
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
    """Reusable state machine model bundling transition, events, phase, and rules."""

    def __init__(
        self,
        transition: TransitionFn | None = None,
        events: Callable[[Any], Iterable[Any]] | Sequence[Any] | None = None,
        phase: Callable[[Any], Any] | None = None,
        *,
        transitions: PhaseTransitions | None = None,
        phases: Iterable[Any] | None = None,
        is_terminal: Callable[[Any], bool] | None = None,
        invariants: Mapping[str, InvariantFn]
        | Sequence[tuple[str, InvariantFn] | InvariantFn]
        | InvariantFn
        | None = None,
        pre: Mapping[str, PreConditionFn]
        | Sequence[tuple[str, PreConditionFn] | PreConditionFn]
        | PreConditionFn
        | None = None,
        post: Mapping[str, PostConditionFn]
        | Sequence[tuple[str, PostConditionFn] | PostConditionFn]
        | PostConditionFn
        | None = None,
        in_phase: PhaseInvariantCollection | None = None,
        on_enter: PhasePostCollection | None = None,
        on_exit: PhasePostCollection | None = None,
        on_transition: TransitionPostCollection | None = None,
        terminal_immutable: bool = False,
        can_always_reach_terminal: bool = False,
        require_phases: Iterable[Any] | None = None,
        warn_vacuous_rules: bool = False,
        warn_high_branching: int | None = None,
        warn_dead_events: bool = False,
        state_key: Callable[[Any], Any] | None = None,
        ignore: Sequence[str] | None = None,
    ) -> None: ...

    def in_phase(self, phase: Any, name: str, check: InvariantFn) -> Model: ...

    def on_enter(self, phase: Any, name: str, check: PostConditionFn) -> Model: ...

    def on_exit(self, phase: Any, name: str, check: PostConditionFn) -> Model: ...

    def on_transition(
        self,
        from_phase: Any,
        to_phase: Any,
        name: str,
        check: PostConditionFn,
    ) -> Model: ...

    def never(self, name: str, pred: Callable[[Any], bool]) -> Model: ...

    def forbid_phase(self, phase: Any) -> Model: ...

    def forbid_transition(self, from_phase: Any, to_phase: Any) -> Model: ...

    def no_effects_in(self, phase: Any) -> Model: ...

    def forbid_effect_in(
        self,
        phase: Any,
        name: str,
        pred: Callable[[Any], bool],
    ) -> Model: ...

    def effect_requires(
        self,
        name: str,
        is_effect: Callable[[Any], bool],
        allowed_when: Callable[[Any, Any, Any], RuleResult],
    ) -> Model: ...

    def terminal_immutable(self) -> Model: ...

    def require_phases(self, phases: Iterable[Any]) -> Model: ...

    def can_always_reach_terminal(self) -> Model: ...

    def can_always_reach(self, name: str, pred: Callable[[Any], bool]) -> Model: ...

    def count_transitions(
        self,
        name: str,
        pred: Callable[[Any, Any, Any, list[Any]], bool],
    ) -> Model: ...

    def track_max(self, name: str, metric: Callable[[Any], int]) -> Model: ...

    def warn_vacuous_rules(self) -> Model: ...

    def warn_high_branching(self, limit: int) -> Model: ...

    def warn_dead_events(self) -> Model: ...

    def state_key(self, fn: Callable[[Any], Any]) -> Model: ...

    def check(
        self,
        init: Any,
        max_states: int = 10_000,
        *,
        require_phases: Iterable[Any] | None = None,
    ) -> VerifyReport: ...

    def verify(
        self,
        init: Any = None,
        *,
        seeds: Iterable[Any] | None = None,
        max_states: int = 10_000,
        max_depth: int | None = None,
        fuzz: bool | FuzzOptions | FuzzConfigDict | None = True,
        require_phases: Iterable[Any] | None = None,
        warn_dead_ends: bool = False,
        warn_vacuous_rules: bool | None = None,
        warn_high_branching: int | None = None,
        warn_dead_events: bool | None = None,
        lints: Mapping[str, LintFn]
        | Sequence[tuple[str, LintFn] | LintFn]
        | LintFn
        | None = None,
        can_always_reach_terminal: bool | None = None,
        state_key: Callable[[Any], Any] | None = None,
        ignore: Sequence[str] | None = None,
    ) -> VerifyReport: ...

    @property
    def transition(self) -> TransitionFn: ...

    @property
    def phase(self) -> Callable[[Any], Any]: ...

    @property
    def is_terminal(self) -> Callable[[Any], bool] | None: ...

    def actor(
        self,
        init: Any,
        driver: Driver,
        *,
        max_effect_steps: int = 1000,
    ) -> Actor: ...

    def runner(self, init: Any) -> Runner: ...

    def replay(self, init: Any, trace: Iterable[Any]) -> tuple[Any, list[Any]]: ...


def verify(
    init: Any = None,
    *,
    seeds: Iterable[Any] | None = None,
    transition: TransitionFn | None = None,
    transitions: PhaseTransitions | None = None,
    events: Callable[[Any], Iterable[Any]],
    phase: Callable[[Any], Any],
    invariants: Mapping[str, InvariantFn]
    | Sequence[tuple[str, InvariantFn] | InvariantFn]
    | InvariantFn
    | None = None,
    pre: Mapping[str, PreConditionFn]
    | Sequence[tuple[str, PreConditionFn] | PreConditionFn]
    | PreConditionFn
    | None = None,
    post: Mapping[str, PostConditionFn]
    | Sequence[tuple[str, PostConditionFn] | PostConditionFn]
    | PostConditionFn
    | None = None,
    in_phase: PhaseInvariantCollection | None = None,
    on_enter: PhasePostCollection | None = None,
    on_exit: PhasePostCollection | None = None,
    on_transition: TransitionPostCollection | None = None,
    can_always_reach_terminal: bool = False,
    is_terminal: Callable[[Any], bool] | None = None,
    max_states: int = 10_000,
    max_depth: int | None = None,
    fuzz: bool | FuzzOptions | FuzzConfigDict | None = True,
    require_phases: Iterable[Any] | None = None,
    warn_dead_ends: bool = False,
    warn_vacuous_rules: bool = False,
    warn_high_branching: int | None = None,
    warn_dead_events: bool = False,
    lints: Mapping[str, LintFn]
    | Sequence[tuple[str, LintFn] | LintFn]
    | LintFn
    | None = None,
    state_key: Callable[[Any], Any] | None = None,
    ignore: Sequence[str] | None = None,
) -> VerifyReport:
    """Verify a state machine from `init` and/or `seeds`.

    Runs bounded BFS first; if BFS hits its state/depth bound and `fuzz` is enabled,
    continues with deterministic random-walk fuzzing and automatic trace shrinking.
    Pass `fuzz=False` or `fuzz=None` for exhaustive-only BFS.
    """
    ...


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
