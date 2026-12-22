from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any, Literal

RuleResult = bool | str | None
InvariantFn = Callable[[Any], RuleResult]
PreConditionFn = Callable[[Any, Any], RuleResult]
PostConditionFn = Callable[[Any, Any, Any, list[Any]], RuleResult]

RuleCollection = (
    Mapping[str, Callable[..., RuleResult]]
    | Sequence[tuple[str, Callable[..., RuleResult]] | Callable[..., RuleResult]]
    | Callable[..., RuleResult]
)

ViolationKind = Literal["invariant", "pre_condition", "post_condition"]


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


class VerifyReport:
    """Summary returned by verify_bfs and verify_hybrid."""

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
    def violation(self) -> Violation | None: ...


def verify_bfs(
    init: Any,
    transition: Callable[[Any, Any], tuple[Any, Iterable[Any]]],
    events: Callable[[Any], Iterable[Any]],
    phase: Callable[[Any], Any],
    *,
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
    is_terminal: Callable[[Any], bool] | None = None,
    max_states: int = 10_000,
    max_depth: int | None = None,
) -> VerifyReport:
    """Explore reachable states via bounded breadth-first search."""
    ...


def verify_hybrid(
    init: Any,
    transition: Callable[[Any, Any], tuple[Any, Iterable[Any]]],
    events: Callable[[Any], Iterable[Any]],
    phase: Callable[[Any], Any],
    *,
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
    is_terminal: Callable[[Any], bool] | None = None,
    max_states: int = 5_000,
    max_depth: int | None = None,
    seed: int = 0x5EED,
    iterations: int = 200,
    max_steps: int = 64,
) -> VerifyReport:
    """Run bounded BFS followed by deterministic coverage-guided fuzzing and trace shrinking."""
    ...


def check_deadlock_free(
    init: Any,
    transition: Callable[[Any, Any], tuple[Any, Iterable[Any]]],
    events: Callable[[Any], Iterable[Any]],
    phase: Callable[[Any], Any],
    held: Callable[[Any, Any], Iterable[str]],
    requested: Callable[[Any, Any], Iterable[str]],
    *,
    max_states: int = 10_000,
) -> list[str] | None:
    """Verify resource acquisition order is acyclic; returns None or the cycle path."""
    ...
