from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Awaitable, Callable, Generator, Iterable, Mapping, Sequence
import inspect
from typing import Any, Literal, Protocol, Union

from .core.event_space import event_space
from .core.machine import (
    BuiltIn,
    Cvc5,
    FuzzOptions,
    LintWarning,
    Machine,
    Preview,
    SmtConfig,
    SmtReport,
    StepOutcome,
    TraceStep,
    VerifyReport,
    Violation,
    Z3,
)
from .core.smt import (
    Bool as _SmtBool,
    Enum as _SmtEnum,
    I32 as _SmtI32,
    I64 as _SmtI64,
    Int as _SmtInt,
    SmtProof,
    SmtProofBuilder,
    Step as _SmtStep,
    U32 as _SmtU32,
    U64 as _SmtU64,
    run as _smt_run,
    when as _smt_when,
    when_with as _smt_when_with,
)
from .core.system import Network, System
from .util import util
from .util.concurrency import LockOrderReport, PhaseGraph, check_lock_order

RuleResult = Union[bool, str]
TransitionFn = Callable[..., Union[tuple[Any, Iterable[Any]], None]]
ViolationKind = Literal["invariant", "pre", "post", "reachability"]
SmtStatus = Literal["proved", "counterexample", "vacuous", "unknown"]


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
    when = staticmethod(_smt_when)
    when_with = staticmethod(_smt_when_with)
    run = staticmethod(_smt_run)
    SmtProofBuilder = SmtProofBuilder
    SmtProof = SmtProof
    SmtReport = SmtReport
    SmtConfig = SmtConfig
    BuiltIn = BuiltIn
    Z3 = Z3
    Cvc5 = Cvc5


class Driver(Protocol):
    """Protocol for unverified I/O drivers passed to `Actor`."""

    def next_event(self, state: Any) -> Any: ...

    def handle(
        self, effect: Any
    ) -> Union[Iterable[Any], None, Awaitable[Union[Iterable[Any], None]]]: ...

DEFAULT_MAX_EFFECT_STEPS = 1000


def _validate_max_effect_steps(max_effect_steps: int) -> int:
    if (
        isinstance(max_effect_steps, bool)
        or not isinstance(max_effect_steps, int)
        or max_effect_steps < 0
    ):
        raise ValueError("max_effect_steps must be a non-negative integer")
    return max_effect_steps


def _resolve_transition(
    transition: Callable[[Any, Any], tuple[Any, Iterable[Any]] | None] | None,
    transitions: Mapping[Any, Callable[[Any, Any], tuple[Any, Iterable[Any]] | None]] | None,
    phase: Callable[[Any], Any] | None,
    terminal: Callable[[Any], bool] | None,
) -> Callable[[Any, Any], tuple[Any, Iterable[Any]] | None]:
    if transition is not None and transitions is not None:
        raise ValueError("pass either `transition` or `transitions`, not both")
    if transition is None and transitions is None:
        raise ValueError("pass either `transition` or `transitions`")
    if transition is not None:
        if not callable(transition):
            raise TypeError("transition must be callable")
        return transition
    assert transitions is not None
    if not isinstance(transitions, Mapping):
        raise TypeError("transitions must be a mapping of phase -> callable")
    if phase is None or not callable(phase):
        raise ValueError("`phase` callable is required when using `transitions`")
    handlers = dict(transitions)
    for key, handler in handlers.items():
        if not callable(handler):
            raise TypeError(f"transitions[{key!r}] must be callable")

    def _dispatch(state: Any, event: Any) -> tuple[Any, Iterable[Any]] | None:
        p = phase(state)
        handler = handlers.get(p)
        if handler is not None:
            return handler(state, event)
        if terminal is not None and terminal(state):
            return state, []
        raise KeyError(
            f"no transition handler registered for non-terminal phase {p!r}"
        )

    return _dispatch


class _NoOpDriver:
    def next_event(self, _state: Any) -> None:
        return None

    def handle(self, _effect: Any) -> None:
        return None


class AsyncioDriver:
    """Asyncio state-machine driver with optional periodic tick events."""

    def __init__(
        self,
        init: Any,
        transition: Callable[[Any, Any], tuple[Any, Iterable[Any]] | None] | None = None,
        *,
        transitions: Mapping[Any, Callable[[Any, Any], tuple[Any, Iterable[Any]] | None]]
        | None = None,
        phase: Callable[[Any], Any] | None = None,
        terminal: Callable[[Any], bool] | None = None,
        max_effect_steps: int = DEFAULT_MAX_EFFECT_STEPS,
    ) -> None:
        self._state = init
        self._transition = _resolve_transition(
            transition, transitions, phase, terminal
        )
        self._is_terminal = terminal
        self._max_effect_steps = _validate_max_effect_steps(max_effect_steps)
        self._tick_interval: float | None = None
        self._tick_factory: Callable[[], Any] | None = None

    @property
    def state(self) -> Any:
        return self._state

    @property
    def is_terminal(self) -> bool:
        return bool(self._is_terminal(self._state)) if self._is_terminal is not None else False

    def step(self, event: Any) -> StepOutcome:
        res = self._transition(self._state, event)
        if res is None:
            return StepOutcome(False, self._state, [])
        next_state, effects = res
        effects_list = list(effects)
        self._state = next_state
        return StepOutcome(True, next_state, effects_list)

    def step_with(self, event: Any, on_effect: Callable[[Any], Any]) -> bool:
        if not callable(on_effect):
            raise TypeError("AsyncioDriver.step_with: on_effect must be callable")
        outcome = self.step(event)
        for effect in outcome.effects:
            on_effect(effect)
        return outcome.accepted

    def on_tick(
        self,
        interval_seconds: float,
        make_event: Callable[[], Any],
    ) -> AsyncioDriver:
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        self._tick_interval = float(interval_seconds)
        self._tick_factory = make_event
        return self

    async def step_async(
        self,
        event: Any,
        handle_effect: Callable[[Any], Any],
    ) -> None:
        pending: deque[Any] = deque([event])
        effect_steps = 0
        while pending:
            if self.is_terminal:
                break
            ev = pending.popleft()
            outcome = self.step(ev)
            for effect in outcome.effects:
                result = handle_effect(effect)
                if inspect.isawaitable(result):
                    result = await result
                if result is not None and not self.is_terminal:
                    for follow_up in result:
                        if effect_steps >= self._max_effect_steps:
                            raise RuntimeError(
                                f"AsyncioDriver: max_effect_steps ({self._max_effect_steps}) exceeded; "
                                "possible runaway effect cycle"
                            )
                        effect_steps += 1
                        pending.append(follow_up)

    async def run(
        self,
        queue: asyncio.Queue[Any],
        handle_effect: Callable[[Any], Any],
    ) -> Any:
        if self.is_terminal:
            return self._state

        if self._tick_interval is None or self._tick_factory is None:
            while not self.is_terminal:
                ev = await queue.get()
                if ev is None:
                    break
                await self.step_async(ev, handle_effect)
            return self._state

        loop = asyncio.get_running_loop()
        interval = self._tick_interval
        make_event = self._tick_factory
        next_tick = loop.time() + interval

        while not self.is_terminal:
            timeout = next_tick - loop.time()
            if timeout <= 0:
                next_tick = loop.time() + interval
                ev = make_event()
            else:
                try:
                    ev = await asyncio.wait_for(queue.get(), timeout=timeout)
                except asyncio.TimeoutError:
                    next_tick = loop.time() + interval
                    ev = make_event()
                else:
                    if ev is None:
                        break
            await self.step_async(ev, handle_effect)

        return self._state


class Actor:
    """Pairs a verified `Machine` with an optional `Driver` object.

    - **Synchronous by default:** `actor = machine.actor()` lets you drive transitions
      one event at a time via `outcome = actor.step(event)` (returning a `StepOutcome`
      with `.accepted`, `.state`, and `.effects`), or transactionally with
      `preview()` / `commit()` / `rollback()`.
    - **Async loop with a `Driver`:** pass a `Driver` implementing `next_event(state)`
      and `handle(effect)` (sync or async) and run it with `await actor` or
      `await actor.run()`.
    """

    def __init__(
        self,
        *args: Any,
        init: Any = None,
        transition: Callable[[Any, Any], tuple[Any, Iterable[Any]] | None] | None = None,
        transitions: Mapping[Any, Callable[[Any, Any], tuple[Any, Iterable[Any]] | None]]
        | None = None,
        phase: Callable[[Any], Any] | None = None,
        terminal: Callable[[Any], bool] | None = None,
        history_limit: int = 1024,
        check_rules: bool = False,
        max_effect_steps: int = DEFAULT_MAX_EFFECT_STEPS,
    ) -> None:
        explicit_terminal = terminal
        core: Any = None
        if len(args) == 1 and isinstance(args[0], Machine):
            machine = args[0]
            if transition is not None or transitions is not None:
                raise ValueError(
                    "pass either a Machine or explicit transition/transitions, not both"
                )
            resolved_init = machine.init if init is None else init
            driver: Any = _NoOpDriver()
            core = machine._create_actor_core(
                resolved_init, history_limit=history_limit, check_rules=check_rules
            )
            resolved_transition = machine.transition
            resolved_phase = machine.phase if phase is None else phase
            resolved_is_terminal = (
                machine.terminal if explicit_terminal is None else explicit_terminal
            )
        elif len(args) == 2 and isinstance(args[0], Machine):
            machine, driver = args
            if transition is not None or transitions is not None:
                raise ValueError(
                    "pass either a Machine or explicit transition/transitions, not both"
                )
            resolved_init = machine.init if init is None else init
            if driver is None:
                driver = _NoOpDriver()
            core = machine._create_actor_core(
                resolved_init, history_limit=history_limit, check_rules=check_rules
            )
            resolved_transition = machine.transition
            resolved_phase = machine.phase if phase is None else phase
            resolved_is_terminal = (
                machine.terminal if explicit_terminal is None else explicit_terminal
            )
        elif len(args) == 3 and isinstance(args[0], Machine):
            machine, pos_init, driver = args
            if transition is not None or transitions is not None:
                raise ValueError(
                    "pass either a Machine or explicit transition/transitions, not both"
                )
            if pos_init is not None and init is not None:
                raise ValueError(
                    "pass init either positionally or as a keyword argument, not both"
                )
            resolved_init = (
                pos_init
                if pos_init is not None
                else (init if init is not None else machine.init)
            )
            if driver is None:
                driver = _NoOpDriver()
            core = machine._create_actor_core(
                resolved_init, history_limit=history_limit, check_rules=check_rules
            )
            resolved_transition = machine.transition
            resolved_phase = machine.phase if phase is None else phase
            resolved_is_terminal = (
                machine.terminal if explicit_terminal is None else explicit_terminal
            )
        elif len(args) == 2:
            if init is not None:
                raise ValueError(
                    "pass init either positionally or as a keyword argument, not both"
                )
            resolved_init, driver = args
            if driver is None:
                driver = _NoOpDriver()
            resolved_transition = _resolve_transition(
                transition, transitions, phase, explicit_terminal
            )
            resolved_phase = phase
            resolved_is_terminal = explicit_terminal
        else:
            raise TypeError(
                "Actor expects (machine, driver=None), (machine, init, driver), or "
                "(init, driver, *, transition=... | transitions=...)"
            )

        if not callable(getattr(driver, "next_event", None)):
            raise TypeError("driver must define a callable `next_event(state)` method")
        if not callable(getattr(driver, "handle", None)):
            raise TypeError("driver must define a callable `handle(effect)` method")
        on_commit = getattr(driver, "on_commit", None)
        if on_commit is not None and not callable(on_commit):
            raise TypeError("driver.on_commit must be callable")
        self._max_effect_steps = _validate_max_effect_steps(max_effect_steps)

        self._core = core
        self._state = resolved_init
        self._trace: list[Any] = []
        self._history_limit = history_limit
        self._driver = driver
        self._transition = resolved_transition
        self._phase = resolved_phase
        self._is_terminal = resolved_is_terminal
        self._pending_effects: deque[Any] = deque()
        self._pending_events: deque[Any] = deque()
        self._running: bool = False

    @property
    def state(self) -> Any:
        if self._core is not None:
            return self._core.state
        return self._state

    @property
    def phase(self) -> Any:
        if self._core is not None:
            return (
                self._phase(self._core.state)
                if self._phase is not None
                else self._core.phase
            )
        return self._phase(self._state) if self._phase is not None else None

    @property
    def is_terminal(self) -> bool:
        st = self.state
        return bool(self._is_terminal(st)) if self._is_terminal is not None else False

    @property
    def trace(self) -> list[Any]:
        if self._core is not None:
            return self._core.trace
        return list(self._trace)

    @property
    def driver(self) -> Any:
        return self._driver

    @property
    def pending_effects(self) -> list[Any]:
        return list(self._pending_effects)

    @property
    def pending_events(self) -> list[Any]:
        return list(self._pending_events)

    def _record_trace(self, event: Any) -> None:
        if self._history_limit > 0:
            if len(self._trace) >= self._history_limit:
                del self._trace[: len(self._trace) - self._history_limit + 1]
            self._trace.append(event)

    def step(self, event: Any) -> StepOutcome:
        if self._running:
            raise RuntimeError("cannot mutate Actor while run() is in progress")
        if self._core is not None:
            return self._core.step(event)
        res = self._transition(self._state, event)
        if res is None:
            self._record_trace(event)
            return StepOutcome(False, self._state, [])
        next_state, effects = res
        effects_list = list(effects)
        self._state = next_state
        self._record_trace(event)
        return StepOutcome(True, next_state, effects_list)

    def step_with(self, event: Any, on_effect: Callable[[Any], Any]) -> bool:
        if not callable(on_effect):
            raise TypeError("Actor.step_with: on_effect must be callable")
        outcome = self.step(event)
        for effect in outcome.effects:
            on_effect(effect)
        return outcome.accepted

    def preview(self, event: Any) -> Preview:
        if self._core is not None:
            return self._core.preview(event)
        raise RuntimeError("Actor.preview() requires an Actor created from a Machine")

    def commit(self, preview: Preview) -> None:
        if self._running:
            raise RuntimeError("cannot mutate Actor while run() is in progress")
        if self._core is not None:
            self._core.commit(preview)
            return
        raise RuntimeError("Actor.commit() requires an Actor created from a Machine")

    def rollback(self, prev_state: Any) -> None:
        if self._running:
            raise RuntimeError("cannot mutate Actor while run() is in progress")
        self._pending_effects.clear()
        self._pending_events.clear()
        if self._core is not None:
            self._core.rollback(prev_state)
            return
        self._state = prev_state
        self._trace.clear()

    def validate(self, state: Any) -> None:
        if self._core is not None:
            self._core.validate(state)

    async def _drain(self, initial_event: Any = None, *, has_event: bool = False) -> None:
        if has_event:
            self._pending_events.append(initial_event)
        effect_steps = 0
        on_commit = getattr(self._driver, "on_commit", None)

        while True:
            while self._pending_effects:
                effect = self._pending_effects.popleft()
                result = self._driver.handle(effect)
                if inspect.isawaitable(result):
                    result = await result
                if result is not None and not self.is_terminal:
                    follow_ups = list(result)
                    self._pending_events.extend(follow_ups)
                    effect_steps += len(follow_ups)
                    if effect_steps > self._max_effect_steps:
                        raise RuntimeError(
                            f"Actor: max_effect_steps ({self._max_effect_steps}) exceeded; "
                            "possible runaway effect cycle"
                        )

            if not self._pending_events or self.is_terminal:
                break

            current_ev = self._pending_events[0]
            if self._core is not None:
                try:
                    prev = self._core.preview(current_ev)
                except Exception:
                    self._pending_events.popleft()
                    raise
                if not prev.accepted:
                    self._core.commit(prev)
                    self._pending_events.popleft()
                    continue
                next_state = prev.next
                effects_list = list(prev.effects)
                if on_commit is not None:
                    commit_res = on_commit(next_state, effects_list)
                    if inspect.isawaitable(commit_res):
                        await commit_res
                self._core.commit(prev)
                self._pending_events.popleft()
                self._pending_effects.extend(effects_list)
            else:
                try:
                    res = self._transition(self._state, current_ev)
                except Exception:
                    self._pending_events.popleft()
                    raise
                if res is None:
                    self._record_trace(current_ev)
                    self._pending_events.popleft()
                    continue
                next_state, effects = res
                effects_list = list(effects)
                if on_commit is not None:
                    commit_res = on_commit(next_state, effects_list)
                    if inspect.isawaitable(commit_res):
                        await commit_res
                self._state = next_state
                self._record_trace(current_ev)
                self._pending_events.popleft()
                self._pending_effects.extend(effects_list)

    async def run(self) -> Any:
        if self._running:
            raise RuntimeError("Actor.run() is already in progress")
        self._running = True
        try:
            if self._pending_effects or self._pending_events:
                await self._drain(has_event=False)

            while not self.is_terminal:
                ev = self._driver.next_event(self.state)
                if inspect.isawaitable(ev):
                    ev = await ev
                if ev is None:
                    break

                await self._drain(ev, has_event=True)

            return self.state
        finally:
            self._running = False

    def __await__(self) -> Generator[Any, None, Any]:
        return self.run().__await__()


__all__ = [
    "Actor",
    "AsyncioDriver",
    "BuiltIn",
    "Cvc5",
    "Driver",
    "FuzzOptions",
    "LintWarning",
    "LockOrderReport",
    "Machine",
    "Network",
    "PhaseGraph",
    "Preview",
    "RuleResult",
    "SmtConfig",
    "SmtProof",
    "SmtProofBuilder",
    "SmtReport",
    "SmtStatus",
    "StepOutcome",
    "System",
    "TraceStep",
    "TransitionFn",
    "VerifyReport",
    "Violation",
    "ViolationKind",
    "Z3",
    "check_lock_order",
    "event_space",
    "smt",
    "util",
]
