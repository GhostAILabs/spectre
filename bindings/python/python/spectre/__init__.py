from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Callable, Generator, Iterable, Mapping
import inspect
from typing import Any

from ._native import (
    FuzzOptions,
    LintWarning,
    LockOrderReport,
    Model,
    Runner,
    TraceStep,
    VerifyReport,
    Violation,
    check_lock_order,
    verify,
)


def _resolve_transition(
    transition: Callable[[Any, Any], tuple[Any, Iterable[Any]]] | None,
    transitions: Mapping[Any, Callable[[Any, Any], tuple[Any, Iterable[Any]]]] | None,
    phase: Callable[[Any], Any] | None,
    is_terminal: Callable[[Any], bool] | None,
) -> Callable[[Any, Any], tuple[Any, Iterable[Any]]]:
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

    def _dispatch(state: Any, event: Any) -> tuple[Any, Iterable[Any]]:
        p = phase(state)
        handler = handlers.get(p)
        if handler is not None:
            return handler(state, event)
        if is_terminal is not None and is_terminal(state):
            return state, []
        raise KeyError(
            f"no transition handler registered for non-terminal phase {p!r}"
        )

    return _dispatch


class AsyncioDriver:
    """Asyncio state-machine driver with optional periodic tick events."""

    def __init__(
        self,
        init: Any,
        transition: Callable[[Any, Any], tuple[Any, Iterable[Any]]] | None = None,
        *,
        transitions: Mapping[Any, Callable[[Any, Any], tuple[Any, Iterable[Any]]]]
        | None = None,
        phase: Callable[[Any], Any] | None = None,
        is_terminal: Callable[[Any], bool] | None = None,
    ) -> None:
        self._state = init
        self._transition = _resolve_transition(
            transition, transitions, phase, is_terminal
        )
        self._is_terminal = is_terminal
        self._tick_interval: float | None = None
        self._tick_factory: Callable[[], Any] | None = None

    @property
    def state(self) -> Any:
        return self._state

    @property
    def is_terminal(self) -> bool:
        return bool(self._is_terminal(self._state)) if self._is_terminal is not None else False

    def dispatch(self, event: Any) -> list[Any]:
        next_state, effects = self._transition(self._state, event)
        self._state = next_state
        return list(effects)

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
        while pending:
            if self.is_terminal:
                break
            ev = pending.popleft()
            effects = self.dispatch(ev)
            for effect in effects:
                result = handle_effect(effect)
                if inspect.isawaitable(result):
                    result = await result
                if result is not None:
                    pending.extend(result)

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


DEFAULT_MAX_EFFECT_STEPS = 1000


class Actor:
    """Pairs a verified state machine (or `Model`) with a `Driver` object.

    A driver is any object with `next_event(state)` and `handle(effect)` methods
    (either synchronous or `async`). `Actor` implements `__await__`, so you can
    run it with either `await actor.run()` or `await actor`.
    """

    def __init__(
        self,
        *args: Any,
        transition: Callable[[Any, Any], tuple[Any, Iterable[Any]]] | None = None,
        transitions: Mapping[Any, Callable[[Any, Any], tuple[Any, Iterable[Any]]]]
        | None = None,
        phase: Callable[[Any], Any] | None = None,
        is_terminal: Callable[[Any], bool] | None = None,
        max_effect_steps: int = DEFAULT_MAX_EFFECT_STEPS,
    ) -> None:
        if len(args) == 3 and isinstance(args[0], Model):
            model, init, driver = args
            if transition is not None or transitions is not None:
                raise ValueError(
                    "pass either a Model or explicit transition/transitions, not both"
                )
            resolved_transition = model.transition
            resolved_phase = model.phase if phase is None else phase
            resolved_is_terminal = (
                model.is_terminal if is_terminal is None else is_terminal
            )
        elif len(args) == 2:
            init, driver = args
            resolved_transition = _resolve_transition(
                transition, transitions, phase, is_terminal
            )
            resolved_phase = phase
            resolved_is_terminal = is_terminal
        else:
            raise TypeError(
                "Actor expects (model, init, driver) or "
                "(init, driver, *, transition=... | transitions=...)"
            )

        if not callable(getattr(driver, "next_event", None)):
            raise TypeError("driver must define a callable `next_event(state)` method")
        if not callable(getattr(driver, "handle", None)):
            raise TypeError("driver must define a callable `handle(effect)` method")
        if (
            isinstance(max_effect_steps, bool)
            or not isinstance(max_effect_steps, int)
            or max_effect_steps < 0
        ):
            raise ValueError("max_effect_steps must be a non-negative integer")

        self._state = init
        self._driver = driver
        self._transition = resolved_transition
        self._phase = resolved_phase
        self._is_terminal = resolved_is_terminal
        self._max_effect_steps = max_effect_steps

    @property
    def state(self) -> Any:
        return self._state

    @property
    def phase(self) -> Any:
        return self._phase(self._state) if self._phase is not None else None

    @property
    def is_terminal(self) -> bool:
        return (
            bool(self._is_terminal(self._state))
            if self._is_terminal is not None
            else False
        )

    @property
    def driver(self) -> Any:
        return self._driver

    async def run(self) -> Any:
        while not self.is_terminal:
            ev = self._driver.next_event(self._state)
            if inspect.isawaitable(ev):
                ev = await ev
            if ev is None:
                break

            pending: deque[Any] = deque([ev])
            effect_steps = 0
            while pending:
                if self.is_terminal:
                    break
                current_ev = pending.popleft()
                next_state, effects = self._transition(self._state, current_ev)
                self._state = next_state
                for effect in effects:
                    result = self._driver.handle(effect)
                    if inspect.isawaitable(result):
                        result = await result
                    if result is not None and not self.is_terminal:
                        for follow_up in result:
                            if effect_steps >= self._max_effect_steps:
                                raise RuntimeError(
                                    f"Actor: max_effect_steps ({self._max_effect_steps}) exceeded; "
                                    "possible runaway effect cycle"
                                )
                            effect_steps += 1
                            pending.append(follow_up)

        return self._state

    def __await__(self) -> Generator[Any, None, Any]:
        return self.run().__await__()


__all__ = [
    "Actor",
    "AsyncioDriver",
    "FuzzOptions",
    "LintWarning",
    "LockOrderReport",
    "Model",
    "Runner",
    "TraceStep",
    "VerifyReport",
    "Violation",
    "check_lock_order",
    "verify",
]
