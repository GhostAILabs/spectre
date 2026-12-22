from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Callable, Iterable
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


class AsyncioDriver:
    """Asyncio state-machine driver with optional periodic tick events."""

    def __init__(
        self,
        init: Any,
        transition: Callable[[Any, Any], tuple[Any, Iterable[Any]]],
        *,
        is_terminal: Callable[[Any], bool] | None = None,
    ) -> None:
        self._state = init
        self._transition = transition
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


__all__ = [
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
