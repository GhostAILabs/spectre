"""Warehouse inventory management state machine (Python).

Proves:
- Stock always stays within warehouse capacity (`0 <= stock <= MAX_STOCK`).
- Phase labels (`Empty`, `InStock`, `Full`, `Closed`) match the concrete stock count.
- `Dispatched` effects are only emitted on `Ship` when stock is positive (never when `Empty`).
- `Closed` is terminal and immutable, and every reachable state can reach `Closed`.
- An intentionally buggy `Restock` guard (`stock <= MAX_STOCK`) is caught with a minimal counterexample.
"""

from __future__ import annotations

import asyncio
import pathlib
import sys

try:
    import spectre
except ImportError:
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "bindings/python/python"))
    import spectre

MAX_STOCK = 10
ALL_PHASES = ("Empty", "InStock", "Full", "Closed")
EVENTS = ("Restock", "Ship", "Reserve", "ClearWarehouse", "CloseWarehouse")


def make_warehouse(stock: int = 0) -> dict:
    return {"stock": stock, "closed": False}


def phase_of(state: dict) -> str:
    if state["closed"]:
        return "Closed"
    if state["stock"] == 0:
        return "Empty"
    if state["stock"] >= MAX_STOCK:
        return "Full"
    return "InStock"


def is_terminal(state: dict) -> bool:
    return state["closed"]


def transition(state: dict, ev: str, *, allow_overflow: bool = False) -> tuple[dict, list[str]] | None:
    if state["closed"]:
        return None
    stock = state["stock"]
    if ev == "Restock":
        can_restock = stock <= MAX_STOCK if allow_overflow else stock < MAX_STOCK
        if can_restock:
            return {**state, "stock": stock + 1}, []
        return None
    if ev == "Ship" and stock > 0:
        return {**state, "stock": stock - 1}, ["Dispatched"]
    if ev == "Reserve" and stock >= 1:
        return {**state, "stock": stock - 1}, ["Reserved"]
    if ev == "ClearWarehouse":
        return {**state, "stock": 0}, (["Cleared"] if stock > 0 else [])
    if ev == "CloseWarehouse" and stock == 0:
        return {"stock": 0, "closed": True}, []
    return None


def make_model(*, allow_overflow: bool = False) -> spectre.Machine:
    return (
        spectre.Machine(
            make_warehouse(0),
            transition=lambda s, ev: transition(s, ev, allow_overflow=allow_overflow),
            events=lambda _s: EVENTS,
            phase=phase_of,
            phases=ALL_PHASES,
            terminal=is_terminal,
        )
        .invariant(
            "stock stays within warehouse capacity",
            lambda s: 0 <= s["stock"] <= MAX_STOCK,
        )
        .in_phase("Empty", "empty warehouse has zero stock", lambda s: s["stock"] == 0)
        .in_phase("Full", "full warehouse is at max capacity", lambda s: s["stock"] == MAX_STOCK)
        .forbid_effect_in(
            "Empty",
            "empty warehouse never dispatches",
            lambda fx: fx == "Dispatched",
        )
        .effect_requires(
            "Dispatched only on Ship with positive stock",
            lambda fx: fx == "Dispatched",
            lambda prev, ev, nxt: ev == "Ship" and prev["stock"] > 0 and nxt["stock"] == prev["stock"] - 1,
        )
        .terminal_immutable()
        .can_always_reach_terminal()
        .require_phases(ALL_PHASES)
    )


MODEL = make_model(allow_overflow=False)
BUGGY_MODEL = make_model(allow_overflow=True)


class WarehouseDriver:
    def __init__(self, script: list[str]) -> None:
        self._events = iter(script)
        self.effects: list[str] = []

    def next_event(self, _state: dict) -> str | None:
        return next(self._events, None)

    def handle(self, effect: str) -> None:
        self.effects.append(effect)


async def main() -> None:
    report = MODEL.verify(1_000).assert_ok()
    assert report.phases_reached == len(ALL_PHASES)
    print(f"PASS [Inventory Management]: {report.format_compact()}")

    buggy_report = BUGGY_MODEL.verify(1_000)
    assert not buggy_report.ok
    assert buggy_report.violation is not None
    assert buggy_report.violation.rule == "stock stays within warehouse capacity"
    assert len(buggy_report.violation.trace) == MAX_STOCK + 1
    print(f"EXPECTED FAIL [Off-by-One Restock]: {buggy_report.format_compact()}")

    script = ["Restock", "Restock", "Reserve", "Ship", "Ship", "CloseWarehouse", "Restock"]
    driver = WarehouseDriver(script)
    final_state = await MODEL.actor(driver)
    assert final_state == {"stock": 0, "closed": True}
    assert driver.effects == ["Reserved", "Dispatched"]
    print(f"Actor finished: {phase_of(final_state)} (effects={driver.effects})")


if __name__ == "__main__":
    asyncio.run(main())
