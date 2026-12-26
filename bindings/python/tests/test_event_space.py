from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Literal, Optional, Union

import pytest

from spectre import Machine, event_space


class Priority(Enum):
    LOW = "low"
    HIGH = "high"


@dataclass(frozen=True)
class Submit:
    qty: int
    express: bool
    priority: Priority


@dataclass(frozen=True)
class Cancel:
    pass


@dataclass(frozen=True)
class TaggedEvent:
    kind: Literal["a", "b"]
    flag: Optional[bool]


@dataclass(frozen=True)
class Inner:
    ok: bool


@dataclass(frozen=True)
class Outer:
    inner: Inner
    label: str


def test_auto_enumerates_enum_bool_literal_optional():
    assert event_space(Priority) == [Priority.LOW, Priority.HIGH]
    assert event_space(bool) == [False, True]
    assert event_space(Literal["x", "y"]) == ["x", "y"]
    assert event_space(Optional[bool]) == [False, True, None]


def test_enumerates_dataclass_union_and_list_with_domain_overrides():
    events = event_space(Submit | Cancel, qty=range(1, 4))
    # 3 qty * 2 express * 2 priority + 1 Cancel = 13
    assert len(events) == 13
    assert events[0] == Submit(qty=1, express=False, priority=Priority.LOW)
    assert events[11] == Submit(qty=3, express=True, priority=Priority.HIGH)
    assert events[12] == Cancel()

    # Equivalent list / Union syntax
    assert event_space([Submit, Cancel], qty=range(1, 4)) == events
    assert event_space(Union[Submit, Cancel], qty=range(1, 4)) == events


def test_enumerates_literal_optional_and_nested_dataclasses():
    tagged = event_space(TaggedEvent)
    assert tagged == [
        TaggedEvent(kind="a", flag=False),
        TaggedEvent(kind="a", flag=True),
        TaggedEvent(kind="a", flag=None),
        TaggedEvent(kind="b", flag=False),
        TaggedEvent(kind="b", flag=True),
        TaggedEvent(kind="b", flag=None),
    ]

    nested = event_space(Outer, label=["one", "two"])
    assert nested == [
        Outer(inner=Inner(ok=False), label="one"),
        Outer(inner=Inner(ok=False), label="two"),
        Outer(inner=Inner(ok=True), label="one"),
        Outer(inner=Inner(ok=True), label="two"),
    ]


def test_raises_value_error_on_unbounded_fields_empty_or_invalid_domains():
    with pytest.raises(ValueError, match="qty"):
        event_space(Submit)

    with pytest.raises(ValueError, match="unbounded"):
        event_space(int)

    with pytest.raises(ValueError, match="unbounded"):
        event_space(str)

    with pytest.raises(ValueError, match="empty"):
        event_space(Submit, qty=[])

    with pytest.raises(ValueError, match="empty"):
        event_space(Submit, qty=range(5, 1))

    with pytest.raises(ValueError, match="non-empty iterable"):
        event_space(Outer, label="abc")

    with pytest.raises(ValueError, match="unknown domain override"):
        event_space(Cancel, nonexistent=[1, 2])


def test_integrates_with_machine_verify():
    @dataclass(frozen=True)
    class SubmitOrder:
        qty: int
        express: bool

    @dataclass(frozen=True)
    class CancelOrder:
        pass

    events = event_space([SubmitOrder, CancelOrder], qty=range(1, 4))

    def transition(state, ev):
        phase = state[0]
        if phase == "Draft" and isinstance(ev, SubmitOrder):
            return (("Placed", ev.qty, ev.express), [])
        if phase != "Cancelled" and isinstance(ev, CancelOrder):
            return (("Cancelled", 0, False), [])
        return None

    report = (
        Machine(
            init=("Draft", 0, False),
            events=events,
            phase=lambda s: s[0],
            terminal=lambda s: s[0] == "Cancelled",
            transition=transition,
        )
        .invariant("qty_in_domain", lambda s: (1 <= s[1] <= 3) if s[0] == "Placed" else True)
        .terminal_immutable()
        .can_always_reach_terminal()
        .verify(100)
        .assert_ok()
    )

    assert report.ok
    assert report.exhaustive
    # Draft + 6 Placed + Cancelled = 8 states
    assert report.states_explored == 8
