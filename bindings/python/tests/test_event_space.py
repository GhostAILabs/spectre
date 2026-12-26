from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import sys
from typing import Literal, Optional, Union
import unittest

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


class TestEventSpace(unittest.TestCase):
    def test_auto_enumerates_enum_bool_literal_optional(self) -> None:
        self.assertEqual(event_space(Priority), [Priority.LOW, Priority.HIGH])
        self.assertEqual(event_space(bool), [False, True])
        self.assertEqual(event_space(Literal["x", "y"]), ["x", "y"])
        self.assertEqual(event_space(Optional[bool]), [False, True, None])

    def test_enumerates_dataclass_union_and_list_with_domain_overrides(self) -> None:
        events = event_space(Union[Submit, Cancel], qty=range(1, 4))
        # 3 qty * 2 express * 2 priority + 1 Cancel = 13
        self.assertEqual(len(events), 13)
        self.assertEqual(events[0], Submit(qty=1, express=False, priority=Priority.LOW))
        self.assertEqual(events[11], Submit(qty=3, express=True, priority=Priority.HIGH))
        self.assertEqual(events[12], Cancel())

        self.assertEqual(event_space([Submit, Cancel], qty=range(1, 4)), events)
        if sys.version_info >= (3, 10):
            self.assertEqual(event_space(Submit | Cancel, qty=range(1, 4)), events)

    def test_enumerates_literal_optional_and_nested_dataclasses(self) -> None:
        tagged = event_space(TaggedEvent)
        self.assertEqual(
            tagged,
            [
                TaggedEvent(kind="a", flag=False),
                TaggedEvent(kind="a", flag=True),
                TaggedEvent(kind="a", flag=None),
                TaggedEvent(kind="b", flag=False),
                TaggedEvent(kind="b", flag=True),
                TaggedEvent(kind="b", flag=None),
            ],
        )

        nested = event_space(Outer, label=["one", "two"])
        self.assertEqual(
            nested,
            [
                Outer(inner=Inner(ok=False), label="one"),
                Outer(inner=Inner(ok=False), label="two"),
                Outer(inner=Inner(ok=True), label="one"),
                Outer(inner=Inner(ok=True), label="two"),
            ],
        )

    def test_raises_value_error_on_unbounded_fields_empty_or_invalid_domains(self) -> None:
        with self.assertRaisesRegex(ValueError, "qty"):
            event_space(Submit)

        with self.assertRaisesRegex(ValueError, "unbounded"):
            event_space(int)

        with self.assertRaisesRegex(ValueError, "unbounded"):
            event_space(str)

        with self.assertRaisesRegex(ValueError, "empty"):
            event_space(Submit, qty=[])

        with self.assertRaisesRegex(ValueError, "empty"):
            event_space(Submit, qty=range(5, 1))

        with self.assertRaisesRegex(ValueError, "non-empty iterable"):
            event_space(Outer, label="abc")

        with self.assertRaisesRegex(ValueError, "unknown domain override"):
            event_space(Cancel, nonexistent=[1, 2])

    def test_integrates_with_machine_verify(self) -> None:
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
            .invariant(
                "qty_in_domain",
                lambda s: (1 <= s[1] <= 3) if s[0] == "Placed" else True,
            )
            .terminal_immutable()
            .can_always_reach_terminal()
            .verify(100)
            .assert_ok()
        )

        self.assertTrue(report.ok)
        self.assertTrue(report.exhaustive)
        # Draft + 6 Placed + Cancelled = 8 states
        self.assertEqual(report.states_explored, 8)


if __name__ == "__main__":
    unittest.main()
