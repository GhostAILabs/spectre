from __future__ import annotations

from dataclasses import InitVar, dataclass, field
from enum import Enum, Flag
import sys
from typing import ClassVar, Literal, Optional, Union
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

    def test_iterator_domain_reuse_spec_field_initvar_flag_cycle_and_nested_errors(self) -> None:
        # 1. One-shot iterator domain reused across multiple variants
        @dataclass(frozen=True)
        class A:
            qty: int

        @dataclass(frozen=True)
        class B:
            qty: int

        evs = event_space([A, B], qty=(i for i in range(1, 3)))
        self.assertEqual(evs, [A(1), A(2), B(1), B(2)])

        # 2. Field named `spec` works because `spec` param is positional-only
        @dataclass(frozen=True)
        class Configure:
            spec: str

        self.assertEqual(
            event_space(Configure, spec=["fast", "safe"]),
            [Configure("fast"), Configure("safe")],
        )

        # 3. InitVar parameter is enumerated and passed to __init__
        @dataclass
        class WithInitVar:
            flag: InitVar[bool]
            doubled: int = field(init=False, default=0)

            def __post_init__(self, flag: bool) -> None:
                self.doubled = 2 if flag else 0

        iv_evs = event_space(WithInitVar)
        self.assertEqual([e.doubled for e in iv_evs], [0, 2])

        # 3b. ClassVar fields are ignored (not treated as constructor params)
        @dataclass(frozen=True)
        class WithClassVar:
            kind: ClassVar[str] = "fixed"
            ok: bool = False

        self.assertEqual(event_space(WithClassVar), [WithClassVar(False), WithClassVar(True)])

        # 4. Flag / IntFlag includes declared zero and combined members
        class Perm(Flag):
            NONE = 0
            R = 1
            W = 2
            RW = R | W

        self.assertEqual(event_space(Perm), [Perm.NONE, Perm.R, Perm.W, Perm.RW])

        # 5. Nested empty domain error is NOT rewritten as parent unbounded error
        with self.assertRaisesRegex(ValueError, "domain for field 'label' must not be empty"):
            event_space(Outer, label=[])

        # 6. Recursive dataclass fails with ValueError instead of RecursionError
        with self.assertRaisesRegex(ValueError, "recursive dataclass|unbounded"):
            event_space(RecursiveNode)

    def test_catches_seeded_bug_missed_by_incomplete_hand_written_list_and_fails_closed(self) -> None:
        def make_machine(events):
            def transition(state, ev):
                phase = state[0]
                if phase == "Idle" and isinstance(ev, CheckoutApply):
                    # Seeded double-discount bug: only reachable for (VIP, HALF_OFF, True).
                    if (
                        ev.tier == CheckoutTier.VIP
                        and ev.coupon == CheckoutCoupon.HALF_OFF
                        and ev.express
                    ):
                        total = -10
                    elif ev.coupon == CheckoutCoupon.HALF_OFF:
                        total = 50
                    elif ev.express:
                        total = 120
                    else:
                        total = 100
                    return (("Charged", total), [])
                if phase != "Done" and isinstance(ev, CheckoutFinish):
                    return (("Done", 0), [])
                return None

            return Machine(
                init=("Idle", 0),
                events=events,
                phase=lambda s: s[0],
                terminal=lambda s: s[0] == "Done",
                transition=transition,
            ).invariant(
                "non_negative_total",
                lambda s: s[1] >= 0 if s[0] == "Charged" else True,
            )

        # Hand-written incomplete event list omits (VIP, HALF_OFF, True) and misses the bug.
        incomplete_events = [
            CheckoutApply(CheckoutTier.STANDARD, CheckoutCoupon.NONE, False),
            CheckoutApply(CheckoutTier.STANDARD, CheckoutCoupon.HALF_OFF, True),
            CheckoutApply(CheckoutTier.VIP, CheckoutCoupon.HALF_OFF, False),
            CheckoutApply(CheckoutTier.VIP, CheckoutCoupon.FREE_SHIP, True),
            CheckoutFinish(),
        ]
        missed = make_machine(incomplete_events).verify(100)
        self.assertTrue(missed.ok)
        self.assertTrue(missed.exhaustive)

        # event_space enumerates the full Cartesian product (2 * 3 * 2 + 1 = 13) and catches the bug.
        full_events = event_space([CheckoutApply, CheckoutFinish])
        self.assertEqual(len(full_events), 13)

        caught = make_machine(full_events).verify(100)
        self.assertFalse(caught.ok)
        assert caught.violation is not None
        self.assertEqual(caught.violation.kind, "invariant")
        self.assertEqual(caught.violation.rule, "non_negative_total")
        self.assertEqual(len(caught.violation.trace), 1)
        self.assertEqual(
            caught.violation.trace[0],
            CheckoutApply(CheckoutTier.VIP, CheckoutCoupon.HALF_OFF, True),
        )
        with self.assertRaises(Exception):
            caught.assert_ok()

        # Fail-closed: unbounded payload field or empty domain raises ValueError.
        with self.assertRaisesRegex(ValueError, "qty"):
            event_space([CheckoutApplyUnbounded, CheckoutFinish])
        with self.assertRaisesRegex(ValueError, "empty"):
            event_space([CheckoutApplyUnbounded, CheckoutFinish], qty=[])
        with self.assertRaisesRegex(ValueError, "empty"):
            event_space([CheckoutApplyUnbounded, CheckoutFinish], qty=range(3, 1))


@dataclass(frozen=True)
class RecursiveNode:
    next: Optional[RecursiveNode]


class CheckoutTier(Enum):
    STANDARD = "standard"
    VIP = "vip"


class CheckoutCoupon(Enum):
    NONE = "none"
    HALF_OFF = "half_off"
    FREE_SHIP = "free_ship"


@dataclass(frozen=True)
class CheckoutApply:
    tier: CheckoutTier
    coupon: CheckoutCoupon
    express: bool


@dataclass(frozen=True)
class CheckoutFinish:
    pass


@dataclass(frozen=True)
class CheckoutApplyUnbounded:
    tier: CheckoutTier
    qty: int


if __name__ == "__main__":
    unittest.main()
