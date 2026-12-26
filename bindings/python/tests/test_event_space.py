from __future__ import annotations

import array
from collections import defaultdict, deque
from dataclasses import InitVar, dataclass, field
from decimal import Decimal
from enum import Enum, Flag, IntEnum, IntFlag
import math
import sys
from typing import ClassVar, Literal, NamedTuple, Optional, Union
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
        # 1. One-shot iterator domain reused when the same dataclass appears in multiple fields
        evs = event_space(PairOfItems, qty=(i for i in range(1, 3)))
        self.assertEqual(
            evs,
            [
                PairOfItems(QtyItem(1), QtyItem(1)),
                PairOfItems(QtyItem(1), QtyItem(2)),
                PairOfItems(QtyItem(2), QtyItem(1)),
                PairOfItems(QtyItem(2), QtyItem(2)),
            ],
        )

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

    def test_structural_dedup_preserves_distinct_values_and_rejects_unordered_sets(self) -> None:
        # 1. Q(1) vs Q(True) vs Q(1.0) must not collapse
        @dataclass(frozen=True)
        class Q:
            val: object

        q_evs = event_space(Q, val=[1, True, 1.0, 1])
        self.assertEqual(len(q_evs), 3)
        self.assertEqual([type(e.val) for e in q_evs], [int, bool, float])

        # Also across a sequence/union of dataclasses
        q_seq = event_space([Q, Cancel], val=[1, True, 1.0])
        self.assertEqual(len(q_seq), 4)
        self.assertEqual([type(e.val) for e in q_seq[:3]], [int, bool, float])

        # 2. Optional[IntEnum] and Union[bool, IntEnum] preserve E(0)/E(1)
        class Code(IntEnum):
            ZERO = 0
            ONE = 1

        opt_code = event_space(Optional[Code])
        self.assertEqual(opt_code, [Code.ZERO, Code.ONE, None])
        self.assertEqual([type(x) for x in opt_code], [Code, Code, type(None)])

        bool_or_code = event_space(Union[bool, Code])
        self.assertEqual(len(bool_or_code), 4)
        self.assertEqual([type(x) for x in bool_or_code], [bool, bool, Code, Code])

        # 3. field(compare=False) must not collapse distinct instances
        @dataclass(frozen=True)
        class Note:
            id: int
            msg: str = field(compare=False)

        notes = event_space([Note, Cancel], id=[1], msg=["a", "b"])
        self.assertEqual(len(notes), 3)
        self.assertEqual([(n.id, n.msg) for n in notes[:2]], [(1, "a"), (1, "b")])

        # 4. 0.0 vs -0.0 preserved, NaN deduplicated
        @dataclass(frozen=True)
        class Measurement:
            x: float

        m_evs = event_space(Measurement, x=[0.0, -0.0, float("nan"), float("nan")])
        self.assertEqual(len(m_evs), 3)
        self.assertEqual(math.copysign(1.0, m_evs[0].x), 1.0)
        self.assertEqual(math.copysign(1.0, m_evs[1].x), -1.0)
        self.assertTrue(math.isnan(m_evs[2].x))

        # 5. (IntEnum.A,) vs (1,) preserved
        class Kind(IntEnum):
            A = 1

        @dataclass(frozen=True)
        class Wrapped:
            pair: tuple

        w_evs = event_space(Wrapped, pair=[(Kind.A,), (1,)])
        self.assertEqual(len(w_evs), 2)
        self.assertIs(type(w_evs[0].pair[0]), Kind)
        self.assertIs(type(w_evs[1].pair[0]), int)

        # 6. Custom __eq__ returning True does not collapse distinct instances
        @dataclass
        class CustomEqDC:
            x: int

            def __eq__(self, other: object) -> bool:
                return isinstance(other, CustomEqDC)

            def __hash__(self) -> int:
                return 0

        dc_evs = event_space([CustomEqDC, Cancel], x=[1, 2])
        self.assertEqual(len(dc_evs), 3)
        self.assertEqual([e.x for e in dc_evs[:2]], [1, 2])

        class CustomEqObj:
            def __init__(self, x: int) -> None:
                self.x = x

            def __eq__(self, other: object) -> bool:
                return isinstance(other, CustomEqObj)

            def __hash__(self) -> int:
                return 0

        obj_evs = event_space(Q, val=[CustomEqObj(1), CustomEqObj(2)])
        self.assertEqual(len(obj_evs), 2)
        self.assertEqual([e.val.x for e in obj_evs], [1, 2])

        # 7. Unordered set / frozenset domains are rejected loudly
        with self.assertRaisesRegex(ValueError, "ordered iterable.*set"):
            event_space(Submit, qty={1, 2, 3})

        with self.assertRaisesRegex(ValueError, "ordered iterable.*frozenset"):
            event_space(Submit, qty=frozenset({1, 2}))

        # 8. NamedTuple preserves 1 vs True
        class PairNT(NamedTuple):
            v: object

        nt_evs = event_space(Q, val=[PairNT(1), PairNT(True), PairNT(1)])
        self.assertEqual(len(nt_evs), 2)
        self.assertEqual([type(e.val.v) for e in nt_evs], [int, bool])

        # 9. Builtin subclass with attributes preserves underlying payload
        class TaggedList(list):
            def __init__(self, items, tag: str) -> None:
                super().__init__(items)
                self.tag = tag

        tl_evs = event_space(Q, val=[TaggedList([1], "a"), TaggedList([2], "a")])
        self.assertEqual(len(tl_evs), 2)
        self.assertEqual([list(e.val) for e in tl_evs], [[1], [2]])

        # 10. Private __slots__ (name-mangled) and inherited dataclass slots
        class PrivateSlotToken:
            __slots__ = ("__value",)

            def __init__(self, value: int) -> None:
                self.__value = value

            def get(self) -> int:
                return self.__value

        tok_evs = event_space(Q, val=[PrivateSlotToken(1), PrivateSlotToken(2)])
        self.assertEqual(len(tok_evs), 2)
        self.assertEqual([e.val.get() for e in tok_evs], [1, 2])

        class SlotBase:
            __slots__ = ("mode",)

            def __init__(self, mode: str) -> None:
                self.mode = mode

        @dataclass
        class SlottedDC(SlotBase):
            x: int

            def __post_init__(self) -> None:
                self.mode = "default"

        s1 = SlottedDC(1)
        s1.mode = "fast"
        s2 = SlottedDC(1)
        s2.mode = "safe"
        slotted_evs = event_space(Q, val=[s1, s2])
        self.assertEqual(len(slotted_evs), 2)
        self.assertEqual([e.val.mode for e in slotted_evs], ["fast", "safe"])

        # 11. 30-level shared-reference DAG does not blow up exponentially
        dag1: list = [1]
        dag2: list = [2]
        for _ in range(30):
            dag1 = [dag1, dag1]
            dag2 = [dag2, dag2]
        dag_evs = event_space(Q, val=[dag1, dag2, dag1])
        self.assertEqual(len(dag_evs), 2)

        # 12. Opaque stdlib value types nested inside containers
        dec_evs = event_space(Q, val=[[Decimal("1")], [Decimal("1")], [Decimal("2")]])
        self.assertEqual(len(dec_evs), 2)

        # 13. Temporary objects (e.g. complex.real/imag or property-backed fields)
        # must not collide via id() reuse during memoized structural hashing
        complex_evs = event_space(Q, val=[1 + 2j, 1 + 3j, 1 + 2j])
        self.assertEqual(complex_evs, [Q(1 + 2j), Q(1 + 3j)])

        nested_complex_evs = event_space(Q, val=[(1 + 2j,), (1 + 3j,), (1 + 2j,)])
        self.assertEqual(nested_complex_evs, [Q((1 + 2j,)), Q((1 + 3j,))])

        @dataclass
        class PropertyBacked:
            first: object
            second: object

            @property  # type: ignore[no-redef]
            def first(self) -> list[int]:
                return [self._first]

            @first.setter
            def first(self, value: int) -> None:
                self._first = value

            @property  # type: ignore[no-redef]
            def second(self) -> list[int]:
                return [self._second]

            @second.setter
            def second(self, value: int) -> None:
                self._second = value

        prop_evs = event_space(
            Q,
            val=[
                PropertyBacked(1, 2),
                PropertyBacked(1, 3),
                PropertyBacked(1, 2),
            ],
        )
        self.assertEqual(len(prop_evs), 2)
        self.assertEqual(
            [(e.val.first, e.val.second) for e in prop_evs],
            [([1], [2]), ([1], [3])],
        )

        # 14. Huge integers exceeding Python's decimal-conversion limit (4300 digits)
        huge_pos = 1 << 20000
        huge_neg = -huge_pos
        huge_evs = event_space(Q, val=[huge_pos, huge_neg, huge_pos])
        self.assertEqual(len(huge_evs), 2)
        self.assertEqual([e.val for e in huge_evs], [huge_pos, huge_neg])

        # 15. Builtin subclasses overriding __int__/__float__/__complex__/__str__/__bytes__
        class OverridingInt(int):
            def __int__(self) -> int:
                return 0

        class OverridingFloat(float):
            def __float__(self) -> float:
                return 0.0

        class OverridingComplex(complex):
            def __complex__(self) -> complex:
                return 0j

            @property
            def real(self) -> float:
                return 0.0

            @property
            def imag(self) -> float:
                return 0.0

        class OverridingStr(str):
            def __str__(self) -> str:
                return ""

        class OverridingBytes(bytes):
            def __bytes__(self) -> bytes:
                return b""

        self.assertEqual(len(event_space(Q, val=[OverridingInt(1), OverridingInt(2)])), 2)
        self.assertEqual(len(event_space(Q, val=[OverridingFloat(1.0), OverridingFloat(2.0)])), 2)
        self.assertEqual(
            len(event_space(Q, val=[OverridingComplex(1 + 2j), OverridingComplex(1 + 3j)])), 2
        )
        self.assertEqual(len(event_space(Q, val=[OverridingStr("a"), OverridingStr("b")])), 2)
        self.assertEqual(len(event_space(Q, val=[OverridingBytes(b"a"), OverridingBytes(b"b")])), 2)

        # 16. Exception instances with distinct args and identical __dict__
        e1 = ValueError("first")
        e2 = ValueError("second")
        e1.tag = "same"  # type: ignore[attr-defined]
        e2.tag = "same"  # type: ignore[attr-defined]
        exc_evs = event_space(Q, val=[e1, e2])
        self.assertEqual(len(exc_evs), 2)
        self.assertEqual([e.val.args for e in exc_evs], [("first",), ("second",)])

        # 17. Deeply nested container exceeding recursion limit does not crash
        deep: list = [1]
        for _ in range(2000):
            deep = [deep]
        deep_evs = event_space(Q, val=[deep])
        self.assertEqual(len(deep_evs), 1)
        self.assertIs(deep_evs[0].val, deep)

        # 18. Distinct cyclic values sharing sub-cycles must not collide via shared memo
        cyc_inner: list = [2]
        cyc_outer: list = [1, cyc_inner]
        cyc_inner.append(cyc_outer)
        cyc_self: list = [2]
        cyc_self.append(cyc_self)
        cyc_evs = event_space(Q, val=[cyc_outer, cyc_inner, cyc_self])
        self.assertEqual(len(cyc_evs), 3)

        # 19. C-backed subclasses (defaultdict, attributed deque/array, chained exceptions)
        dd_evs = event_space(Q, val=[defaultdict(int), defaultdict(list)])
        self.assertEqual(len(dd_evs), 2)
        self.assertEqual([e.val.default_factory for e in dd_evs], [int, list])

        class TaggedDeque(deque):
            def __init__(self, items, tag: str) -> None:
                super().__init__(items)
                self.tag = tag

        class TaggedArray(array.array):
            pass

        td_evs = event_space(
            Q, val=[TaggedDeque([1], "a"), TaggedDeque([2], "a"), TaggedDeque([1], "b")]
        )
        self.assertEqual(len(td_evs), 3)
        self.assertEqual(
            [(list(e.val), e.val.tag) for e in td_evs],
            [([1], "a"), ([2], "a"), ([1], "b")],
        )

        # Set subclass overriding __iter__ still hashes true underlying membership
        class SilentSet(set):
            def __iter__(self):
                return iter(())

        self.assertEqual(len(event_space(Q, val=[SilentSet([1]), SilentSet([2])])), 2)

        # C-backed dataclass with compare=False preserves distinct instances
        @dataclass
        class ErrEvent(ValueError):
            code: int
            detail: str = field(compare=False)

        err_evs = event_space(Q, val=[ErrEvent(1, "a"), ErrEvent(1, "b")])
        self.assertEqual(len(err_evs), 2)
        self.assertEqual([e.val.detail for e in err_evs], ["a", "b"])

        ta1 = TaggedArray("i", [1])
        ta1.tag = "a"  # type: ignore[attr-defined]
        ta2 = TaggedArray("i", [2])
        ta2.tag = "a"  # type: ignore[attr-defined]
        ta_evs = event_space(Q, val=[ta1, ta2])
        self.assertEqual(len(ta_evs), 2)
        self.assertEqual([list(e.val) for e in ta_evs], [[1], [2]])

        os1 = OSError(2, "no file", "a.txt")
        os2 = OSError(2, "no file", "b.txt")
        os_evs = event_space(Q, val=[os1, os2])
        self.assertEqual(len(os_evs), 2)
        self.assertEqual([e.val.filename for e in os_evs], ["a.txt", "b.txt"])

    def test_flag_and_intflag_enumerate_all_power_set_combinations(self) -> None:
        class Perm3(Flag):
            R = 1
            W = 2
            X = 4

        perms = event_space(Perm3)
        self.assertEqual(
            perms,
            [
                Perm3(0),
                Perm3.R,
                Perm3.W,
                Perm3.R | Perm3.W,
                Perm3.X,
                Perm3.R | Perm3.X,
                Perm3.W | Perm3.X,
                Perm3.R | Perm3.W | Perm3.X,
            ],
        )

        class IntPerm(IntFlag):
            READ = 1
            WRITE = 2

        self.assertEqual(
            event_space(IntPerm),
            [IntPerm(0), IntPerm.READ, IntPerm.WRITE, IntPerm.READ | IntPerm.WRITE],
        )

        class ZeroOnly(Flag):
            NONE = 0

        self.assertEqual(event_space(ZeroOnly), [ZeroOnly.NONE])

        class EmptyFlag(Flag):
            pass

        with self.assertRaisesRegex(ValueError, "empty Flag"):
            event_space(EmptyFlag)

        class MultiBitOnly(Flag):
            AB = 3

        with self.assertRaisesRegex(ValueError, "single-bit"):
            event_space(MultiBitOnly)

        TooManyBits = Flag("TooManyBits", {f"B{i}": 1 << i for i in range(17)})
        with self.assertRaisesRegex(ValueError, "exceeds cap"):
            event_space(TooManyBits)

    def test_ambiguous_bare_domain_override_fails_closed_and_qualified_works(self) -> None:
        # Unqualified `level=[7]` collides across OuterLevel.level and InnerLevel.level
        with self.assertRaisesRegex(ValueError, "ambiguous unqualified domain override 'level'"):
            event_space(OuterLevel, level=[7])

        # Qualified override targets only OuterLevel.level while InnerLevel.level auto-enumerates
        qualified = event_space(OuterLevel, {"OuterLevel.level": [7]})
        self.assertEqual(
            qualified,
            [
                OuterLevel(level=7, inner=InnerLevel(level=Priority.LOW)),
                OuterLevel(level=7, inner=InnerLevel(level=Priority.HIGH)),
            ],
        )

        # Union/sequence collision also fails closed unless qualified
        @dataclass(frozen=True)
        class VariantA:
            qty: int

        @dataclass(frozen=True)
        class VariantB:
            qty: int

        with self.assertRaisesRegex(ValueError, "ambiguous unqualified domain override 'qty'"):
            event_space([VariantA, VariantB], qty=[1, 2])

        self.assertEqual(
            event_space([VariantA, VariantB], {"VariantA.qty": [1, 2], "VariantB.qty": [10]}),
            [VariantA(1), VariantA(2), VariantB(10)],
        )

    def test_empty_event_spaces_and_zero_event_variants_fail_closed(self) -> None:
        @dataclass(frozen=True)
        class GoodEvent:
            qty: int

        with self.assertRaisesRegex(ValueError, "empty event sequence"):
            event_space([])

        with self.assertRaisesRegex(ValueError, "empty event sequence"):
            event_space(())

        with self.assertRaisesRegex(ValueError, "empty Enum"):
            event_space(EmptyEnum)

        with self.assertRaisesRegex(ValueError, "empty Enum"):
            event_space([HasEmptyEnumField, GoodEvent], qty=[1])

        with self.assertRaisesRegex(ValueError, "empty Enum"):
            event_space(Union[HasEmptyEnumField, GoodEvent], qty=[1])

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


@dataclass(frozen=True)
class QtyItem:
    qty: int


@dataclass(frozen=True)
class PairOfItems:
    first: QtyItem
    second: QtyItem


@dataclass(frozen=True)
class InnerLevel:
    level: Priority


@dataclass(frozen=True)
class OuterLevel:
    level: int
    inner: InnerLevel


class EmptyEnum(Enum):
    pass


@dataclass(frozen=True)
class HasEmptyEnumField:
    e: EmptyEnum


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
