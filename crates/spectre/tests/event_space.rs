#![cfg(all(feature = "derive", feature = "verify"))]

use std::collections::HashSet;

use spectre::verify::{Proof, RuleSet, VerifyResultExt, ViolationKind};
use spectre::{EventSpace, Machine, Phase};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EventSpace)]
enum Priority {
    Low,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, EventSpace)]
struct UnitStruct;

#[derive(Debug, Clone, PartialEq, Eq, Hash, EventSpace)]
struct TupleStruct(bool, #[domain(10, 20)] u32);

#[derive(Debug, Clone, PartialEq, Eq, Hash, EventSpace)]
struct NamedStruct {
    #[domain("a", "b")]
    label: String,
    flag: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, EventSpace)]
enum OrderEvent {
    Submit {
        #[domain(1..=3)]
        qty: u32,
        express: bool,
    },
    Tag(#[domain("vip", "std")] String, Priority),
    Ping(()),
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, EventSpace)]
enum RangeKinds {
    Exclusive(#[domain(0..4)] u8),
    Negative(#[domain(-1..=1)] i16),
    ExplicitList(#[domain(1, 2, 5)] u32),
    ExplicitEnum(#[domain(Priority::High, Priority::Low)] Priority),
    Deduped(#[domain(7, 8, 7)] u32),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, EventSpace)]
enum GenericEvent<T> {
    Some(T),
    None,
}

#[test]
fn derives_structs_and_enums_deterministically_without_duplicates() {
    assert_eq!(UnitStruct::all_events(), vec![UnitStruct]);

    assert_eq!(
        TupleStruct::all_events(),
        vec![
            TupleStruct(false, 10),
            TupleStruct(false, 20),
            TupleStruct(true, 10),
            TupleStruct(true, 20),
        ]
    );

    assert_eq!(
        NamedStruct::all_events(),
        vec![
            NamedStruct {
                label: "a".into(),
                flag: None,
            },
            NamedStruct {
                label: "a".into(),
                flag: Some(false),
            },
            NamedStruct {
                label: "a".into(),
                flag: Some(true),
            },
            NamedStruct {
                label: "b".into(),
                flag: None,
            },
            NamedStruct {
                label: "b".into(),
                flag: Some(false),
            },
            NamedStruct {
                label: "b".into(),
                flag: Some(true),
            },
        ]
    );

    let events = OrderEvent::all_events();
    // 3*2 (Submit) + 2*2 (Tag) + 1 (Ping) + 1 (Cancel) = 12
    assert_eq!(events.len(), 12);
    let unique: HashSet<_> = events.iter().collect();
    assert_eq!(unique.len(), events.len(), "events must be duplicate-free");

    assert_eq!(
        events[0],
        OrderEvent::Submit {
            qty: 1,
            express: false,
        }
    );
    assert_eq!(
        events[5],
        OrderEvent::Submit {
            qty: 3,
            express: true,
        }
    );
    assert_eq!(events[6], OrderEvent::Tag("vip".into(), Priority::Low));
    assert_eq!(events[9], OrderEvent::Tag("std".into(), Priority::High));
    assert_eq!(events[10], OrderEvent::Ping(()));
    assert_eq!(events[11], OrderEvent::Cancel);
}

#[test]
fn supports_ranges_negative_literals_explicit_lists_generics_and_empty() {
    assert_eq!(
        RangeKinds::all_events(),
        vec![
            RangeKinds::Exclusive(0),
            RangeKinds::Exclusive(1),
            RangeKinds::Exclusive(2),
            RangeKinds::Exclusive(3),
            RangeKinds::Negative(-1),
            RangeKinds::Negative(0),
            RangeKinds::Negative(1),
            RangeKinds::ExplicitList(1),
            RangeKinds::ExplicitList(2),
            RangeKinds::ExplicitList(5),
            RangeKinds::ExplicitEnum(Priority::High),
            RangeKinds::ExplicitEnum(Priority::Low),
            RangeKinds::Deduped(7),
            RangeKinds::Deduped(8),
        ]
    );

    assert_eq!(
        GenericEvent::<bool>::all_events(),
        vec![
            GenericEvent::Some(false),
            GenericEvent::Some(true),
            GenericEvent::None,
        ]
    );
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Phase)]
enum OrderState {
    Draft,
    Placed {
        qty: u32,
        express: bool,
    },
    #[terminal]
    Cancelled,
}

struct OrderMachine;

impl Machine for OrderMachine {
    type State = OrderState;
    type Event = OrderEvent;
    type Effect = &'static str;
    type Ctx = ();

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        _ctx: &(),
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        match (state, event) {
            (OrderState::Draft, OrderEvent::Submit { qty, express }) => Some((
                OrderState::Placed {
                    qty: *qty,
                    express: *express,
                },
                vec!["placed"],
            )),
            (OrderState::Draft | OrderState::Placed { .. }, OrderEvent::Cancel) => {
                Some((OrderState::Cancelled, vec!["cancelled"]))
            }
            _ => None,
        }
    }
}

#[test]
fn plugs_directly_into_proof_with_finite_events_and_proof_new() {
    let rules = RuleSet::<OrderMachine>::new()
        .invariant("qty_in_domain", |s| match s {
            OrderState::Placed { qty, .. } => *qty >= 1 && *qty <= 3,
            _ => true,
        })
        .terminal_immutable()
        .can_always_reach_terminal();

    let report_finite =
        Proof::with_finite_events(OrderState::Draft, OrderEvent::all_events(), rules)
            .verify(100)
            .assert_ok();
    assert!(report_finite.exhaustive);
    // Draft + 6 Placed (qty 1..=3 x express bool) + Cancelled = 8 states
    assert_eq!(report_finite.states_explored, 8);
    assert!(report_finite.scope_summary().contains("Submit"));

    let rules2 = RuleSet::<OrderMachine>::new()
        .invariant("qty_in_domain", |s| match s {
            OrderState::Placed { qty, .. } => *qty >= 1 && *qty <= 3,
            _ => true,
        })
        .terminal_immutable();
    let report_closure = Proof::new(OrderState::Draft, |_| OrderEvent::all_events(), rules2)
        .verify(100)
        .assert_ok();
    assert!(report_closure.exhaustive);
    assert_eq!(report_closure.states_explored, 8);
}

#[derive(Debug, PartialEq, Eq)]
struct NonClonePayload(bool);

impl EventSpace for NonClonePayload {
    fn all_events() -> Vec<Self> {
        vec![Self(false), Self(true)]
    }
}

#[derive(Debug, PartialEq, Eq, EventSpace)]
enum GenericEdgeCases<T, U: From<&'static str>> {
    SingleNonClone(T),
    MultiWithDomain(#[domain("x", "y")] U, bool),
}

#[derive(Debug, Clone)]
struct NonPartialEq(u8);

#[derive(Debug, Clone, EventSpace)]
struct NonPartialEqDomainEvent {
    #[domain(NonPartialEq(1), NonPartialEq(2))]
    val: NonPartialEq,
}

#[derive(Debug, Clone, PartialEq, Eq, EventSpace)]
enum OverlapDomains {
    Ranges(#[domain(1..=2, 2..=3)] u8),
    MixedLits(#[domain(1, 1u8, 2)] u8),
}

fn empty_start() -> u32 {
    5
}
fn empty_end() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, EventSpace)]
struct EmptyRangeEvent {
    #[domain(empty_start()..=empty_end())]
    qty: u32,
}

#[test]
fn generic_bounds_are_minimal_and_overlapping_domains_dedup() {
    // `T = NonClonePayload` is not Clone, `U = String` is not EventSpace (bounded by #[domain]).
    let evs = GenericEdgeCases::<NonClonePayload, String>::all_events();
    assert_eq!(
        evs,
        vec![
            GenericEdgeCases::SingleNonClone(NonClonePayload(false)),
            GenericEdgeCases::SingleNonClone(NonClonePayload(true)),
            GenericEdgeCases::MultiWithDomain("x".into(), false),
            GenericEdgeCases::MultiWithDomain("x".into(), true),
            GenericEdgeCases::MultiWithDomain("y".into(), false),
            GenericEdgeCases::MultiWithDomain("y".into(), true),
        ]
    );

    assert_eq!(
        OverlapDomains::all_events(),
        vec![
            OverlapDomains::Ranges(1),
            OverlapDomains::Ranges(2),
            OverlapDomains::Ranges(3),
            OverlapDomains::MixedLits(1),
            OverlapDomains::MixedLits(2),
        ]
    );

    let non_eq = NonPartialEqDomainEvent::all_events();
    assert_eq!(non_eq.len(), 2);
    assert_eq!(non_eq[0].val.0, 1);
    assert_eq!(non_eq[1].val.0, 2);
}

#[test]
#[should_panic(expected = "produced an empty domain")]
fn empty_range_domain_panics_loudly() {
    let _ = EmptyRangeEvent::all_events();
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ZeroDomain;

impl EventSpace for ZeroDomain {
    fn all_events() -> Vec<Self> {
        Vec::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, EventSpace)]
enum EventWithEmptyVariant {
    Bad(ZeroDomain),
    Good,
}

#[derive(Debug, Clone, PartialEq, Eq, EventSpace)]
struct StructWithEmptyNamedField {
    z: ZeroDomain,
    ok: bool,
}

#[test]
#[should_panic(expected = "produced an empty domain")]
fn zero_event_variant_panics_loudly() {
    let _ = EventWithEmptyVariant::all_events();
}

#[test]
#[should_panic(expected = "produced an empty domain")]
fn zero_event_named_field_panics_loudly() {
    let _ = StructWithEmptyNamedField::all_events();
}

#[test]
#[should_panic(expected = "produced an empty domain")]
fn option_of_zero_event_type_panics_loudly() {
    let _ = <Option<ZeroDomain> as EventSpace>::all_events();
}

#[derive(Debug, Clone, PartialEq, Eq, EventSpace)]
struct MultiItemEmptyRangeEvent {
    #[domain(1..=2, empty_start()..=empty_end())]
    qty: u32,
}

#[test]
#[should_panic(expected = "produced an empty domain")]
fn multi_item_empty_range_domain_panics_loudly() {
    let _ = MultiItemEmptyRangeEvent::all_events();
}

#[derive(Debug, PartialEq, Eq, EventSpace)]
struct DomainOnlyMultiGeneric<U: From<&'static str>> {
    #[domain("a", "b")]
    val: U,
    flag: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, EventSpace)]
enum EmptyFieldVariants {
    Braced {},
    Tuple(),
}

macro_rules! define_grouped_neg_event {
    ($v:expr) => {
        #[derive(Debug, Clone, PartialEq, Eq, EventSpace)]
        struct GroupedNegEvent {
            #[domain($v, (-2), 0)]
            delta: i16,
        }
    };
}
define_grouped_neg_event!(-1);

#[test]
fn domain_only_clone_bound_empty_variants_and_negative_literals() {
    assert_eq!(
        DomainOnlyMultiGeneric::<String>::all_events(),
        vec![
            DomainOnlyMultiGeneric {
                val: "a".into(),
                flag: false,
            },
            DomainOnlyMultiGeneric {
                val: "a".into(),
                flag: true,
            },
            DomainOnlyMultiGeneric {
                val: "b".into(),
                flag: false,
            },
            DomainOnlyMultiGeneric {
                val: "b".into(),
                flag: true,
            },
        ]
    );

    assert_eq!(
        EmptyFieldVariants::all_events(),
        vec![EmptyFieldVariants::Braced {}, EmptyFieldVariants::Tuple()]
    );

    assert_eq!(
        GroupedNegEvent::all_events(),
        vec![
            GroupedNegEvent { delta: -1 },
            GroupedNegEvent { delta: -2 },
            GroupedNegEvent { delta: 0 },
        ]
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EventSpace)]
enum CheckoutTier {
    Standard,
    Vip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EventSpace)]
enum CheckoutCoupon {
    None,
    HalfOff,
    FreeShip,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, EventSpace)]
enum CheckoutEvent {
    Apply {
        tier: CheckoutTier,
        coupon: CheckoutCoupon,
        express: bool,
    },
    Finish,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Phase)]
enum CheckoutState {
    Idle,
    Charged {
        total: i32,
    },
    #[terminal]
    Done,
}

struct SeededBugCheckoutMachine;

impl Machine for SeededBugCheckoutMachine {
    type State = CheckoutState;
    type Event = CheckoutEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        _ctx: &(),
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        match (state, event) {
            (
                CheckoutState::Idle,
                CheckoutEvent::Apply {
                    tier,
                    coupon,
                    express,
                },
            ) => {
                // Seeded double-discount bug: only reachable for (Vip, HalfOff, express = true).
                let total = match (tier, coupon, express) {
                    (CheckoutTier::Vip, CheckoutCoupon::HalfOff, true) => -10,
                    (_, CheckoutCoupon::HalfOff, _) => 50,
                    (_, _, true) => 120,
                    _ => 100,
                };
                Some((CheckoutState::Charged { total }, vec![]))
            }
            (CheckoutState::Idle | CheckoutState::Charged { .. }, CheckoutEvent::Finish) => {
                Some((CheckoutState::Done, vec![]))
            }
            _ => None,
        }
    }
}

#[test]
fn event_space_catches_seeded_bug_missed_by_incomplete_hand_written_list() {
    let make_rules = || {
        RuleSet::<SeededBugCheckoutMachine>::new().invariant("non_negative_total", |s| match s {
            CheckoutState::Charged { total } => *total >= 0,
            _ => true,
        })
    };

    // Hand-written incomplete event list omits (Vip, HalfOff, express: true) and misses the bug.
    let incomplete_events = vec![
        CheckoutEvent::Apply {
            tier: CheckoutTier::Standard,
            coupon: CheckoutCoupon::None,
            express: false,
        },
        CheckoutEvent::Apply {
            tier: CheckoutTier::Standard,
            coupon: CheckoutCoupon::HalfOff,
            express: true,
        },
        CheckoutEvent::Apply {
            tier: CheckoutTier::Vip,
            coupon: CheckoutCoupon::HalfOff,
            express: false,
        },
        CheckoutEvent::Apply {
            tier: CheckoutTier::Vip,
            coupon: CheckoutCoupon::FreeShip,
            express: true,
        },
        CheckoutEvent::Finish,
    ];

    let missed = Proof::with_finite_events(CheckoutState::Idle, incomplete_events, make_rules())
        .verify(100)
        .assert_ok();
    assert!(missed.exhaustive);

    // EventSpace enumerates the full Cartesian product (2 * 3 * 2 + 1 = 13) and catches the bug.
    let full_events = CheckoutEvent::all_events();
    assert_eq!(full_events.len(), 13);
    let failure = Proof::with_finite_events(CheckoutState::Idle, full_events, make_rules())
        .verify(100)
        .expect_err("EventSpace must catch seeded double-discount bug");
    assert_eq!(failure.kind, ViolationKind::Invariant);
    assert_eq!(failure.rule, "non_negative_total");
    assert_eq!(failure.trace.len(), 1);
    assert_eq!(
        failure.trace[0],
        CheckoutEvent::Apply {
            tier: CheckoutTier::Vip,
            coupon: CheckoutCoupon::HalfOff,
            express: true,
        }
    );
}
