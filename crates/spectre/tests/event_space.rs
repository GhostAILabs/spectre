#![cfg(all(feature = "derive", feature = "verify"))]

use std::collections::HashSet;

use spectre::verify::{Proof, RuleSet, VerifyResultExt};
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

#[derive(Debug, Clone, PartialEq, Eq, Hash, EventSpace)]
enum EmptyEnum {}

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

    assert!(EmptyEnum::all_events().is_empty());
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
