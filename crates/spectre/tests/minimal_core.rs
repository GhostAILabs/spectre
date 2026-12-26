//! Runtime core (`Machine`, `Actor`, `System`, `Network`) with no feature gates, so
//! `cargo test --no-default-features` exercises the minimal production surface.

mod count {
    include!("support/count.rs");
}

use count::{Count, N};
use spectre::driver::fn_driver;
use spectre::{Actor, DriverError, Machine, Network, System, SystemContext, SystemEvent};

#[test]
fn machine_transition_accepts_in_range_and_rejects_overflow() {
    assert_eq!(Count::transition(&N(1), &2, &()), Some((N(3), vec![3])));
    assert_eq!(Count::transition(&N(3), &1, &()), None);
}

#[test]
fn standalone_actor_commits_accepted_steps_and_ignores_rejected_ones() {
    let mut actor = Actor::<Count>::standalone(N(0), ());
    let accepted = actor.step(&2);
    assert!(accepted.accepted);
    assert_eq!(accepted.effects.into_vec(), vec![2]);
    assert!(!actor.is_terminal());

    let rejected = actor.step(&2);
    assert!(!rejected.accepted);
    assert!(rejected.effects.is_empty());
    assert_eq!(actor.state(), &N(2), "rejected step must not change state");

    let final_step = actor.step(&1);
    assert!(final_step.accepted);
    assert_eq!(final_step.effects.into_vec(), vec![3]);
    assert!(actor.is_terminal());
    assert_eq!(actor.into_state(), N(3));
}

#[test]
fn driven_actor_feeds_effect_follow_ups_and_bounds_runaway_effects() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let driver = |first: Option<u8>| {
        let mut first = first;
        fn_driver(
            move |_: &N| {
                let next = first.take();
                async move { next }
            },
            // Every effect asks for one more increment.
            |_: u8| async { Ok::<_, std::io::Error>(vec![1u8]) },
        )
    };

    let mut actor = Actor::<Count, _>::new(N(0), (), driver(Some(1)));
    assert_eq!(rt.block_on(actor.run()).unwrap(), &N(3));

    let mut bounded = Actor::<Count, _>::new(N(0), (), driver(Some(1))).with_max_effect_steps(1);
    assert!(matches!(
        rt.block_on(bounded.run()),
        Err(DriverError::MaxEffectStepsExceeded { max_steps: 1 })
    ));
}

fn relay_ctx(network: Network) -> SystemContext<Count> {
    // Node `a` forwards each effect to `b` as an increment of 1; `b` is a sink.
    SystemContext::new((), network, |from: &str, _: &u8| {
        if from == "a" {
            vec![("b".to_string(), 1)]
        } else {
            Vec::new()
        }
    })
}

#[test]
fn system_routes_effects_through_the_network_and_delivers_them() {
    let ctx = relay_ctx(Network::default());
    let init = System::<Count>::init_state([("a", N(0)), ("b", N(0))]);

    let inject = SystemEvent::Inject {
        to: "a".to_string(),
        event: 2,
    };
    let (sent, effects) = System::<Count>::transition(&init, &inject, &ctx).unwrap();
    assert_eq!(effects, vec![("a".to_string(), 2)]);
    assert_eq!(sent.node_state("a"), Some(&N(2)));
    assert_eq!(sent.node_state("b"), Some(&N(0)));
    assert_eq!(sent.in_flight(), 1);

    let (delivered, _) =
        System::<Count>::transition(&sent, &SystemEvent::Deliver(0), &ctx).unwrap();
    assert_eq!(delivered.node_state("b"), Some(&N(1)));
    assert_eq!(delivered.in_flight(), 0);

    // Out-of-range delivery and unknown nodes are rejected, not panics.
    assert!(System::<Count>::transition(&delivered, &SystemEvent::Deliver(0), &ctx).is_none());
    let stray = SystemEvent::Inject {
        to: "nobody".to_string(),
        event: 1,
    };
    assert!(System::<Count>::transition(&init, &stray, &ctx).is_none());
}

#[test]
fn network_fault_events_need_a_nonzero_rate_and_remaining_budget() {
    let init = System::<Count>::init_state([("a", N(0)), ("b", N(0))]);
    let external = [("a".to_string(), 1)];
    let is_fault = |e: &SystemEvent<u8>| {
        matches!(
            e,
            SystemEvent::Drop(_) | SystemEvent::Duplicate(_) | SystemEvent::Crash(_)
        )
    };

    let reliable = relay_ctx(Network::default());
    let events = System::<Count>::events_for(&init, &reliable, &external);
    assert!(events.contains(&SystemEvent::Inject {
        to: "a".to_string(),
        event: 1
    }));
    assert!(!events.iter().any(is_fault));

    let faulty = Network::default().crash(0.5).max_faults(1);
    assert_eq!(faulty.crash_rate(), 0.5);
    let events = System::<Count>::events_for(&init, &relay_ctx(faulty), &external);
    assert!(events.contains(&SystemEvent::Crash("a".to_string())));

    let (crashed, _) = System::<Count>::transition(
        &init,
        &SystemEvent::Crash("a".to_string()),
        &relay_ctx(faulty),
    )
    .unwrap();
    assert!(!crashed.is_alive("a"));
    assert_eq!(crashed.faults_used(), 1);
    let after = System::<Count>::events_for(&crashed, &relay_ctx(faulty), &external);
    assert!(!after.iter().any(is_fault), "fault budget of 1 is spent");
}
