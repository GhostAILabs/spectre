#![cfg(all(feature = "derive", feature = "verify"))]

//! Compile-time and runtime API surface tests covering the README quickstart,
//! phase graph export, sync/async `Actor` + `Driver`, shared `RuleSet` across `verify`
//! and `verify_parallel`, and `check_lock_order`.

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use std::collections::VecDeque;

use spectre::concurrency::check_lock_order;
use spectre::driver::fn_driver;
use spectre::verify::{Mode, Proof, RuleSet, VerifyConfig, VerifyResultExt};
use spectre::{Actor, Machine, Phase};

// Exact README `Job` machine
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Phase)]
enum Job {
    Running(u8),
    #[terminal]
    Done,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    Retry,
    Finish,
}

impl Machine for Job {
    type State = Self;
    type Event = Event;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &Self, e: &Event, _: &()) -> Option<(Self, Vec<()>)> {
        match (*s, e) {
            (Job::Running(n), Event::Retry) if n < 2 => Some((Job::Running(n + 1), vec![])),
            (_, Event::Finish) => Some((Job::Done, vec![])),
            _ => None,
        }
    }
}

fn job_rules() -> RuleSet<Job> {
    RuleSet::<Job>::new()
        .invariant("retry_limit", |s| {
            if matches!(s, Job::Running(3..)) {
                Err("too many retries")
            } else {
                Ok(())
            }
        })
        .terminal_immutable()
}

fn job_events(_: &Job) -> Vec<Event> {
    vec![Event::Retry, Event::Finish]
}

#[test]
fn readme_job_machine_and_phase_graph_mermaid() {
    let proof = Proof::new(Job::Running(0), job_events, job_rules());

    let report = proof.verify(100).assert_ok();
    assert!(report.exhaustive);

    let mermaid = proof.graph().to_mermaid();
    assert!(mermaid.contains("stateDiagram-v2"));
    assert!(mermaid.contains("Running"));
    assert!(mermaid.contains("Done"));
}

#[test]
fn ruleset_works_with_verify_and_verify_parallel() {
    let proof = Proof::new(Job::Running(0), job_events, job_rules());

    let seq = proof.verify(100).expect("sequential verify must pass");
    let par = proof
        .verify_parallel(100)
        .expect("parallel verify must pass");

    assert!(seq.exhaustive);
    assert_eq!(seq, par);

    // Counterexamples match too.
    let rules = || job_rules().invariant("never_retried", |s| *s != Job::Running(1));
    let broken = Proof::new(Job::Running(0), job_events, rules());
    let seq_err = broken.verify(100).unwrap_err();
    let par_err = broken.verify_parallel(100).unwrap_err();
    assert_eq!(seq_err.trace, vec![Event::Retry]);
    assert_eq!(par_err, seq_err);
}

#[test]
fn usize_zero_converts_without_panicking_and_proves_nothing() {
    let config = VerifyConfig::from(0);
    assert!(matches!(
        config.mode,
        Mode::Exhaustive { max_states: 0, .. }
    ));

    let proof = Proof::new(Job::Running(0), job_events, job_rules());
    for report in [proof.verify(0).unwrap(), proof.verify_parallel(0).unwrap()] {
        assert_eq!(report.states_explored, 0);
        assert!(!report.exhaustive, "0 explored states is not a proof");
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum DriverEffect {
    NextRetry,
    Complete,
}

struct DriverJob;

impl Machine for DriverJob {
    type State = Job;
    type Event = Event;
    type Effect = DriverEffect;
    type Ctx = ();

    fn transition(
        s: &Self::State,
        e: &Self::Event,
        _: &(),
    ) -> Option<(Self::State, Vec<DriverEffect>)> {
        match (*s, e) {
            (Job::Running(n), Event::Retry) if n < 1 => {
                Some((Job::Running(n + 1), vec![DriverEffect::NextRetry]))
            }
            (Job::Running(_), Event::Retry) => {
                Some((Job::Running(2), vec![DriverEffect::Complete]))
            }
            (_, Event::Finish) => Some((Job::Done, vec![])),
            (Job::Done, Event::Retry) => None,
        }
    }
}

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("expected immediately-ready future"),
    }
}

#[test]
fn actor_standalone_step_and_driver_into_future() {
    // 1. Standalone actor: sync step (accepted + rejected)
    let mut a1 = Actor::<DriverJob>::standalone(Job::Running(0), ());
    let out = a1.step(&Event::Retry);
    assert!(out.accepted);
    assert_eq!(*a1.state(), Job::Running(1));
    assert_eq!(out.effects.into_vec(), vec![DriverEffect::NextRetry]);
    let done = a1.step(&Event::Finish);
    assert!(done.accepted);
    assert!(done.effects.is_empty());
    let rejected = a1.step(&Event::Retry);
    assert!(!rejected.accepted);
    assert!(rejected.effects.is_empty());

    // 2. Driver-backed actor: async IntoFuture (`actor.await`)
    let mut events = VecDeque::from([Event::Retry]);
    let driver = fn_driver(
        move |_state: &Job| {
            let next = events.pop_front();
            async move { next }
        },
        |eff: DriverEffect| async move {
            Ok::<Vec<Event>, ()>(match eff {
                DriverEffect::NextRetry => vec![Event::Retry],
                DriverEffect::Complete => vec![Event::Finish],
            })
        },
    );
    let actor = Actor::<DriverJob, _>::new(Job::Running(0), (), driver);
    let final_state =
        block_on_ready(async move { actor.await }).expect("driver-backed actor.await must succeed");
    assert_eq!(final_state, Job::Done);
}

#[test]
fn check_lock_order_reports_exhaustiveness() {
    let init = Job::Running(0);

    let full = check_lock_order::<Job, &str, _, _, _>(
        &init,
        &(),
        job_events,
        |s, _| match s {
            Job::Running(1) => vec!["lock_a"],
            _ => vec![],
        },
        |s, e| match (s, e) {
            (Job::Running(1), Event::Finish) => vec!["lock_b"],
            _ => vec![],
        },
        100,
    );
    assert!(full.is_ok(), "ordered locks must be acyclic");
    assert!(full.is_exhaustive());

    let capped = check_lock_order::<Job, &str, _, _, _>(
        &init,
        &(),
        job_events,
        |_, _| vec![],
        |_, _| vec![],
        1,
    );
    assert!(capped.is_ok(), "bounded lock check must succeed");
    assert!(!capped.is_exhaustive());
}

#[test]
#[should_panic(expected = "verification explored 0 states (no initial seeds or max_states == 0)")]
fn zero_state_cap_assert_ok_has_clear_panic_message() {
    let proof = Proof::new(Job::Running(0), job_events, RuleSet::<Job>::new());
    let _ = proof.verify(0).assert_ok();
}

#[test]
#[should_panic(expected = "verification explored 0 states (no initial seeds or max_states == 0)")]
fn empty_seeds_assert_ok_has_clear_panic_message() {
    let proof = Proof::new(Job::Running(0), job_events, RuleSet::<Job>::new());
    let report = proof.verify_from_seeds(&[], 100).unwrap();
    assert!(!report.exhaustive, "0 explored states is not a proof");
    // The parallel engine agrees on a search that explores nothing.
    let parallel = proof.verify_parallel(0).unwrap();
    assert_eq!(parallel, proof.verify(0).unwrap());
    assert_eq!(
        (parallel.states_explored, parallel.exhaustive),
        (report.states_explored, report.exhaustive)
    );
    let _ = proof.verify_from_seeds(&[], 100).assert_ok();
}

#[test]
fn empty_seeds_still_report_skipped_reachability_lint() {
    let rules = RuleSet::<Job>::new().can_always_reach_terminal();
    let proof = Proof::new(Job::Running(0), job_events, rules);
    let report = proof.verify_from_seeds(&[], 100).unwrap();
    assert!(!report.exhaustive);
    assert!(
        report.has_lints(),
        "an empty search must still say the reachability rule was not checked"
    );
}

#[test]
fn assert_ok_bounded_allows_non_exhaustive_fuzz_runs_and_bounded_lints() {
    let rules = RuleSet::<Job>::new().can_always_reach_terminal();
    let proof = Proof::new(Job::Running(0), job_events, rules);
    let report = proof
        .verify(VerifyConfig::fuzz(10, 4, 42))
        .assert_ok_bounded();
    assert!(!report.exhaustive);
    assert!(report.states_explored > 0);
    assert!(
        report.has_lints(),
        "bounded fuzz run with reachability rule emits advisory lint and must still pass assert_ok_bounded"
    );
}

#[test]
#[should_panic(expected = "verification failed with violation:")]
fn assert_ok_bounded_panics_on_violation() {
    let rules = RuleSet::<Job>::new().invariant("never_run", |s| !matches!(s, Job::Running(1)));
    let proof = Proof::new(Job::Running(0), job_events, rules);
    let _ = proof
        .verify(VerifyConfig::fuzz(50, 4, 42))
        .assert_ok_bounded();
}
