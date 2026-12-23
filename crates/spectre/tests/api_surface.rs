#![cfg(all(feature = "derive", feature = "verify"))]

//! Compile-time and runtime API surface tests covering the README quickstart,
//! phase graph export, sync/async `Actor` + `Driver`, shared `RuleSet` across `verify`
//! and `verify_parallel`, and `check_lock_order`.

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use spectre::concurrency::check_lock_order;
use spectre::verify::{Model, RuleSet, VerifyConfig, assert_verified, verify, verify_parallel};
use spectre::{Actor, HasPhase, Machine, Phase};

// Exact README `Job` machine
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Phase)]
enum Job {
    Running(u8),
    #[terminal]
    Done,
}

#[derive(Clone, Debug)]
enum Event {
    Retry,
    Finish,
}

impl Machine for Job {
    type State = Self;
    type Event = Event;
    type Phase = JobPhase;
    type Effect = ();
    type Ctx = ();

    fn phase(s: &Self) -> Self::Phase {
        s.phase()
    }

    fn is_terminal(s: &Self) -> bool {
        s.is_terminal()
    }

    fn transition(s: &Self, e: &Event, _: &()) -> (Self, Vec<()>) {
        match (*s, e) {
            (Job::Running(n), Event::Retry) if n < 2 => (Job::Running(n + 1), vec![]),
            (_, Event::Finish) => (Job::Done, vec![]),
            _ => (*s, vec![]),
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
    let init = Job::Running(0);
    let model = Model::new((), job_events, job_rules());

    assert_verified!(
        model.verify(&init, VerifyConfig::exhaustive(100)),
        exhaustive
    );

    let mermaid = model.graph(&init).to_mermaid();
    assert!(mermaid.contains("stateDiagram-v2"));
    assert!(mermaid.contains("Running"));
    assert!(mermaid.contains("Done"));
}

#[test]
fn ruleset_works_with_verify_and_verify_parallel() {
    let init = Job::Running(0);
    let rules = job_rules();

    let seq = verify(
        &init,
        &(),
        &rules,
        job_events,
        VerifyConfig::exhaustive(100),
    )
    .expect("sequential verify must pass");
    let par = verify_parallel(
        &init,
        &(),
        &rules,
        job_events,
        VerifyConfig::exhaustive(100),
    )
    .expect("parallel verify must pass");

    assert!(seq.exhaustive);
    assert_eq!(seq, par);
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
    type Phase = JobPhase;
    type Effect = DriverEffect;
    type Ctx = ();

    fn phase(s: &Self::State) -> Self::Phase {
        s.phase()
    }

    fn is_terminal(s: &Self::State) -> bool {
        s.is_terminal()
    }

    fn transition(s: &Self::State, e: &Self::Event, _: &()) -> (Self::State, Vec<DriverEffect>) {
        match (*s, e) {
            (Job::Running(n), Event::Retry) if n < 1 => {
                (Job::Running(n + 1), vec![DriverEffect::NextRetry])
            }
            (Job::Running(_), Event::Retry) => (Job::Running(2), vec![DriverEffect::Complete]),
            (_, Event::Finish) => (Job::Done, vec![]),
            (Job::Done, Event::Retry) => (Job::Done, vec![]),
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
fn actor_standalone_dispatch_try_drive_and_run_async() {
    // dispatch
    let mut a1 = Actor::<DriverJob>::standalone(Job::Running(0), ());
    let fx = a1.dispatch(&Event::Retry);
    assert_eq!(*a1.state(), Job::Running(1));
    assert_eq!(fx, vec![DriverEffect::NextRetry]);

    // try_drive
    let mut a2 = Actor::<DriverJob>::standalone(Job::Running(0), ());
    a2.try_drive(Event::Retry, |eff| -> Result<Vec<Event>, ()> {
        Ok(match eff {
            DriverEffect::NextRetry => vec![Event::Retry],
            DriverEffect::Complete => vec![Event::Finish],
        })
    })
    .expect("sync actor try_drive must succeed");
    assert!(a2.is_terminal());
    assert_eq!(*a2.state(), Job::Done);

    // run_async
    let mut a3 = Actor::<DriverJob>::standalone(Job::Running(0), ());
    block_on_ready(a3.run_async(Event::Retry, |eff| async move {
        Ok::<Vec<Event>, ()>(match eff {
            DriverEffect::NextRetry => vec![Event::Retry],
            DriverEffect::Complete => vec![Event::Finish],
        })
    }))
    .expect("async actor run_async must succeed");
    assert!(a3.is_terminal());
    assert_eq!(*a3.state(), Job::Done);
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
    )
    .expect("ordered locks must be acyclic");
    assert!(full.is_exhaustive());

    let capped = check_lock_order::<Job, &str, _, _, _>(
        &init,
        &(),
        job_events,
        |_, _| vec![],
        |_, _| vec![],
        1,
    )
    .expect("bounded lock check must succeed");
    assert!(!capped.is_exhaustive());
}
