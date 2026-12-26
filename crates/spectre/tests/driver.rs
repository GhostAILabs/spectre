use core::future::{Future, IntoFuture};
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use spectre::driver::{DriverError, fn_driver};
use spectre::{Actor, Driver, HasPhase, Machine};

#[derive(Debug, Clone, PartialEq, Eq)]
struct JobState {
    count: u32,
    done: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum JobPhase {
    Running,
    Done,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JobEvent {
    Tick,
    Step(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JobEffect {
    EmitFollowUp(u32),
    NotifyDone(u32),
    Fail,
}

struct JobMachine;

impl HasPhase for JobState {
    type Phase = JobPhase;

    fn phase(&self) -> Self::Phase {
        if self.done {
            JobPhase::Done
        } else {
            JobPhase::Running
        }
    }

    fn is_terminal(&self) -> bool {
        self.done
    }
}

impl Machine for JobMachine {
    type State = JobState;
    type Event = JobEvent;
    type Effect = JobEffect;
    type Ctx = u32; // target count to finish on Tick

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        target: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        if state.done {
            return None;
        }
        let mut next = state.clone();
        let mut fx = Vec::new();
        match *event {
            JobEvent::Tick => {
                next.count += 1;
                if next.count >= *target {
                    next.done = true;
                    fx.push(JobEffect::NotifyDone(next.count));
                }
            }
            JobEvent::Step(n) => {
                next.count += n;
                if n == 99 {
                    fx.push(JobEffect::Fail);
                } else if next.count < *target {
                    fx.push(JobEffect::EmitFollowUp(1));
                } else {
                    next.done = true;
                    fx.push(JobEffect::NotifyDone(next.count));
                }
            }
        }
        Some((next, fx))
    }
}

/// Stateful struct implementing `Driver<JobMachine>` — shares `&mut self` across
/// `next_event` and `handle` with zero `Arc<Mutex<_>>`.
struct ScriptedDriver {
    events: VecDeque<JobEvent>,
    seen: Vec<JobEffect>,
    observed_counts: Vec<u32>,
}

impl ScriptedDriver {
    fn new(events: impl IntoIterator<Item = JobEvent>) -> Self {
        Self {
            events: events.into_iter().collect(),
            seen: Vec::new(),
            observed_counts: Vec::new(),
        }
    }
}

impl Driver<JobMachine> for ScriptedDriver {
    type Error = &'static str;

    async fn next_event(&mut self, state: &JobState) -> Option<JobEvent> {
        self.observed_counts.push(state.count);
        self.events.pop_front()
    }

    async fn handle(&mut self, effect: JobEffect) -> Result<Vec<JobEvent>, Self::Error> {
        self.seen.push(effect.clone());
        match effect {
            JobEffect::EmitFollowUp(n) => Ok(vec![JobEvent::Step(n)]),
            // Even if a follow-up is returned after entering terminal, Actor stops cleanly.
            JobEffect::NotifyDone(_) => Ok(vec![JobEvent::Tick]),
            JobEffect::Fail => Err("driver boom"),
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
fn standalone_actor_step_advances_state_and_reports_outcome() {
    let mut actor = Actor::<JobMachine>::standalone(
        JobState {
            count: 0,
            done: false,
        },
        3,
    );
    assert_eq!(actor.phase(), JobPhase::Running);
    assert!(!actor.is_terminal());

    let outcome = actor.step(&JobEvent::Tick);
    assert!(outcome.accepted);
    assert!(outcome.effects.is_empty());
    assert_eq!(actor.state().count, 1);

    let outcome = actor.step(&JobEvent::Step(1));
    assert!(outcome.accepted);
    assert_eq!(outcome.effects.into_vec(), vec![JobEffect::EmitFollowUp(1)]);
    assert_eq!(actor.state().count, 2);

    let outcome = actor.step(&JobEvent::Step(1));
    assert!(outcome.accepted);
    assert_eq!(outcome.effects.into_vec(), vec![JobEffect::NotifyDone(3)]);
    assert!(actor.is_terminal());
    assert_eq!(actor.phase(), JobPhase::Done);

    // Terminal state rejects subsequent events without changing state.
    let rejected = actor.step(&JobEvent::Tick);
    assert!(!rejected.accepted);
    assert!(rejected.effects.is_empty());

    let final_state = actor.into_state();
    assert_eq!(
        final_state,
        JobState {
            count: 3,
            done: true
        }
    );
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "unhandled effect")]
fn dropping_unhandled_pending_effects_panics_in_debug() {
    let mut actor = Actor::<JobMachine>::standalone(
        JobState {
            count: 0,
            done: false,
        },
        5,
    );
    let _ = actor.step(&JobEvent::Step(1)).accepted;
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "unhandled effect")]
fn inspecting_pending_effects_without_consuming_still_panics_in_debug() {
    let mut actor = Actor::<JobMachine>::standalone(
        JobState {
            count: 0,
            done: false,
        },
        5,
    );
    let outcome = actor.step(&JobEvent::Step(1));
    assert!(outcome.accepted);
    assert!(!outcome.effects.is_empty());
    assert_eq!(outcome.effects.len(), 1);
    assert_eq!(outcome.effects.as_slice(), &[JobEffect::EmitFollowUp(1)]);
    // Dropped without consuming or ignoring -> must panic.
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "unhandled effect")]
fn dropping_unhandled_cloned_pending_effects_panics_in_debug() {
    let mut actor = Actor::<JobMachine>::standalone(
        JobState {
            count: 0,
            done: false,
        },
        5,
    );
    let outcome = actor.step(&JobEvent::Step(1));
    let cloned = outcome.clone();
    assert_eq!(outcome, cloned);
    outcome.effects.ignore();
    // `cloned` still holds unhandled effects -> must panic on drop.
    drop(cloned);
}

#[test]
fn pending_effects_empty_and_consumption_methods_never_panic() {
    let mut actor = Actor::<JobMachine>::standalone(
        JobState {
            count: 0,
            done: false,
        },
        20,
    );

    // Accepted transition with empty effects never panics when dropped directly.
    assert!(actor.step(&JobEvent::Tick).accepted);

    // `into_vec`
    let out = actor.step(&JobEvent::Step(1));
    assert_eq!(out.effects.len(), 1);
    assert_eq!(out.effects.as_slice(), &[JobEffect::EmitFollowUp(1)]);
    assert_eq!(out.effects.into_vec(), vec![JobEffect::EmitFollowUp(1)]);

    // `into_iter`
    let mut iter_seen = Vec::new();
    for fx in actor.step(&JobEvent::Step(1)).effects {
        iter_seen.push(fx);
    }
    assert_eq!(iter_seen, vec![JobEffect::EmitFollowUp(1)]);

    // `handle_each`
    let mut handled_seen = Vec::new();
    actor
        .step(&JobEvent::Step(1))
        .effects
        .handle_each(|fx| handled_seen.push(fx));
    assert_eq!(handled_seen, vec![JobEffect::EmitFollowUp(1)]);

    // `drain` + `clone` after drain
    let mut drained_out = actor.step(&JobEvent::Step(1));
    let drained: Vec<_> = drained_out.effects.drain().collect();
    assert_eq!(drained, vec![JobEffect::EmitFollowUp(1)]);
    assert!(drained_out.effects.is_empty());
    let cloned_empty = drained_out.clone();
    assert!(cloned_empty.effects.is_empty());

    // `ignore` & `StepOutcome::ignore_effects` & `StepOutcome::into_effects`
    let ignored = actor.step(&JobEvent::Step(1));
    assert!(ignored.accepted);
    ignored.effects.ignore();

    assert!(actor.step(&JobEvent::Step(1)).ignore_effects());
    assert_eq!(
        actor.step(&JobEvent::Step(1)).into_effects(),
        vec![JobEffect::EmitFollowUp(1)]
    );

    // `Clone` + `PartialEq` + `Debug` when both original and clone are handled.
    let o1 = actor.step(&JobEvent::Step(1));
    let o2 = o1.clone();
    assert_eq!(o1, o2);
    assert!(format!("{:?}", o1.effects).contains("EmitFollowUp"));
    o1.effects.ignore();
    o2.effects.ignore();

    // Unwinding during an unrelated panic must not double-panic in `PendingEffects::drop`.
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _unhandled = actor.step(&JobEvent::Step(1));
        panic!("original panic");
    }));
    let err = unwind.expect_err("inner panic should unwind cleanly");
    assert_eq!(err.downcast_ref::<&str>(), Some(&"original panic"));

    // Rejected transition (empty effects) never panics when dropped directly.
    let mut terminal_actor = Actor::<JobMachine>::standalone(
        JobState {
            count: 3,
            done: true,
        },
        3,
    );
    assert!(!terminal_actor.step(&JobEvent::Tick).accepted);
}

#[test]
fn actor_step_with_handles_effects_inline_for_standalone_and_driven_actors() {
    // 1. Standalone actor
    let mut actor = Actor::<JobMachine>::standalone(
        JobState {
            count: 0,
            done: false,
        },
        3,
    );
    let mut seen = Vec::new();

    // Accepted with no effects
    assert!(actor.step_with(JobEvent::Tick, |fx| seen.push(fx)));
    assert_eq!(actor.state().count, 1);
    assert!(seen.is_empty());

    // Accepted with effect
    assert!(actor.step_with(JobEvent::Step(1), |fx| seen.push(fx)));
    assert_eq!(actor.state().count, 2);
    assert_eq!(seen, vec![JobEffect::EmitFollowUp(1)]);

    // Accepted reaching terminal with effect
    assert!(actor.step_with(JobEvent::Step(1), |fx| seen.push(fx)));
    assert!(actor.is_terminal());
    assert_eq!(
        seen,
        vec![JobEffect::EmitFollowUp(1), JobEffect::NotifyDone(3)]
    );

    // Rejected transition does not mutate state or invoke callback
    assert!(!actor.step_with(JobEvent::Tick, |fx| seen.push(fx)));
    assert_eq!(seen.len(), 2);

    // 2. Driver-backed actor (`Actor<M, D>`) also supports `step_with`
    let mut driven = Actor::<JobMachine, _>::new(
        JobState {
            count: 0,
            done: false,
        },
        2,
        ScriptedDriver::new([]),
    );
    let mut driven_seen = Vec::new();
    assert!(driven.step_with(JobEvent::Step(2), |fx| driven_seen.push(fx)));
    assert!(driven.is_terminal());
    assert_eq!(driven_seen, vec![JobEffect::NotifyDone(2)]);
}

#[test]
fn fn_driver_propagates_errors_enforces_max_effect_steps_and_handles_multiple_followups() {
    // 1. Multiple follow-up events returned from a single effect drain until terminal.
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_fx = Arc::clone(&seen);
    let mut events = VecDeque::from([JobEvent::Step(1)]);
    let driver = fn_driver(
        move |_state: &JobState| {
            let next = events.pop_front();
            async move { next }
        },
        move |effect: JobEffect| {
            let seen = Arc::clone(&seen_fx);
            async move {
                seen.lock().unwrap().push(effect.clone());
                match effect {
                    JobEffect::EmitFollowUp(n) => {
                        Ok::<_, &'static str>(vec![JobEvent::Tick, JobEvent::Step(n)])
                    }
                    JobEffect::NotifyDone(_) => Ok(vec![JobEvent::Tick]),
                    JobEffect::Fail => Err("boom"),
                }
            }
        },
    );
    let actor = Actor::<JobMachine, _>::new(
        JobState {
            count: 0,
            done: false,
        },
        4,
        driver,
    );
    let final_state = block_on_ready(async move { actor.await }).unwrap();
    assert_eq!(
        final_state,
        JobState {
            count: 4,
            done: true
        }
    );
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            JobEffect::EmitFollowUp(1),
            JobEffect::EmitFollowUp(1),
            JobEffect::NotifyDone(4),
        ]
    );

    // 2. Effect handler errors propagate as DriverError::Driver.
    let mut err_events = VecDeque::from([JobEvent::Step(99)]);
    let err_driver = fn_driver(
        move |_state: &JobState| {
            let next = err_events.pop_front();
            async move { next }
        },
        move |effect: JobEffect| async move {
            match effect {
                JobEffect::Fail => Err("boom"),
                _ => Ok(Vec::new()),
            }
        },
    );
    let actor = Actor::<JobMachine, _>::new(
        JobState {
            count: 0,
            done: false,
        },
        10,
        err_driver,
    );
    let err = block_on_ready(async move { actor.await }).unwrap_err();
    assert_eq!(err, DriverError::Driver("boom"));

    // 3. max_effect_steps guard catches runaway follow-up loops.
    let mut loop_events = VecDeque::from([JobEvent::Step(1)]);
    let loop_driver = fn_driver(
        move |_state: &JobState| {
            let next = loop_events.pop_front();
            async move { next }
        },
        move |_effect: JobEffect| async move { Ok::<_, &'static str>(vec![JobEvent::Step(1)]) },
    );
    let actor = Actor::<JobMachine, _>::new(
        JobState {
            count: 0,
            done: false,
        },
        100,
        loop_driver,
    )
    .with_max_effect_steps(2);
    let err = block_on_ready(async move { actor.await }).unwrap_err();
    assert_eq!(err, DriverError::MaxEffectStepsExceeded { max_steps: 2 });
}

#[test]
fn struct_driver_and_actor_into_future_work_without_external_runtime() {
    let mut actor = Actor::<JobMachine, _>::new(
        JobState {
            count: 0,
            done: false,
        },
        3,
        ScriptedDriver::new([JobEvent::Tick, JobEvent::Step(1)]),
    );

    assert_eq!(actor.state().count, 0);
    assert!(actor.driver().seen.is_empty());
    actor.driver_mut().observed_counts.clear();

    let final_state = block_on_ready(async move { actor.await }).unwrap();
    assert_eq!(
        final_state,
        JobState {
            count: 3,
            done: true
        }
    );
}

#[test]
fn struct_driver_exits_on_none_propagates_errors_and_enforces_max_effect_steps() {
    // 1. Clean exit when next_event returns None.
    let actor = Actor::<JobMachine, _>::new(
        JobState {
            count: 0,
            done: false,
        },
        10,
        ScriptedDriver::new([JobEvent::Tick, JobEvent::Tick]),
    );
    let final_state = block_on_ready(actor.into_future()).unwrap();
    assert_eq!(
        final_state,
        JobState {
            count: 2,
            done: false
        }
    );

    // 2. Error propagation from Driver::handle preserves actor state and driver.
    let mut failing_actor = Actor::<JobMachine, _>::new(
        JobState {
            count: 0,
            done: false,
        },
        10,
        ScriptedDriver::new([JobEvent::Step(99)]),
    );
    let err = block_on_ready(failing_actor.run()).unwrap_err();
    assert_eq!(err, DriverError::Driver("driver boom"));
    assert!(err.to_string().contains("driver boom"));
    // State advanced before effect execution and remains inspectable after error.
    assert_eq!(
        *failing_actor.state(),
        JobState {
            count: 99,
            done: false,
        }
    );
    assert_eq!(failing_actor.driver().seen, vec![JobEffect::Fail]);

    // 3. max_effect_steps guard catches runaway follow-up chains.
    let mut runaway_actor = Actor::<JobMachine, _>::new(
        JobState {
            count: 0,
            done: false,
        },
        10,
        ScriptedDriver::new([JobEvent::Step(1)]),
    )
    .with_max_effect_steps(2);
    let err = block_on_ready(runaway_actor.run()).unwrap_err();
    assert_eq!(err, DriverError::MaxEffectStepsExceeded { max_steps: 2 });

    // 4. DriverError::source() delegates to inner std::error::Error.
    let io_err = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe closed");
    let driver_err = DriverError::Driver(io_err);
    let src = std::error::Error::source(&driver_err).expect("Driver variant must expose source()");
    assert!(src.to_string().contains("pipe closed"));
    let limit_err: DriverError<std::io::Error> =
        DriverError::MaxEffectStepsExceeded { max_steps: 5 };
    assert!(std::error::Error::source(&limit_err).is_none());
}

#[test]
fn fn_driver_and_with_driver_work_without_external_runtime() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_fx = Arc::clone(&seen);
    let mut events = VecDeque::from([JobEvent::Tick, JobEvent::Step(1)]);

    let driver = fn_driver(
        move |_state: &JobState| {
            let next = events.pop_front();
            async move { next }
        },
        move |effect: JobEffect| {
            let seen = Arc::clone(&seen_fx);
            async move {
                seen.lock().unwrap().push(effect.clone());
                match effect {
                    JobEffect::EmitFollowUp(n) => Ok::<_, &'static str>(vec![JobEvent::Step(n)]),
                    JobEffect::NotifyDone(_) => Ok(Vec::new()),
                    JobEffect::Fail => Err("fn_driver boom"),
                }
            }
        },
    );

    let actor = Actor::<JobMachine, _>::new(
        JobState {
            count: 0,
            done: false,
        },
        3,
        driver,
    );

    let final_state = block_on_ready(async move { actor.await }).unwrap();
    assert_eq!(
        final_state,
        JobState {
            count: 3,
            done: true
        }
    );
    assert_eq!(
        *seen.lock().unwrap(),
        vec![JobEffect::EmitFollowUp(1), JobEffect::NotifyDone(3)]
    );
}

mod tokio_tests {
    use super::*;
    use std::convert::Infallible;
    use std::sync::{Arc, Mutex};

    struct ChannelDriver {
        rx: tokio::sync::mpsc::Receiver<JobEvent>,
        seen: Arc<Mutex<Vec<JobEffect>>>,
    }

    impl Driver<JobMachine> for ChannelDriver {
        type Error = Infallible;

        async fn next_event(&mut self, _state: &JobState) -> Option<JobEvent> {
            self.rx.recv().await
        }

        async fn handle(&mut self, effect: JobEffect) -> Result<Vec<JobEvent>, Self::Error> {
            self.seen.lock().unwrap().push(effect.clone());
            match effect {
                JobEffect::EmitFollowUp(n) => Ok(vec![JobEvent::Step(n)]),
                JobEffect::NotifyDone(_) | JobEffect::Fail => Ok(Vec::new()),
            }
        }
    }

    #[tokio::test]
    async fn tokio_spawn_actor_into_future_drives_to_terminal() {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let seen = Arc::new(Mutex::new(Vec::new()));

        let actor = Actor::<JobMachine, _>::new(
            JobState {
                count: 0,
                done: false,
            },
            3,
            ChannelDriver {
                rx,
                seen: Arc::clone(&seen),
            },
        );

        let handle = tokio::spawn(actor.into_future());
        tx.send(JobEvent::Tick).await.unwrap();
        tx.send(JobEvent::Step(1)).await.unwrap();

        let final_state = handle.await.unwrap().unwrap();
        assert_eq!(
            final_state,
            JobState {
                count: 3,
                done: true
            }
        );
        assert_eq!(
            *seen.lock().unwrap(),
            vec![JobEffect::EmitFollowUp(1), JobEffect::NotifyDone(3)]
        );
    }
}

mod reconcile_tests {
    use std::cell::Cell;

    use spectre::Machine;
    use spectre::driver::{DriverError, ReconcileDriver, ReconcileOutcome};

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ReplicaSetState {
        desired: u32,
        ready: u32,
        terminated: bool,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    enum ReplicaPhase {
        Scaling,
        Steady,
        Terminated,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ReplicaEvent {
        ObservedReady(u32),
        PodCreated,
        PodDeleted,
        SetDesired(u32),
        Terminate,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ReplicaEffect {
        CreatePod,
        DeletePod,
        EmitDeletedAudit,
    }

    struct ReplicaSetMachine;

    impl spectre::HasPhase for ReplicaSetState {
        type Phase = ReplicaPhase;

        fn phase(&self) -> Self::Phase {
            if self.terminated {
                ReplicaPhase::Terminated
            } else if self.ready == self.desired {
                ReplicaPhase::Steady
            } else {
                ReplicaPhase::Scaling
            }
        }

        fn is_terminal(&self) -> bool {
            self.terminated
        }
    }

    impl Machine for ReplicaSetMachine {
        type State = ReplicaSetState;
        type Event = ReplicaEvent;
        type Effect = ReplicaEffect;
        type Ctx = u32; // max pod cap

        fn transition(
            state: &Self::State,
            event: &Self::Event,
            max_pods: &Self::Ctx,
        ) -> Option<(Self::State, Vec<Self::Effect>)> {
            if state.terminated {
                return None;
            }
            let mut next = state.clone();
            let mut fx = Vec::new();
            let target = state.desired.min(*max_pods);

            match *event {
                ReplicaEvent::ObservedReady(actual) => {
                    next.ready = actual;
                    if actual < target {
                        fx.push(ReplicaEffect::CreatePod);
                    } else if actual > target {
                        fx.push(ReplicaEffect::DeletePod);
                    }
                }
                ReplicaEvent::PodCreated => {
                    next.ready += 1;
                    if next.ready < target {
                        fx.push(ReplicaEffect::CreatePod);
                    }
                }
                ReplicaEvent::PodDeleted => {
                    next.ready = next.ready.saturating_sub(1);
                    if next.ready > target {
                        fx.push(ReplicaEffect::DeletePod);
                    }
                }
                ReplicaEvent::SetDesired(desired) => {
                    next.desired = desired;
                }
                ReplicaEvent::Terminate => {
                    next.terminated = true;
                    fx.push(ReplicaEffect::EmitDeletedAudit);
                }
            }
            Some((next, fx))
        }
    }

    #[test]
    fn reconcile_once_scales_replicas_and_goes_idle() {
        let mut driver = ReconcileDriver::<ReplicaSetMachine>::new(
            ReplicaSetState {
                desired: 3,
                ready: 0,
                terminated: false,
            },
            10,
        );
        assert_eq!(*driver.ctx(), 10);
        assert_eq!(driver.phase(), ReplicaPhase::Scaling);

        let cluster_pods = Cell::new(0u32);

        // Single reconcile_once observes 0 pods, creates 3 via chained follow-ups.
        let outcome = driver
            .reconcile_once(
                |s| {
                    let actual = cluster_pods.get();
                    if actual != s.desired {
                        Some(ReplicaEvent::ObservedReady(actual))
                    } else {
                        None
                    }
                },
                |fx| match fx {
                    ReplicaEffect::CreatePod => {
                        cluster_pods.set(cluster_pods.get() + 1);
                        Some(ReplicaEvent::PodCreated)
                    }
                    ReplicaEffect::DeletePod => {
                        cluster_pods.set(cluster_pods.get().saturating_sub(1));
                        Some(ReplicaEvent::PodDeleted)
                    }
                    ReplicaEffect::EmitDeletedAudit => None,
                },
            )
            .unwrap();

        assert_eq!(
            outcome,
            ReconcileOutcome::Reconciled {
                transitions: 4, // ObservedReady(0) + 3x PodCreated
                effects_handled: 3,
            }
        );
        assert_eq!(cluster_pods.get(), 3);
        assert_eq!(driver.state().ready, 3);
        assert_eq!(driver.phase(), ReplicaPhase::Steady);

        // Next reconcile_once observes desired == actual and reports Idle.
        let idle = driver
            .reconcile_once(
                |s| {
                    let actual = cluster_pods.get();
                    (actual != s.desired).then_some(ReplicaEvent::ObservedReady(actual))
                },
                |_| None,
            )
            .unwrap();
        assert_eq!(idle, ReconcileOutcome::Idle);

        // Scale desired state down to 1 via a verified transition, then terminate.
        let _ = driver
            .reconcile_once(|_| Some(ReplicaEvent::SetDesired(1)), |_| None)
            .unwrap();
        let _ = driver
            .reconcile_once(
                |_| Some(ReplicaEvent::Terminate),
                |_| Some(ReplicaEvent::PodCreated), // ignored once terminal
            )
            .unwrap();
        assert!(driver.is_terminal());
        assert_eq!(
            driver
                .reconcile_once(|_| Some(ReplicaEvent::PodCreated), |_| None)
                .unwrap(),
            ReconcileOutcome::Idle
        );

        let final_state = driver.into_state();
        assert!(final_state.terminated);
    }

    #[test]
    fn reconcile_until_idle_converges_across_rounds_and_enforces_max_rounds() {
        let mut driver = ReconcileDriver::<ReplicaSetMachine>::new(
            ReplicaSetState {
                desired: 3,
                ready: 0,
                terminated: false,
            },
            10,
        );
        let cluster_pods = Cell::new(0u32);

        // Each round creates one pod without chaining follow-ups; observe drives the next round.
        let rounds = driver
            .reconcile_until_idle(
                5,
                |s| {
                    let actual = cluster_pods.get();
                    (actual != s.desired).then_some(ReplicaEvent::ObservedReady(actual))
                },
                |fx| {
                    if fx == ReplicaEffect::CreatePod {
                        cluster_pods.set(cluster_pods.get() + 1);
                    }
                    None
                },
            )
            .unwrap();

        assert_eq!(rounds, 3);
        assert_eq!(cluster_pods.get(), 3);

        // Now require 3 more pods via a verified transition, but cap max_rounds at 2 -> MaxRoundsExceeded.
        let _ = driver
            .reconcile_once(|_| Some(ReplicaEvent::SetDesired(6)), |_| None)
            .unwrap();
        let err = driver
            .reconcile_until_idle(
                2,
                |s| {
                    let actual = cluster_pods.get();
                    (actual != s.desired).then_some(ReplicaEvent::ObservedReady(actual))
                },
                |fx| {
                    if fx == ReplicaEffect::CreatePod {
                        cluster_pods.set(cluster_pods.get() + 1);
                    }
                    None
                },
            )
            .unwrap_err();
        assert_eq!(err, DriverError::MaxRoundsExceeded { max_rounds: 2 });
        assert!(err.to_string().contains("max_rounds (2)"));
    }

    #[test]
    fn reconcile_driver_enforces_max_effect_steps() {
        let mut driver = ReconcileDriver::<ReplicaSetMachine>::new(
            ReplicaSetState {
                desired: 10,
                ready: 0,
                terminated: false,
            },
            10,
        )
        .with_max_effect_steps(2);

        let err = driver
            .reconcile_once(
                |_| Some(ReplicaEvent::ObservedReady(0)),
                |_| Some(ReplicaEvent::PodCreated),
            )
            .unwrap_err();

        assert_eq!(err, DriverError::MaxEffectStepsExceeded { max_steps: 2 });
        assert!(err.to_string().contains("max_effect_steps (2)"));
    }
}

mod commit_and_pending_effects_tests {
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    use std::collections::VecDeque;

    use spectre::driver::{Actor, Driver, DriverError};
    use spectre::{HasPhase, Machine};

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct BatchState {
        step: u32,
        done: bool,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    enum BatchPhase {
        Active,
        Done,
    }

    impl HasPhase for BatchState {
        type Phase = BatchPhase;

        fn phase(&self) -> Self::Phase {
            if self.done {
                BatchPhase::Done
            } else {
                BatchPhase::Active
            }
        }

        fn is_terminal(&self) -> bool {
            self.done
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum BatchEvent {
        EmitTwo,
        Finish,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum BatchEffect {
        First,
        Second,
    }

    struct BatchMachine;

    impl Machine for BatchMachine {
        type State = BatchState;
        type Event = BatchEvent;
        type Effect = BatchEffect;
        type Ctx = ();

        fn transition(
            state: &Self::State,
            event: &Self::Event,
            _ctx: &Self::Ctx,
        ) -> Option<(Self::State, Vec<Self::Effect>)> {
            if state.done {
                return None;
            }
            match event {
                BatchEvent::EmitTwo => Some((
                    BatchState {
                        step: state.step + 1,
                        done: false,
                    },
                    vec![BatchEffect::First, BatchEffect::Second],
                )),
                BatchEvent::Finish => Some((
                    BatchState {
                        step: state.step + 1,
                        done: true,
                    },
                    Vec::new(),
                )),
            }
        }
    }

    fn noop_waker() -> Waker {
        fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(core::ptr::null(), &VTABLE)
        }
        fn noop(_: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        // SAFETY: VTABLE functions are valid no-ops that ignore the null data pointer.
        unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) }
    }

    fn block_on<F: Future>(fut: F) -> F::Output {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut fut = core::pin::pin!(fut);
        loop {
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(val) => return val,
                Poll::Pending => core::hint::spin_loop(),
            }
        }
    }

    #[test]
    fn on_commit_error_leaves_state_untouched_and_skips_handle() {
        struct FailingCommitDriver {
            events: VecDeque<BatchEvent>,
            handled: Vec<BatchEffect>,
        }

        impl Driver<BatchMachine> for FailingCommitDriver {
            type Error = &'static str;

            async fn next_event(&mut self, _state: &BatchState) -> Option<BatchEvent> {
                self.events.pop_front()
            }

            async fn on_commit(
                &mut self,
                _next: &BatchState,
                _effects: &[BatchEffect],
            ) -> Result<(), Self::Error> {
                Err("db tx failed")
            }

            async fn handle(
                &mut self,
                effect: BatchEffect,
            ) -> Result<Vec<BatchEvent>, Self::Error> {
                self.handled.push(effect);
                Ok(Vec::new())
            }
        }

        let driver = FailingCommitDriver {
            events: VecDeque::from([BatchEvent::EmitTwo]),
            handled: Vec::new(),
        };
        let init = BatchState {
            step: 0,
            done: false,
        };
        let mut actor = Actor::<BatchMachine, _>::new(init.clone(), (), driver);

        let err = block_on(actor.run()).unwrap_err();
        assert_eq!(err, DriverError::Commit("db tx failed"));
        assert!(
            err.to_string()
                .contains("driver commit error: db tx failed")
        );
        assert_eq!(actor.state(), &init);
        assert!(actor.pending_effects().is_empty());
        assert!(actor.driver().handled.is_empty());
    }

    #[test]
    fn on_commit_receives_exact_batch_before_any_handle() {
        struct OrderingDriver {
            events: VecDeque<BatchEvent>,
            log: Vec<String>,
        }

        impl Driver<BatchMachine> for OrderingDriver {
            type Error = &'static str;

            async fn next_event(&mut self, _state: &BatchState) -> Option<BatchEvent> {
                self.events.pop_front()
            }

            async fn on_commit(
                &mut self,
                next: &BatchState,
                effects: &[BatchEffect],
            ) -> Result<(), Self::Error> {
                self.log
                    .push(format!("commit:step={}:{effects:?}", next.step));
                Ok(())
            }

            async fn handle(
                &mut self,
                effect: BatchEffect,
            ) -> Result<Vec<BatchEvent>, Self::Error> {
                self.log.push(format!("handle:{effect:?}"));
                Ok(Vec::new())
            }
        }

        let driver = OrderingDriver {
            events: VecDeque::from([BatchEvent::EmitTwo, BatchEvent::Finish]),
            log: Vec::new(),
        };
        let mut actor = Actor::<BatchMachine, _>::new(
            BatchState {
                step: 0,
                done: false,
            },
            (),
            driver,
        );

        let final_state = block_on(actor.run()).unwrap().clone();
        assert_eq!(
            final_state,
            BatchState {
                step: 2,
                done: true
            }
        );
        assert!(actor.pending_effects().is_empty());
        assert_eq!(
            actor.driver().log,
            vec![
                "commit:step=1:[First, Second]",
                "handle:First",
                "handle:Second",
                "commit:step=2:[]",
            ]
        );
    }

    #[test]
    fn handle_error_preserves_remaining_pending_effects_for_resume() {
        struct FlakyDriver {
            events: VecDeque<BatchEvent>,
            fail_first: bool,
            handled: Vec<BatchEffect>,
        }

        impl Driver<BatchMachine> for FlakyDriver {
            type Error = &'static str;

            async fn next_event(&mut self, _state: &BatchState) -> Option<BatchEvent> {
                self.events.pop_front()
            }

            async fn handle(
                &mut self,
                effect: BatchEffect,
            ) -> Result<Vec<BatchEvent>, Self::Error> {
                if self.fail_first && effect == BatchEffect::First {
                    self.fail_first = false;
                    return Err("network blip");
                }
                self.handled.push(effect.clone());
                if effect == BatchEffect::Second {
                    return Ok(vec![BatchEvent::Finish]);
                }
                Ok(Vec::new())
            }
        }

        let driver = FlakyDriver {
            events: VecDeque::from([BatchEvent::EmitTwo]),
            fail_first: true,
            handled: Vec::new(),
        };
        let mut actor = Actor::<BatchMachine, _>::new(
            BatchState {
                step: 0,
                done: false,
            },
            (),
            driver,
        );

        let err = block_on(actor.run()).unwrap_err();
        assert_eq!(err, DriverError::Driver("network blip"));
        assert_eq!(
            actor.state(),
            &BatchState {
                step: 1,
                done: false
            }
        );
        assert_eq!(
            actor.pending_effects(),
            &VecDeque::from([BatchEffect::Second])
        );
        assert!(actor.driver().handled.is_empty());

        // Resuming drains `Second` first, which emits `Finish` and completes the actor.
        let final_state = block_on(actor.run()).unwrap().clone();
        assert_eq!(
            final_state,
            BatchState {
                step: 2,
                done: true
            }
        );
        assert!(actor.pending_effects().is_empty());
        assert_eq!(actor.driver().handled, vec![BatchEffect::Second]);
    }

    #[test]
    fn cancellation_mid_batch_preserves_remaining_pending_effects_for_resume() {
        struct PendingForever;
        impl Future for PendingForever {
            type Output = Result<Vec<BatchEvent>, &'static str>;
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
                Poll::Pending
            }
        }

        struct CancellableDriver {
            events: VecDeque<BatchEvent>,
            hang_first: bool,
            handled: Vec<BatchEffect>,
        }

        impl Driver<BatchMachine> for CancellableDriver {
            type Error = &'static str;

            async fn next_event(&mut self, _state: &BatchState) -> Option<BatchEvent> {
                self.events.pop_front()
            }

            async fn handle(
                &mut self,
                effect: BatchEffect,
            ) -> Result<Vec<BatchEvent>, Self::Error> {
                if self.hang_first && effect == BatchEffect::First {
                    self.hang_first = false;
                    return PendingForever.await;
                }
                self.handled.push(effect);
                Ok(Vec::new())
            }
        }

        let driver = CancellableDriver {
            events: VecDeque::from([BatchEvent::EmitTwo]),
            hang_first: true,
            handled: Vec::new(),
        };
        let mut actor = Actor::<BatchMachine, _>::new(
            BatchState {
                step: 0,
                done: false,
            },
            (),
            driver,
        );

        // Poll actor.run() once so `First` is in-flight and returns Poll::Pending, then drop the future.
        {
            let waker = noop_waker();
            let mut cx = Context::from_waker(&waker);
            let mut fut = core::pin::pin!(actor.run());
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        }

        assert_eq!(
            actor.state(),
            &BatchState {
                step: 1,
                done: false
            }
        );
        assert_eq!(
            actor.pending_effects(),
            &VecDeque::from([BatchEffect::Second])
        );

        // Re-running drains `Second` without dropping it.
        let final_state = block_on(actor.run()).unwrap().clone();
        assert_eq!(
            final_state,
            BatchState {
                step: 1,
                done: false
            }
        );
        assert!(actor.pending_effects().is_empty());
        assert_eq!(actor.driver().handled, vec![BatchEffect::Second]);
    }

    #[test]
    fn follow_up_events_survive_subsequent_effect_error_and_resume_to_paid() {
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        enum PayState {
            Init,
            Charging,
            Paid,
        }

        impl HasPhase for PayState {
            type Phase = Self;
            fn phase(&self) -> Self {
                self.clone()
            }
            fn is_terminal(&self) -> bool {
                matches!(self, Self::Paid)
            }
        }

        #[derive(Clone, Debug, PartialEq, Eq)]
        enum PayEvent {
            Submit,
            ChargeOk,
        }

        #[derive(Clone, Debug, PartialEq, Eq)]
        enum PayEffect {
            Charge,
            Audit,
            Email,
        }

        struct PayMachine;
        impl Machine for PayMachine {
            type State = PayState;
            type Event = PayEvent;
            type Effect = PayEffect;
            type Ctx = ();

            fn transition(
                s: &PayState,
                ev: &PayEvent,
                _: &(),
            ) -> Option<(PayState, Vec<PayEffect>)> {
                match (s, ev) {
                    (PayState::Init, PayEvent::Submit) => Some((
                        PayState::Charging,
                        vec![PayEffect::Charge, PayEffect::Audit, PayEffect::Email],
                    )),
                    (PayState::Charging, PayEvent::ChargeOk) => Some((PayState::Paid, Vec::new())),
                    _ => None,
                }
            }
        }

        struct PayDriver {
            events: VecDeque<PayEvent>,
            fail_audit: bool,
            handled: Vec<PayEffect>,
        }

        impl Driver<PayMachine> for PayDriver {
            type Error = &'static str;

            async fn next_event(&mut self, _state: &PayState) -> Option<PayEvent> {
                self.events.pop_front()
            }

            async fn handle(&mut self, effect: PayEffect) -> Result<Vec<PayEvent>, Self::Error> {
                if self.fail_audit && effect == PayEffect::Audit {
                    self.fail_audit = false;
                    return Err("audit unavailable");
                }
                self.handled.push(effect.clone());
                if effect == PayEffect::Charge {
                    return Ok(vec![PayEvent::ChargeOk]);
                }
                Ok(Vec::new())
            }
        }

        let driver = PayDriver {
            events: VecDeque::from([PayEvent::Submit]),
            fail_audit: true,
            handled: Vec::new(),
        };
        let mut actor = Actor::<PayMachine, _>::new(PayState::Init, (), driver);

        let err = block_on(actor.run()).unwrap_err();
        assert_eq!(err, DriverError::Driver("audit unavailable"));
        assert_eq!(actor.state(), &PayState::Charging);
        assert_eq!(actor.pending_effects(), &VecDeque::from([PayEffect::Email]));
        assert_eq!(
            actor.pending_events(),
            &VecDeque::from([PayEvent::ChargeOk])
        );
        assert_eq!(actor.driver().handled, vec![PayEffect::Charge]);

        // On resume, remaining Email runs AND ChargeOk transitions the actor to Paid.
        let final_state = block_on(actor.run()).unwrap().clone();
        assert_eq!(final_state, PayState::Paid);
        assert!(actor.pending_effects().is_empty());
        assert!(actor.pending_events().is_empty());
        assert_eq!(
            actor.driver().handled,
            vec![PayEffect::Charge, PayEffect::Email]
        );
    }

    #[test]
    fn failed_on_commit_preserves_triggering_event_for_clean_retry() {
        struct FlakyCommitDriver {
            events: VecDeque<BatchEvent>,
            fail_once: bool,
            commits: usize,
            handled: Vec<BatchEffect>,
        }

        impl Driver<BatchMachine> for FlakyCommitDriver {
            type Error = &'static str;

            async fn next_event(&mut self, _state: &BatchState) -> Option<BatchEvent> {
                self.events.pop_front()
            }

            async fn on_commit(
                &mut self,
                _next: &BatchState,
                _effects: &[BatchEffect],
            ) -> Result<(), Self::Error> {
                if self.fail_once {
                    self.fail_once = false;
                    return Err("transient commit failure");
                }
                self.commits += 1;
                Ok(())
            }

            async fn handle(
                &mut self,
                effect: BatchEffect,
            ) -> Result<Vec<BatchEvent>, Self::Error> {
                self.handled.push(effect.clone());
                if effect == BatchEffect::Second {
                    return Ok(vec![BatchEvent::Finish]);
                }
                Ok(Vec::new())
            }
        }

        let driver = FlakyCommitDriver {
            events: VecDeque::from([BatchEvent::EmitTwo]),
            fail_once: true,
            commits: 0,
            handled: Vec::new(),
        };
        let init = BatchState {
            step: 0,
            done: false,
        };
        let mut actor = Actor::<BatchMachine, _>::new(init.clone(), (), driver);

        let err = block_on(actor.run()).unwrap_err();
        assert_eq!(err, DriverError::Commit("transient commit failure"));
        assert_eq!(actor.state(), &init);
        assert!(actor.pending_effects().is_empty());
        assert_eq!(
            actor.pending_events(),
            &VecDeque::from([BatchEvent::EmitTwo])
        );
        assert_eq!(actor.driver().commits, 0);
        assert!(actor.driver().handled.is_empty());

        // Retrying actor.run() commits the preserved EmitTwo event and finishes cleanly.
        let final_state = block_on(actor.run()).unwrap().clone();
        assert_eq!(
            final_state,
            BatchState {
                step: 2,
                done: true
            }
        );
        assert!(actor.pending_effects().is_empty());
        assert!(actor.pending_events().is_empty());
        assert_eq!(actor.driver().commits, 2);
        assert_eq!(
            actor.driver().handled,
            vec![BatchEffect::First, BatchEffect::Second]
        );
    }

    #[test]
    fn max_effect_steps_preserves_all_follow_up_events_for_resume() {
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        struct SumState {
            total: u32,
            processed: Vec<u32>,
        }

        impl HasPhase for SumState {
            type Phase = u32;
            fn phase(&self) -> u32 {
                self.total
            }
            fn is_terminal(&self) -> bool {
                false
            }
        }

        struct SumMachine;
        impl Machine for SumMachine {
            type State = SumState;
            type Event = u32;
            type Effect = &'static str;
            type Ctx = ();

            fn transition(
                state: &SumState,
                event: &u32,
                _ctx: &(),
            ) -> Option<(SumState, Vec<&'static str>)> {
                if *event == 0 {
                    return Some((state.clone(), vec!["emit_batch"]));
                }
                let mut next = state.clone();
                next.total += *event;
                next.processed.push(*event);
                Some((next, Vec::new()))
            }
        }

        struct BatchFollowUpDriver {
            events: VecDeque<u32>,
        }

        impl Driver<SumMachine> for BatchFollowUpDriver {
            type Error = std::convert::Infallible;

            async fn next_event(&mut self, _state: &SumState) -> Option<u32> {
                self.events.pop_front()
            }

            async fn handle(&mut self, effect: &'static str) -> Result<Vec<u32>, Self::Error> {
                if effect == "emit_batch" {
                    return Ok(vec![1, 2, 3, 4, 5]);
                }
                Ok(Vec::new())
            }
        }

        let driver = BatchFollowUpDriver {
            events: VecDeque::from([0]),
        };
        let init = SumState {
            total: 0,
            processed: Vec::new(),
        };
        let mut actor = Actor::<SumMachine, _>::new(init, (), driver).with_max_effect_steps(2);

        let err = block_on(actor.run()).unwrap_err();
        assert_eq!(err, DriverError::MaxEffectStepsExceeded { max_steps: 2 });
        assert_eq!(
            actor.pending_events(),
            &VecDeque::from([1, 2, 3, 4, 5]),
            "all 5 follow-up events must be preserved when max_effect_steps is exceeded"
        );

        let final_state = block_on(actor.run()).unwrap().clone();
        assert_eq!(final_state.processed, vec![1, 2, 3, 4, 5]);
        assert_eq!(final_state.total, 15);
        assert!(actor.pending_events().is_empty());
    }
}
