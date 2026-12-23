use core::future::{Future, IntoFuture};
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::sync::{Arc, Mutex};

use spectre::driver::Actor;
use spectre::{Driver, Machine};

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

impl Machine for JobMachine {
    type State = JobState;
    type Event = JobEvent;
    type Effect = JobEffect;
    type Ctx = u32; // target count to finish on Tick
    type Phase = JobPhase;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        target: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        if state.done {
            return (state.clone(), Vec::new());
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
        (next, fx)
    }

    fn phase(state: &Self::State) -> Self::Phase {
        if state.done {
            JobPhase::Done
        } else {
            JobPhase::Running
        }
    }

    fn is_terminal(state: &Self::State) -> bool {
        state.done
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
fn sync_driver_dispatch_and_run_drains_followups_until_terminal() {
    let mut driver = Driver::<JobMachine>::new(
        JobState {
            count: 0,
            done: false,
        },
        3,
    );
    assert_eq!(driver.phase(), JobPhase::Running);
    assert!(!driver.is_terminal());

    let fx = driver.dispatch(&JobEvent::Tick);
    assert!(fx.is_empty());
    assert_eq!(driver.state().count, 1);

    let mut seen = Vec::new();
    driver
        .run(JobEvent::Step(1), |effect| -> Result<Vec<JobEvent>, ()> {
            seen.push(effect.clone());
            match effect {
                JobEffect::EmitFollowUp(n) => Ok(vec![JobEvent::Step(n)]),
                // Even if a follow-up is returned after entering terminal, Driver stops cleanly.
                JobEffect::NotifyDone(_) => Ok(vec![JobEvent::Tick]),
                JobEffect::Fail => Err(()),
            }
        })
        .unwrap();

    assert!(driver.is_terminal());
    assert_eq!(driver.phase(), JobPhase::Done);
    assert_eq!(
        seen,
        vec![JobEffect::EmitFollowUp(1), JobEffect::NotifyDone(3)]
    );
    let final_state = driver.into_state();
    assert_eq!(
        final_state,
        JobState {
            count: 3,
            done: true
        }
    );
}

#[test]
fn sync_driver_propagates_effect_error() {
    let mut driver = Driver::<JobMachine>::new(
        JobState {
            count: 0,
            done: false,
        },
        10,
    );
    let err = driver
        .run(JobEvent::Step(99), |effect| match effect {
            JobEffect::Fail => Err("boom"),
            _ => Ok(Vec::new()),
        })
        .unwrap_err();
    assert_eq!(err, "boom");
}

#[test]
fn sync_driver_drive_accepts_option_and_vec_followups() {
    // Option<JobEvent> follow-ups (Some / None), stopping cleanly at terminal state
    let mut opt_driver = Driver::<JobMachine>::new(
        JobState {
            count: 0,
            done: false,
        },
        3,
    );
    let mut opt_seen = Vec::new();
    opt_driver.drive(JobEvent::Step(1), |effect| {
        opt_seen.push(effect.clone());
        match effect {
            JobEffect::EmitFollowUp(n) => Some(JobEvent::Step(n)),
            // Even if Some is returned after terminal, Driver::drive stops cleanly.
            JobEffect::NotifyDone(_) => Some(JobEvent::Tick),
            JobEffect::Fail => None,
        }
    });
    assert!(opt_driver.is_terminal());
    assert_eq!(opt_driver.state().count, 3);
    assert_eq!(
        opt_seen,
        vec![
            JobEffect::EmitFollowUp(1),
            JobEffect::EmitFollowUp(1),
            JobEffect::NotifyDone(3),
        ]
    );

    // Vec<JobEvent> follow-ups (multiple events from a single effect)
    let mut vec_driver = Driver::<JobMachine>::new(
        JobState {
            count: 0,
            done: false,
        },
        4,
    );
    let mut vec_seen = Vec::new();
    vec_driver.drive(JobEvent::Step(1), |effect| {
        vec_seen.push(effect.clone());
        match effect {
            JobEffect::EmitFollowUp(n) => vec![JobEvent::Tick, JobEvent::Step(n)],
            JobEffect::NotifyDone(_) | JobEffect::Fail => Vec::new(),
        }
    });
    assert!(vec_driver.is_terminal());
    assert_eq!(vec_driver.state().count, 4);
    assert_eq!(
        vec_seen,
        vec![
            JobEffect::EmitFollowUp(1),
            JobEffect::EmitFollowUp(1),
            JobEffect::NotifyDone(4),
        ]
    );
}

#[test]
fn run_async_works_without_tokio_runtime() {
    let mut driver = Driver::<JobMachine>::new(
        JobState {
            count: 0,
            done: false,
        },
        3,
    );
    let mut seen = Vec::new();

    block_on_ready(driver.run_async(JobEvent::Step(1), |effect| {
        seen.push(effect.clone());
        async move {
            match effect {
                JobEffect::EmitFollowUp(n) => Ok::<_, &str>(vec![JobEvent::Step(n)]),
                JobEffect::NotifyDone(_) => Ok(Vec::new()),
                JobEffect::Fail => Err("async boom"),
            }
        }
    }))
    .unwrap();

    assert!(driver.is_terminal());
    assert_eq!(driver.state().count, 3);
    assert_eq!(
        seen,
        vec![
            JobEffect::EmitFollowUp(1),
            JobEffect::EmitFollowUp(1),
            JobEffect::NotifyDone(3),
        ]
    );
}

#[test]
fn actor_into_future_works_without_external_runtime() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_fx = Arc::clone(&seen);
    let mut events = std::collections::VecDeque::from([JobEvent::Tick, JobEvent::Step(1)]);

    let actor = Actor::<JobMachine, _, _>::new(
        JobState {
            count: 0,
            done: false,
        },
        3,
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
                    JobEffect::Fail => Err("actor boom"),
                }
            }
        },
    );

    assert_eq!(actor.state().count, 0);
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

#[test]
fn driver_into_actor_exits_on_none_and_propagates_errors() {
    let mut events = std::collections::VecDeque::from([JobEvent::Tick, JobEvent::Tick]);
    let actor = Driver::<JobMachine>::new(
        JobState {
            count: 0,
            done: false,
        },
        10,
    )
    .into_actor(
        move |_state: &JobState| {
            let next = events.pop_front();
            async move { next }
        },
        |_effect| async { Ok::<_, &'static str>(Vec::new()) },
    );

    let final_state = block_on_ready(actor.into_future()).unwrap();
    assert_eq!(
        final_state,
        JobState {
            count: 2,
            done: false
        }
    );

    // Error propagation via Actor::run (also works with non-'static borrows).
    let mut err_events = std::collections::VecDeque::from([JobEvent::Step(99)]);
    let err = block_on_ready(
        Driver::<JobMachine>::new(
            JobState {
                count: 0,
                done: false,
            },
            10,
        )
        .into_actor(
            |_state: &JobState| {
                let next = err_events.pop_front();
                async move { next }
            },
            |effect| async move {
                match effect {
                    JobEffect::Fail => Err("actor fail"),
                    _ => Ok(Vec::new()),
                }
            },
        )
        .run(),
    )
    .unwrap_err();
    assert_eq!(err, "actor fail");
}

#[cfg(feature = "tokio")]
mod tokio_tests {
    use super::*;
    use std::convert::Infallible;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use spectre::TokioDriver;

    #[tokio::test]
    async fn tokio_driver_on_tick_drives_to_terminal() {
        let (_tx, rx) = tokio::sync::mpsc::channel(4);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_cb = Arc::clone(&seen);

        let final_state = TokioDriver::<JobMachine>::new(
            JobState {
                count: 0,
                done: false,
            },
            3,
        )
        .on_tick(Duration::from_millis(10), || JobEvent::Tick)
        .run(rx, move |effect| {
            let seen = Arc::clone(&seen_cb);
            async move {
                seen.lock().unwrap().push(effect);
                Ok::<_, Infallible>(Vec::new())
            }
        })
        .await
        .unwrap();

        assert_eq!(
            final_state,
            JobState {
                count: 3,
                done: true
            }
        );
        assert_eq!(*seen.lock().unwrap(), vec![JobEffect::NotifyDone(3)]);
    }

    #[tokio::test]
    async fn tokio_driver_exits_cleanly_on_channel_close() {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(JobEvent::Tick).await.unwrap();
        tx.send(JobEvent::Tick).await.unwrap();
        drop(tx);

        let final_state = TokioDriver::<JobMachine>::new(
            JobState {
                count: 0,
                done: false,
            },
            10,
        )
        .run(rx, |_effect| async { Ok::<_, Infallible>(Vec::new()) })
        .await
        .unwrap();

        assert_eq!(
            final_state,
            JobState {
                count: 2,
                done: false
            }
        );
    }

    #[tokio::test]
    async fn tokio_driver_returns_immediately_when_already_terminal() {
        let (_tx, rx) = tokio::sync::mpsc::channel(4);
        let final_state = TokioDriver::<JobMachine>::new(
            JobState {
                count: 5,
                done: true,
            },
            5,
        )
        .on_tick(Duration::from_secs(60), || JobEvent::Tick)
        .run(rx, |_effect| async { Ok::<_, Infallible>(Vec::new()) })
        .await
        .unwrap();
        assert_eq!(
            final_state,
            JobState {
                count: 5,
                done: true
            }
        );
    }

    #[tokio::test]
    async fn tokio_driver_propagates_effect_errors() {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(JobEvent::Step(99)).await.unwrap();

        let err = TokioDriver::<JobMachine>::new(
            JobState {
                count: 0,
                done: false,
            },
            10,
        )
        .run(rx, |effect| async move {
            match effect {
                JobEffect::Fail => Err("tokio boom"),
                _ => Ok(Vec::new()),
            }
        })
        .await
        .unwrap_err();
        assert_eq!(err, "tokio boom");
    }

    #[tokio::test]
    async fn tokio_spawn_actor_into_future_drives_to_terminal() {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let rx = Arc::new(tokio::sync::Mutex::new(rx));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_fx = Arc::clone(&seen);

        let actor = Driver::<JobMachine>::new(
            JobState {
                count: 0,
                done: false,
            },
            3,
        )
        .into_actor(
            move |_state: &JobState| {
                let rx = Arc::clone(&rx);
                async move { rx.lock().await.recv().await }
            },
            move |effect: JobEffect| {
                let seen = Arc::clone(&seen_fx);
                async move {
                    seen.lock().unwrap().push(effect.clone());
                    match effect {
                        JobEffect::EmitFollowUp(n) => Ok::<_, Infallible>(vec![JobEvent::Step(n)]),
                        JobEffect::NotifyDone(_) | JobEffect::Fail => Ok(Vec::new()),
                    }
                }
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

    #[test]
    #[should_panic(expected = "TokioDriver::on_tick interval must be non-zero")]
    fn tokio_driver_on_tick_rejects_zero_duration() {
        let _ = spectre::driver::TokioDriver::<JobMachine>::new(
            JobState {
                count: 0,
                done: false,
            },
            1,
        )
        .on_tick(Duration::ZERO, || JobEvent::Tick);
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
        Terminate,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ReplicaEffect {
        CreatePod,
        DeletePod,
        EmitDeletedAudit,
    }

    struct ReplicaSetMachine;

    impl Machine for ReplicaSetMachine {
        type State = ReplicaSetState;
        type Event = ReplicaEvent;
        type Effect = ReplicaEffect;
        type Ctx = u32; // max pod cap
        type Phase = ReplicaPhase;

        fn phase(state: &Self::State) -> Self::Phase {
            if state.terminated {
                ReplicaPhase::Terminated
            } else if state.ready == state.desired {
                ReplicaPhase::Steady
            } else {
                ReplicaPhase::Scaling
            }
        }

        fn is_terminal(state: &Self::State) -> bool {
            state.terminated
        }

        fn transition(
            state: &Self::State,
            event: &Self::Event,
            max_pods: &Self::Ctx,
        ) -> (Self::State, Vec<Self::Effect>) {
            if state.terminated {
                return (state.clone(), Vec::new());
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
                ReplicaEvent::Terminate => {
                    next.terminated = true;
                    fx.push(ReplicaEffect::EmitDeletedAudit);
                }
            }
            (next, fx)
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
        *driver.ctx_mut() = 5;
        assert_eq!(*driver.ctx(), 5);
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

        // Mutate desired state down to 1 and terminate after scaling down.
        driver.state_mut().desired = 1;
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

        // Now require 3 more pods but cap max_rounds at 2 -> MaxRoundsExceeded.
        driver.state_mut().desired = 6;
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
