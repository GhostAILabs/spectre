use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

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

    #[test]
    #[should_panic(expected = "TokioDriver::on_tick interval must be non-zero")]
    fn tokio_driver_on_tick_rejects_zero_duration() {
        let _ = TokioDriver::<JobMachine>::new(
            JobState {
                count: 0,
                done: false,
            },
            1,
        )
        .on_tick(Duration::ZERO, || JobEvent::Tick);
    }
}
