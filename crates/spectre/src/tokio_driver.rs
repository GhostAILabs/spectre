use core::future::Future;
use std::time::Duration;

use tokio::sync::mpsc::Receiver;

use crate::{Driver, Machine};

type TickFactory<E> = Box<dyn FnMut() -> E + Send>;

/// Async Tokio driver for a verified [`Machine`] with optional periodic tick events.
pub struct TokioDriver<M: Machine> {
    driver: Driver<M>,
    tick: Option<(Duration, TickFactory<M::Event>)>,
}

impl<M: Machine> TokioDriver<M> {
    /// Creates a new Tokio driver initialized at `state` with read-only context `ctx`.
    pub fn new(state: M::State, ctx: M::Ctx) -> Self {
        Self {
            driver: Driver::new(state, ctx),
            tick: None,
        }
    }

    /// Returns a reference to the current machine state.
    pub fn state(&self) -> &M::State {
        self.driver.state()
    }

    /// Configures a periodic tick event emitted every `interval`.
    ///
    /// The first tick fires after `interval` elapses (the immediate first Tokio
    /// interval tick is skipped).
    pub fn on_tick<F>(mut self, interval: Duration, make_event: F) -> Self
    where
        F: FnMut() -> M::Event + Send + 'static,
    {
        assert!(
            !interval.is_zero(),
            "TokioDriver::on_tick interval must be non-zero"
        );
        self.tick = Some((interval, Box::new(make_event)));
        self
    }

    /// Runs the machine as an `.await`-able future driven by `rx` (and optional `on_tick`).
    ///
    /// Exits cleanly with `Ok(final_state)` when the machine reaches a terminal state
    /// or when `rx` closes.
    pub async fn run<E, F, Fut>(
        mut self,
        mut rx: Receiver<M::Event>,
        mut handle_effect: F,
    ) -> Result<M::State, E>
    where
        F: FnMut(M::Effect) -> Fut,
        Fut: Future<Output = Result<Vec<M::Event>, E>>,
    {
        if self.driver.is_terminal() {
            return Ok(self.driver.into_state());
        }

        if let Some((dur, mut make_event)) = self.tick.take() {
            let mut interval = tokio::time::interval(dur);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip the immediate first tick so the first event fires after `dur`.
            interval.tick().await;

            while !self.driver.is_terminal() {
                let event = tokio::select! {
                    maybe_ev = rx.recv() => match maybe_ev {
                        Some(ev) => ev,
                        None => break,
                    },
                    _ = interval.tick() => make_event(),
                };
                self.driver.run_async(event, &mut handle_effect).await?;
            }
        } else {
            while !self.driver.is_terminal() {
                let Some(event) = rx.recv().await else {
                    break;
                };
                self.driver.run_async(event, &mut handle_effect).await?;
            }
        }

        Ok(self.driver.into_state())
    }
}
