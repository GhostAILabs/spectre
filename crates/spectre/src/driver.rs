use core::future::Future;
use std::collections::VecDeque;

use crate::Machine;

/// Production state-machine driver with zero external dependencies.
///
/// Wraps a verified [`Machine`]'s current state and read-only context, providing
/// synchronous (`dispatch`, `run`) and runtime-agnostic asynchronous (`run_async`)
/// event/effect loops.
pub struct Driver<M: Machine> {
    state: M::State,
    ctx: M::Ctx,
}

impl<M: Machine> Driver<M> {
    /// Creates a new driver initialized at `state` with read-only context `ctx`.
    pub fn new(state: M::State, ctx: M::Ctx) -> Self {
        Self { state, ctx }
    }

    /// Returns a reference to the current machine state.
    pub fn state(&self) -> &M::State {
        &self.state
    }

    /// Consumes the driver and returns the final machine state.
    pub fn into_state(self) -> M::State {
        self.state
    }

    /// Returns the coarse phase projection of the current state.
    pub fn phase(&self) -> M::Phase {
        M::phase(&self.state)
    }

    /// Returns `true` when the current state is terminal.
    pub fn is_terminal(&self) -> bool {
        M::is_terminal(&self.state)
    }

    /// Applies a single event, advances the internal state, and returns emitted effects.
    pub fn dispatch(&mut self, event: &M::Event) -> Vec<M::Effect> {
        let (next, effects) = M::transition(&self.state, event, &self.ctx);
        self.state = next;
        effects
    }

    /// Drives `event` and any follow-up events produced by `handle_effect` until
    /// the queue drains or the machine reaches a terminal state.
    pub fn run<E, F>(&mut self, event: M::Event, mut handle_effect: F) -> Result<(), E>
    where
        F: FnMut(M::Effect) -> Result<Vec<M::Event>, E>,
    {
        let mut queue = VecDeque::new();
        queue.push_back(event);

        while let Some(ev) = queue.pop_front() {
            if self.is_terminal() {
                break;
            }
            let effects = self.dispatch(&ev);
            for effect in effects {
                let follow_ups = handle_effect(effect)?;
                queue.extend(follow_ups);
            }
        }

        Ok(())
    }

    /// Runtime-agnostic async variant of [`Self::run`].
    ///
    /// Drives `event` and any follow-up events produced by awaiting `handle_effect`
    /// until the queue drains or the machine reaches a terminal state.
    pub async fn run_async<E, F, Fut>(
        &mut self,
        event: M::Event,
        mut handle_effect: F,
    ) -> Result<(), E>
    where
        F: FnMut(M::Effect) -> Fut,
        Fut: Future<Output = Result<Vec<M::Event>, E>>,
    {
        let mut queue = VecDeque::new();
        queue.push_back(event);

        while let Some(ev) = queue.pop_front() {
            if self.is_terminal() {
                break;
            }
            let effects = self.dispatch(&ev);
            for effect in effects {
                let follow_ups = handle_effect(effect).await?;
                queue.extend(follow_ups);
            }
        }

        Ok(())
    }
}
