//! Production state-machine runtime built on 3 concepts:
//!
//! 1. **[`Machine`]** — pure, formally verified state machine (`transition`, `phase`, `is_terminal`).
//! 2. **[`Driver<M>`]** — your unverified I/O struct (e.g. `struct HttpConn { stream: TcpStream }`)
//!    sharing `&mut self` across event production (`next_event`) and effect execution (`handle`).
//!    For closure-based drivers, use [`fn_driver`] ([`FnDriver`]).
//! 3. **[`Actor<M, D>`]** — pairs a [`Machine`] with a [`Driver<M>`] and implements
//!    [`core::future::IntoFuture`], so you can `.await` it directly or spawn it onto *any* async
//!    runtime (`tokio::spawn(actor.into_future())`, `smol::spawn(...)`, etc.) with zero hidden
//!    spawning.
//!
//! For synchronous or single-event driving without a [`Driver<M>`] implementation, use
//! [`Actor::standalone`] (`Actor<M, ()>`), which provides [`Actor::step`], [`Actor::drive`],
//! [`Actor::try_drive`], and [`Actor::run_async`].
//!
//! Additional specialized drivers live in this module:
//! - [`ReconcileDriver`]: zero-dependency Kubernetes-style `Observe -> Verified Transition -> Act`
//!   reconciliation loop with bounded effect steps and bounded rounds.
//! - `TokioDriver` (enabled with the `tokio` feature): async Tokio channel + periodic tick loop.

mod actor;
mod closure;
mod reconcile;
#[cfg(feature = "tokio")]
mod tokio;

use core::convert::Infallible;
use core::fmt;
use core::future::Future;
use std::collections::VecDeque;

use crate::{HasPhase, Machine};

pub use actor::{Actor, StepOutcome};
pub use closure::{FnDriver, fn_driver};
pub use reconcile::{ReconcileDriver, ReconcileOutcome};
#[cfg(feature = "tokio")]
pub use tokio::TokioDriver;

/// Default upper bound on effect-triggered follow-up events per event/reconciliation cycle.
pub const DEFAULT_MAX_EFFECT_STEPS: usize = 1_000;

/// Errors returned by bounded driver and actor loops.
///
/// # Error Semantics
///
/// When [`Actor::run`] computes a transition, it first awaits [`Driver::on_commit`]
/// with `(&next, &effects)`. If `on_commit` returns `Err(e)`, the actor's state is
/// left untouched, no effects are queued, and [`DriverError::Commit`] is returned.
///
/// Once `on_commit` succeeds, the actor advances its state and enqueues the
/// transition's effects into [`Actor::pending_effects`]. Each effect is popped
/// right before [`Driver::handle`] runs. If `handle` returns `Err(e)`, the loop
/// immediately halts and returns [`DriverError::Driver`] with the actor in the
/// post-transition state; any remaining unstarted effects stay in
/// [`Actor::pending_effects`] and are automatically drained on the next
/// [`Actor::run`] call.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverError<E = Infallible> {
    /// The underlying [`Driver::handle`] returned an error.
    Driver(E),
    /// The underlying [`Driver::on_commit`] hook returned an error before the
    /// machine state advanced or any effects were queued.
    Commit(E),
    /// Effect-driven follow-up events exceeded the configured `max_effect_steps` bound.
    MaxEffectStepsExceeded {
        /// Configured maximum number of effect-driven follow-up steps.
        max_steps: usize,
    },
    /// Reconciliation rounds exceeded the configured `max_rounds` bound without becoming idle.
    MaxRoundsExceeded {
        /// Configured maximum number of reconciliation rounds.
        max_rounds: usize,
    },
}

impl<E: fmt::Display> fmt::Display for DriverError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Driver(err) => write!(f, "driver error: {err}"),
            Self::Commit(err) => write!(f, "driver commit error: {err}"),
            Self::MaxEffectStepsExceeded { max_steps } => write!(
                f,
                "driver exceeded max_effect_steps ({max_steps}); possible runaway effect cycle"
            ),
            Self::MaxRoundsExceeded { max_rounds } => write!(
                f,
                "reconcile_until_idle exceeded max_rounds ({max_rounds}) without becoming idle"
            ),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for DriverError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Driver(err) | Self::Commit(err) => Some(err),
            Self::MaxEffectStepsExceeded { .. } | Self::MaxRoundsExceeded { .. } => None,
        }
    }
}

/// Unverified I/O driver for a verified [`Machine`].
///
/// Implement `Driver<M>` on your stateful I/O struct (for example a TCP connection,
/// database handle, or message-queue client) so [`Self::next_event`] and [`Self::handle`]
/// share `&mut self` without `Arc<Mutex<_>>` or stream splitting.
///
/// # Error Semantics
///
/// When [`Actor::run`] computes an accepted transition, it first awaits
/// [`Driver::on_commit`] with `(&next, &effects)`. If `on_commit` returns
/// `Err(e)`, the machine's state is left untouched, no effects are queued, and
/// [`Actor::run`] returns `Err(DriverError::Commit(e))`.
///
/// Once `on_commit` succeeds, the machine's state advances and emitted effects
/// are pushed into [`Actor::pending_effects`]. Each effect is popped right
/// before [`Driver::handle`] runs; if `handle` returns `Err(e)` or `run()` is
/// cancelled mid-batch, any unstarted effects stay in [`Actor::pending_effects`]
/// and are drained first on the next [`Actor::run`] call.
///
/// # Example
///
/// ```
/// use std::collections::VecDeque;
/// use spectre::{Actor, Driver, HasPhase, Machine};
///
/// #[derive(Clone, Debug, PartialEq, Eq, Hash)]
/// enum Light { Off, On }
///
/// impl HasPhase for Light {
///     type Phase = Self;
///     fn phase(&self) -> Self { self.clone() }
///     fn is_terminal(&self) -> bool { matches!(self, Self::On) }
/// }
///
/// struct LightMachine;
/// impl Machine for LightMachine {
///     type State = Light;
///     type Event = ();
///     type Effect = &'static str;
///     type Ctx = ();
///
///     fn transition(s: &Light, _: &(), _: &()) -> Option<(Light, Vec<&'static str>)> {
///         matches!(s, Light::Off).then(|| (Light::On, vec!["click"]))
///     }
/// }
///
/// struct VecDriver { events: VecDeque<()>, log: Vec<&'static str> }
///
/// impl Driver<LightMachine> for VecDriver {
///     type Error = std::io::Error;
///
///     async fn next_event(&mut self, _state: &Light) -> Option<()> {
///         self.events.pop_front()
///     }
///
///     async fn handle(&mut self, effect: &'static str) -> Result<Vec<()>, Self::Error> {
///         self.log.push(effect);
///         Ok(Vec::new())
///     }
/// }
///
/// let driver = VecDriver { events: VecDeque::from([()]), log: Vec::new() };
/// let mut actor = Actor::<LightMachine, _>::new(Light::Off, (), driver);
/// // Drive with any async runtime (or `actor.await` via `IntoFuture`).
/// let _ = actor.state();
/// ```
pub trait Driver<M: Machine> {
    /// Error type returned when executing an effect fails.
    type Error;

    /// Produces the next event for the machine, or `None` to stop the [`Actor`] cleanly.
    fn next_event(&mut self, state: &M::State) -> impl Future<Output = Option<M::Event>> + Send;

    /// Called after a transition is computed and **before** the actor advances
    /// its in-memory state or executes effects.
    ///
    /// Override this to persist `(next, effects)` together in a single durable
    /// transaction / outbox write. If this returns `Err`, the actor's state is
    /// left untouched and no effects are queued.
    ///
    /// Make `on_commit` idempotent (for example, keyed by transition or event ID)
    /// in case [`Actor::run`] is cancelled while `on_commit` is in flight and the
    /// retained triggering event is retried on a subsequent run.
    fn on_commit(
        &mut self,
        _next: &M::State,
        _effects: &[M::Effect],
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }

    /// Executes an emitted effect, returning zero or more follow-up events to feed back
    /// into the machine before polling [`Self::next_event`] again.
    fn handle(
        &mut self,
        effect: M::Effect,
    ) -> impl Future<Output = Result<Vec<M::Event>, Self::Error>> + Send;
}

pub(super) fn drive_bounded_sync<M, I, E, F>(
    state: &mut M::State,
    ctx: &M::Ctx,
    max_effect_steps: usize,
    event: M::Event,
    mut handle_effect: F,
) -> Result<(usize, usize), DriverError<E>>
where
    M: Machine,
    I: IntoIterator<Item = M::Event>,
    F: FnMut(M::Effect) -> Result<I, E>,
{
    let mut queue = VecDeque::new();
    queue.push_back(event);

    let mut transitions = 0usize;
    let mut effects_handled = 0usize;
    let mut effect_steps = 0usize;

    while let Some(ev) = queue.pop_front() {
        if HasPhase::is_terminal(state) {
            break;
        }
        let Some((next, effects)) = M::transition(state, &ev, ctx) else {
            continue;
        };
        *state = next;
        transitions += 1;

        for effect in effects {
            effects_handled += 1;
            let follow_ups = handle_effect(effect).map_err(DriverError::Driver)?;
            if !HasPhase::is_terminal(state) {
                for follow_up in follow_ups {
                    if effect_steps >= max_effect_steps {
                        return Err(DriverError::MaxEffectStepsExceeded {
                            max_steps: max_effect_steps,
                        });
                    }
                    effect_steps += 1;
                    queue.push_back(follow_up);
                }
            }
        }
    }

    Ok((transitions, effects_handled))
}

pub(super) trait AsyncEffectHandler<M: Machine> {
    type Error;

    fn on_commit(
        &mut self,
        _next: &M::State,
        _effects: &[M::Effect],
    ) -> impl Future<Output = Result<(), Self::Error>> {
        async { Ok(()) }
    }

    fn handle_effect(
        &mut self,
        effect: M::Effect,
    ) -> impl Future<Output = Result<Vec<M::Event>, Self::Error>>;
}

pub(super) struct ClosureEffectHandler<F>(pub(super) F);

impl<M, E, F, Fut> AsyncEffectHandler<M> for ClosureEffectHandler<F>
where
    M: Machine,
    F: FnMut(M::Effect) -> Fut,
    Fut: Future<Output = Result<Vec<M::Event>, E>>,
{
    type Error = E;

    fn handle_effect(
        &mut self,
        effect: M::Effect,
    ) -> impl Future<Output = Result<Vec<M::Event>, Self::Error>> {
        (self.0)(effect)
    }
}

pub(super) struct DriverEffectHandler<'a, D>(pub(super) &'a mut D);

impl<M, D> AsyncEffectHandler<M> for DriverEffectHandler<'_, D>
where
    M: Machine,
    D: Driver<M>,
{
    type Error = D::Error;

    fn on_commit(
        &mut self,
        next: &M::State,
        effects: &[M::Effect],
    ) -> impl Future<Output = Result<(), Self::Error>> {
        self.0.on_commit(next, effects)
    }

    fn handle_effect(
        &mut self,
        effect: M::Effect,
    ) -> impl Future<Output = Result<Vec<M::Event>, Self::Error>> {
        self.0.handle(effect)
    }
}

pub(super) async fn drive_bounded_async<M, H>(
    state: &mut M::State,
    ctx: &mut M::Ctx,
    pending_effects: &mut VecDeque<M::Effect>,
    pending_events: &mut VecDeque<M::Event>,
    max_effect_steps: usize,
    initial_event: Option<M::Event>,
    handler: &mut H,
) -> Result<(), DriverError<H::Error>>
where
    M: Machine,
    H: AsyncEffectHandler<M>,
{
    if let Some(event) = initial_event {
        pending_events.push_back(event);
    }
    let mut effect_steps = 0usize;

    loop {
        while let Some(effect) = pending_effects.pop_front() {
            let follow_ups = handler
                .handle_effect(effect)
                .await
                .map_err(DriverError::Driver)?;
            if !HasPhase::is_terminal(state) {
                let count = follow_ups.len();
                pending_events.extend(follow_ups);
                if effect_steps.saturating_add(count) > max_effect_steps {
                    return Err(DriverError::MaxEffectStepsExceeded {
                        max_steps: max_effect_steps,
                    });
                }
                effect_steps += count;
            }
        }

        if HasPhase::is_terminal(state) {
            break;
        }
        let Some(ev) = pending_events.front() else {
            break;
        };
        let Some((next, effects)) = M::transition(state, ev, ctx) else {
            let _ = pending_events.pop_front();
            continue;
        };
        handler
            .on_commit(&next, &effects)
            .await
            .map_err(DriverError::Commit)?;
        let _ = pending_events.pop_front();
        *state = next;
        pending_effects.extend(effects);
    }

    Ok(())
}
