//! Pure, deterministic state machines with built-in formal verification.
//!
//! Model protocol or workflow logic as a pure transition function via [`Machine`],
//! connect it to unverified I/O via [`Driver`], run the pair on any async runtime with
//! [`Actor`] (`IntoFuture`) or synchronously via [`Actor::standalone`], and prove
//! invariants, pre/post-conditions, phase reachability, and lock-order freedom with
//! the `verify` feature.
//!
//! # Crate Features
//!
//! | Feature  | Default | Description |
//! |----------|---------|-------------|
//! | `derive` | Yes     | Re-exports `#[derive(Phase)]` from `spectre-macros`. |
//! | `verify` | No      | Enables `verify`, `graph`, and `concurrency` model-checking modules. |
//! | `smt`    | No      | Enables the zero-dep `smt` symbolic inductive prover (optional `z3`/`cvc5` subprocess). |
//! | `tokio`  | No      | Enables `TokioDriver` for async Tokio event loops. |
//!
//! # Quick Example
//!
//! ```
//! use spectre::{Actor, Machine};
//!
//! #[derive(Clone, Debug, PartialEq, Eq, Hash)]
//! enum Door { Locked, Open }
//!
//! #[derive(Clone, Debug)]
//! enum Event { Unlock, Lock }
//!
//! struct DoorMachine;
//!
//! impl Machine for DoorMachine {
//!     type State = Door;
//!     type Event = Event;
//!     type Effect = &'static str;
//!     type Ctx = ();
//!     type Phase = Door;
//!
//!     fn phase(state: &Self::State) -> Self::Phase {
//!         state.clone()
//!     }
//!
//!     fn transition(state: &Self::State, event: &Self::Event, _ctx: &()) -> (Self::State, Vec<Self::Effect>) {
//!         match (state, event) {
//!             (Door::Locked, Event::Unlock) => (Door::Open, vec!["beep"]),
//!             (Door::Open, Event::Lock) => (Door::Locked, vec![]),
//!             _ => (state.clone(), vec![]),
//!         }
//!     }
//! }
//!
//! let mut actor = Actor::<DoorMachine>::standalone(Door::Locked, ());
//! let effects = actor.dispatch(&Event::Unlock);
//! assert_eq!(actor.state(), &Door::Open);
//! assert_eq!(effects, vec!["beep"]);
//! ```

pub mod driver;
mod machine;

pub use driver::{
    Actor, Driver, DriverError, FnDriver, ReconcileDriver, ReconcileOutcome, fn_driver,
};
pub use machine::{HasPhase, Machine};

#[cfg(feature = "derive")]
pub use spectre_macros::Phase;

#[cfg(feature = "tokio")]
mod tokio_driver;

#[cfg(feature = "tokio")]
pub use driver::TokioDriver;

#[cfg(any(feature = "verify", feature = "smt"))]
pub(crate) mod fmt_util;

#[cfg(feature = "verify")]
pub mod concurrency;
#[cfg(feature = "verify")]
pub mod graph;
#[cfg(feature = "smt")]
pub mod smt;
#[cfg(feature = "verify")]
pub mod verify;

/// Dispatches [`Machine::transition`] to small per-phase handler functions with
/// compile-time exhaustiveness and zero runtime overhead.
///
/// Expands directly to a `match` on `$phase`, so the Rust compiler verifies that
/// every [`Machine::Phase`] variant is handled. Standard arms `Pattern => handler`
/// call `(handler)(state, event, ctx)`. Optional `terminal: Pattern` arms return
/// `(state.clone(), Vec::new())`.
///
/// # Example
///
/// ```
/// use spectre::{Actor, Machine, phase_transitions};
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
/// enum JobPhase { Pending, Running, Done, Failed }
///
/// #[derive(Clone, Copy, Debug)]
/// enum JobEvent { Start, Finish, Fail }
///
/// struct JobMachine;
///
/// impl JobMachine {
///     fn on_pending(s: &JobPhase, e: &JobEvent, _ctx: &()) -> (JobPhase, Vec<&'static str>) {
///         match e {
///             JobEvent::Start => (JobPhase::Running, vec!["started"]),
///             _ => (*s, Vec::new()),
///         }
///     }
///
///     fn on_running(s: &JobPhase, e: &JobEvent, _ctx: &()) -> (JobPhase, Vec<&'static str>) {
///         match e {
///             JobEvent::Finish => (JobPhase::Done, vec!["done"]),
///             JobEvent::Fail => (JobPhase::Failed, vec!["failed"]),
///             _ => (*s, Vec::new()),
///         }
///     }
/// }
///
/// impl Machine for JobMachine {
///     type State = JobPhase;
///     type Event = JobEvent;
///     type Effect = &'static str;
///     type Ctx = ();
///     type Phase = JobPhase;
///
///     fn phase(state: &Self::State) -> Self::Phase {
///         *state
///     }
///
///     fn is_terminal(state: &Self::State) -> bool {
///         matches!(state, JobPhase::Done | JobPhase::Failed)
///     }
///
///     fn transition(
///         state: &Self::State,
///         event: &Self::Event,
///         ctx: &Self::Ctx,
///     ) -> (Self::State, Vec<Self::Effect>) {
///         phase_transitions!(Self::phase(state), state, event, ctx; {
///             JobPhase::Pending => Self::on_pending,
///             JobPhase::Running => Self::on_running,
///             terminal: JobPhase::Done | JobPhase::Failed,
///         })
///     }
/// }
///
/// let mut actor = Actor::<JobMachine>::standalone(JobPhase::Pending, ());
/// assert_eq!(actor.dispatch(&JobEvent::Start), vec!["started"]);
/// assert_eq!(actor.dispatch(&JobEvent::Finish), vec!["done"]);
/// assert_eq!(actor.dispatch(&JobEvent::Start), Vec::<&str>::new());
/// assert_eq!(actor.state(), &JobPhase::Done);
/// ```
#[macro_export]
macro_rules! phase_transitions {
    ($phase:expr, $state:expr, $event:expr, $ctx:expr; { $($body:tt)* }) => {{
        let __spectre_state = $state;
        let __spectre_event = $event;
        let __spectre_ctx = $ctx;
        $crate::phase_transitions!(
            @munch ($phase, __spectre_state, __spectre_event, __spectre_ctx)
            []
            $($body)*
        )
    }};
    (@munch ($phase:expr, $state:ident, $event:ident, $ctx:ident) [ $($arms:tt)* ]) => {
        match $phase {
            $($arms)*
        }
    };
    (@munch ($phase:expr, $state:ident, $event:ident, $ctx:ident) [ $($arms:tt)* ]
        terminal: $pat:pat $(, $($rest:tt)*)?
    ) => {
        $crate::phase_transitions!(
            @munch ($phase, $state, $event, $ctx)
            [
                $($arms)*
                $pat => (::core::clone::Clone::clone($state), ::std::vec::Vec::new()),
            ]
            $($($rest)*)?
        )
    };
    (@munch ($phase:expr, $state:ident, $event:ident, $ctx:ident) [ $($arms:tt)* ]
        $pat:pat => $handler:expr $(, $($rest:tt)*)?
    ) => {
        $crate::phase_transitions!(
            @munch ($phase, $state, $event, $ctx)
            [
                $($arms)*
                $pat => ($handler)($state, $event, $ctx),
            ]
            $($($rest)*)?
        )
    };
}

#[cfg(test)]
mod phase_transitions_tests {
    use crate::{Actor, Machine};

    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    enum OrderPhase {
        Draft,
        Active,
        Completed,
        Cancelled,
    }

    #[derive(Debug, Clone)]
    enum OrderEvent {
        Activate,
        Complete,
        Cancel,
    }

    struct OrderMachine;

    impl OrderMachine {
        fn on_draft(s: &OrderPhase, e: &OrderEvent, _ctx: &()) -> (OrderPhase, Vec<&'static str>) {
            match e {
                OrderEvent::Activate => (OrderPhase::Active, vec!["activated"]),
                OrderEvent::Cancel => (OrderPhase::Cancelled, vec!["cancelled"]),
                OrderEvent::Complete => (s.clone(), Vec::new()),
            }
        }

        fn on_active(s: &OrderPhase, e: &OrderEvent, _ctx: &()) -> (OrderPhase, Vec<&'static str>) {
            match e {
                OrderEvent::Complete => (OrderPhase::Completed, vec!["completed"]),
                OrderEvent::Cancel => (OrderPhase::Cancelled, vec!["cancelled"]),
                OrderEvent::Activate => (s.clone(), Vec::new()),
            }
        }
    }

    impl Machine for OrderMachine {
        type State = OrderPhase;
        type Event = OrderEvent;
        type Effect = &'static str;
        type Ctx = ();
        type Phase = OrderPhase;

        fn phase(state: &Self::State) -> Self::Phase {
            state.clone()
        }

        fn is_terminal(state: &Self::State) -> bool {
            matches!(state, OrderPhase::Completed | OrderPhase::Cancelled)
        }

        fn transition(
            state: &Self::State,
            event: &Self::Event,
            ctx: &Self::Ctx,
        ) -> (Self::State, Vec<Self::Effect>) {
            crate::phase_transitions!(Self::phase(state), state, event, ctx; {
                OrderPhase::Draft  => Self::on_draft,
                OrderPhase::Active => Self::on_active,
                terminal: OrderPhase::Completed | OrderPhase::Cancelled,
            })
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    enum TogglePhase {
        Off,
        On,
    }

    struct ToggleMachine;

    impl ToggleMachine {
        fn on_off(_s: &TogglePhase, _e: &(), _ctx: &u8) -> (TogglePhase, Vec<u8>) {
            (TogglePhase::On, vec![1])
        }

        fn on_on(_s: &TogglePhase, _e: &(), ctx: &u8) -> (TogglePhase, Vec<u8>) {
            (TogglePhase::Off, vec![*ctx])
        }
    }

    impl Machine for ToggleMachine {
        type State = TogglePhase;
        type Event = ();
        type Effect = u8;
        type Ctx = u8;
        type Phase = TogglePhase;

        fn phase(state: &Self::State) -> Self::Phase {
            *state
        }

        fn transition(
            state: &Self::State,
            event: &Self::Event,
            ctx: &Self::Ctx,
        ) -> (Self::State, Vec<Self::Effect>) {
            // Also exercises omitting trailing comma and having no `terminal:` arm.
            crate::phase_transitions!(Self::phase(state), state, event, ctx; {
                TogglePhase::Off => Self::on_off,
                TogglePhase::On  => Self::on_on
            })
        }
    }

    #[test]
    fn phase_transitions_with_terminal_arms() {
        let mut actor = Actor::<OrderMachine>::standalone(OrderPhase::Draft, ());
        assert_eq!(actor.dispatch(&OrderEvent::Activate), vec!["activated"]);
        assert_eq!(actor.state(), &OrderPhase::Active);
        assert_eq!(actor.dispatch(&OrderEvent::Complete), vec!["completed"]);
        assert_eq!(actor.state(), &OrderPhase::Completed);
        // Terminal phase stays immutable and emits no effects.
        assert!(actor.dispatch(&OrderEvent::Cancel).is_empty());
        assert_eq!(actor.state(), &OrderPhase::Completed);

        // Second terminal variant in the `|` pattern also stays immutable.
        let mut cancelled = Actor::<OrderMachine>::standalone(OrderPhase::Draft, ());
        assert_eq!(cancelled.dispatch(&OrderEvent::Cancel), vec!["cancelled"]);
        assert!(cancelled.dispatch(&OrderEvent::Activate).is_empty());
        assert_eq!(cancelled.state(), &OrderPhase::Cancelled);
    }

    #[test]
    fn phase_transitions_without_terminal_arms() {
        let mut actor = Actor::<ToggleMachine>::standalone(TogglePhase::Off, 7);
        assert_eq!(actor.dispatch(&()), vec![1]);
        assert_eq!(actor.state(), &TogglePhase::On);
        assert_eq!(actor.dispatch(&()), vec![7]);
        assert_eq!(actor.state(), &TogglePhase::Off);
    }
}
