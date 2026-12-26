//! Pure, deterministic state machines with built-in formal verification.
//!
//! [`Machine`] computes transitions without I/O. [`Driver`] supplies events and
//! performs effects. Use [`Actor::standalone`] to step synchronously and inspect
//! [`StepOutcome::accepted`], or attach a driver with [`Actor::new`] and await the actor.
//!
//! Use `verify::Proof` to check concrete states and transitions (`verify`),
//! or `smt::SmtProof` to prove invariants by induction over symbolic transitions (`smt`).
//!
//! # Crate Features
//!
//! | Feature  | Default | Description |
//! |----------|---------|-------------|
//! | `derive` | Yes     | Re-exports `#[derive(Phase)]` and `#[derive(Machine)]` from `spectre-macros` (plus `#[derive(SmtState)]`, `#[derive(SmtEvent)]`, and `#[derive(SmtEnum)]` in `spectre::smt` with `smt`). |
//! | `verify` | No      | Enables `verify`, `graph`, and `concurrency` model-checking modules. |
//! | `smt`    | No      | Includes `verify` and enables the symbolic inductive prover (`backend::BuiltIn`, `backend::Z3`, `backend::Cvc5`, or custom `SmtBackend`). |
//! | `interop` | No     | **Experimental** (outside the public API stability promise): enables `interop` (`spectre-worker/v1` NDJSON stdio RPC hub for offline verification of remote TypeScript/Python/external machines alongside Rust). |
//!
//! # Quick Example
//!
//! ```
//! use spectre::{Actor, HasPhase, Machine};
//!
//! #[derive(Clone, Debug, PartialEq, Eq, Hash)]
//! enum Door { Locked, Open }
//!
//! impl HasPhase for Door {
//!     type Phase = Self;
//!     fn phase(&self) -> Self { self.clone() }
//! }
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
//!
//!     fn transition(
//!         state: &Self::State,
//!         event: &Self::Event,
//!         _ctx: &(),
//!     ) -> Option<(Self::State, Vec<Self::Effect>)> {
//!         match (state, event) {
//!             (Door::Locked, Event::Unlock) => Some((Door::Open, vec!["beep"])),
//!             (Door::Open, Event::Lock) => Some((Door::Locked, vec![])),
//!             _ => None,
//!         }
//!     }
//! }
//!
//! let mut actor = Actor::<DoorMachine>::standalone(Door::Locked, ());
//! let outcome = actor.step(&Event::Unlock);
//! assert!(outcome.accepted);
//! assert_eq!(actor.state(), &Door::Open);
//! assert_eq!(outcome.effects.into_vec(), vec!["beep"]);
//! ```

//!
//! # Verifying
//!
//! With the `verify` feature, `verify::Proof` explores every reachable state and checks
//! each rule in a `verify::RuleSet`:
//!
#![cfg_attr(feature = "verify", doc = "```")]
#![cfg_attr(not(feature = "verify"), doc = "```ignore")]
//! # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
//! # use count::*;
//! // `Count`: state `N(u8)`, `u8` increment events, accepted while the total stays <= 3.
//! use spectre::verify::{Proof, RuleSet, VerifyResultExt};
//!
//! let rules = RuleSet::<Count>::new().invariant("at most 3", |s| s.0 <= 3);
//! let report = Proof::new(N(0), |_: &N| vec![1, 2], rules).verify(100).assert_ok();
//! assert!(report.exhaustive);
//! assert_eq!(report.states_explored, 4);
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![cfg_attr(docsrs, feature(doc_cfg))]

pub(crate) mod core;
pub mod util;

pub mod driver;
pub use core::system;

pub use core::driver::{Actor, Driver, DriverError, PendingEffects, StepOutcome};
pub use core::event_space::EventSpace;
pub use core::machine::{HasPhase, Machine, MachinePhase};
pub use core::system::{
    Envelope, Network, NodeState, System, SystemContext, SystemEvent, SystemState,
};

/// Common imports for defining, composing, and verifying Spectre state machines.
pub mod prelude {
    pub use crate::System;
    pub use crate::core::driver::{Actor, Driver, DriverError, PendingEffects, StepOutcome};
    pub use crate::core::event_space::EventSpace;
    pub use crate::core::machine::{HasPhase, Machine, MachinePhase};
    pub use crate::core::system::{
        Envelope, Network, NodeState, SystemContext, SystemEvent, SystemState,
    };

    #[cfg(feature = "derive")]
    #[cfg_attr(docsrs, doc(cfg(feature = "derive")))]
    pub use spectre_macros::{EventSpace, Machine, Phase};

    #[cfg(feature = "verify")]
    #[cfg_attr(docsrs, doc(cfg(feature = "verify")))]
    pub use crate::core::verify::{Proof, RuleSet, VerifyConfig, VerifyResultExt};
}

#[cfg(feature = "derive")]
#[cfg_attr(docsrs, doc(cfg(feature = "derive")))]
pub use spectre_macros::{EventSpace, Machine, Phase};

#[cfg(any(feature = "verify", feature = "smt"))]
pub(crate) mod fmt_util;

#[cfg(feature = "smt")]
#[cfg_attr(docsrs, doc(cfg(feature = "smt")))]
pub mod smt;
/// **Experimental** (outside the public API stability promise): cross-language
/// worker RPC (`spectre-worker/v1`) for offline verification of remote machines.
#[cfg(feature = "interop")]
#[cfg_attr(docsrs, doc(cfg(feature = "interop")))]
pub mod interop {
    pub use crate::util::interop::*;
}
#[cfg(feature = "verify")]
#[cfg_attr(docsrs, doc(cfg(feature = "verify")))]
pub use core::verify;
#[cfg(feature = "verify")]
#[cfg_attr(docsrs, doc(cfg(feature = "verify")))]
pub use core::verify::VerifyResultExt;
/// Lock-order cycle checking for concurrent machines.
#[cfg(feature = "verify")]
#[cfg_attr(docsrs, doc(cfg(feature = "verify")))]
pub mod concurrency {
    pub use crate::util::concurrency::*;
}
#[cfg(feature = "verify")]
#[cfg_attr(docsrs, doc(cfg(feature = "verify")))]
pub use util::verify::graph;

/// Plumbing for Spectre's derive macros and language bindings.
///
/// Not public API: exempt from semver and may change in any release.
#[doc(hidden)]
pub mod __private {
    pub use crate::core::event_space::{DomainPushFallback, DomainPushUnique, DomainVec};
    pub use crate::core::sampling::select_weighted_event;
    #[cfg(feature = "smt")]
    pub use crate::core::smt::internal::{RawSmtProof, SymBool, SymInt};
}

/// Dispatches [`Machine::transition`] to small per-phase handler functions with
/// compile-time exhaustiveness and zero runtime overhead.
///
/// Expands directly to a `match` on `$phase`, so the Rust compiler verifies that
/// every [`HasPhase::Phase`] variant is handled. Standard arms `Pattern => handler`
/// call `(handler)(state, event, ctx)`. Optional `terminal: Pattern` arms return
/// `None` (no state change and no effects, without cloning `state`).
///
/// # Example
///
/// ```
/// use spectre::{Actor, HasPhase, Machine, phase_transitions};
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
/// enum JobPhase { Pending, Running, Done, Failed }
///
/// impl HasPhase for JobPhase {
///     type Phase = Self;
///     fn phase(&self) -> Self { *self }
///     fn is_terminal(&self) -> bool { matches!(self, Self::Done | Self::Failed) }
/// }
///
/// #[derive(Clone, Copy, Debug)]
/// enum JobEvent { Start, Finish, Fail }
///
/// struct JobMachine;
///
/// impl JobMachine {
///     fn on_pending(_s: &JobPhase, e: &JobEvent, _ctx: &()) -> Option<(JobPhase, Vec<&'static str>)> {
///         match e {
///             JobEvent::Start => Some((JobPhase::Running, vec!["started"])),
///             _ => None,
///         }
///     }
///
///     fn on_running(_s: &JobPhase, e: &JobEvent, _ctx: &()) -> Option<(JobPhase, Vec<&'static str>)> {
///         match e {
///             JobEvent::Finish => Some((JobPhase::Done, vec!["done"])),
///             JobEvent::Fail => Some((JobPhase::Failed, vec!["failed"])),
///             _ => None,
///         }
///     }
/// }
///
/// impl Machine for JobMachine {
///     type State = JobPhase;
///     type Event = JobEvent;
///     type Effect = &'static str;
///     type Ctx = ();
///
///     fn transition(
///         state: &Self::State,
///         event: &Self::Event,
///         ctx: &Self::Ctx,
///     ) -> Option<(Self::State, Vec<Self::Effect>)> {
///         phase_transitions!(state.phase(), state, event, ctx; {
///             JobPhase::Pending => Self::on_pending,
///             JobPhase::Running => Self::on_running,
///             terminal: JobPhase::Done | JobPhase::Failed,
///         })
///     }
/// }
///
/// let mut actor = Actor::<JobMachine>::standalone(JobPhase::Pending, ());
/// let s1 = actor.step(&JobEvent::Start);
/// assert!(s1.accepted);
/// assert_eq!(s1.effects.into_vec(), vec!["started"]);
/// let s2 = actor.step(&JobEvent::Finish);
/// assert!(s2.accepted);
/// assert_eq!(s2.effects.into_vec(), vec!["done"]);
/// let s3 = actor.step(&JobEvent::Start);
/// assert!(!s3.accepted);
/// assert!(s3.effects.is_empty());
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
                $pat => ::core::option::Option::None,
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
    use crate::{Actor, HasPhase, Machine};

    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    enum OrderPhase {
        Draft,
        Active,
        Completed,
        Cancelled,
    }

    impl HasPhase for OrderPhase {
        type Phase = Self;
        fn phase(&self) -> Self {
            self.clone()
        }
        fn is_terminal(&self) -> bool {
            matches!(self, Self::Completed | Self::Cancelled)
        }
    }

    #[derive(Debug, Clone)]
    enum OrderEvent {
        Activate,
        Complete,
        Cancel,
    }

    struct OrderMachine;

    impl OrderMachine {
        fn on_draft(
            _s: &OrderPhase,
            e: &OrderEvent,
            _ctx: &(),
        ) -> Option<(OrderPhase, Vec<&'static str>)> {
            match e {
                OrderEvent::Activate => Some((OrderPhase::Active, vec!["activated"])),
                OrderEvent::Cancel => Some((OrderPhase::Cancelled, vec!["cancelled"])),
                OrderEvent::Complete => None,
            }
        }

        fn on_active(
            _s: &OrderPhase,
            e: &OrderEvent,
            _ctx: &(),
        ) -> Option<(OrderPhase, Vec<&'static str>)> {
            match e {
                OrderEvent::Complete => Some((OrderPhase::Completed, vec!["completed"])),
                OrderEvent::Cancel => Some((OrderPhase::Cancelled, vec!["cancelled"])),
                OrderEvent::Activate => None,
            }
        }
    }

    impl Machine for OrderMachine {
        type State = OrderPhase;
        type Event = OrderEvent;
        type Effect = &'static str;
        type Ctx = ();

        fn transition(
            state: &Self::State,
            event: &Self::Event,
            ctx: &Self::Ctx,
        ) -> Option<(Self::State, Vec<Self::Effect>)> {
            crate::phase_transitions!(state.phase(), state, event, ctx; {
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

    impl HasPhase for TogglePhase {
        type Phase = Self;
        fn phase(&self) -> Self {
            *self
        }
    }

    struct ToggleMachine;

    impl ToggleMachine {
        fn on_off(_s: &TogglePhase, _e: &(), _ctx: &u8) -> Option<(TogglePhase, Vec<u8>)> {
            Some((TogglePhase::On, vec![1]))
        }

        fn on_on(_s: &TogglePhase, _e: &(), ctx: &u8) -> Option<(TogglePhase, Vec<u8>)> {
            Some((TogglePhase::Off, vec![*ctx]))
        }
    }

    impl Machine for ToggleMachine {
        type State = TogglePhase;
        type Event = ();
        type Effect = u8;
        type Ctx = u8;

        fn transition(
            state: &Self::State,
            event: &Self::Event,
            ctx: &Self::Ctx,
        ) -> Option<(Self::State, Vec<Self::Effect>)> {
            // Also exercises omitting trailing comma and having no `terminal:` arm.
            crate::phase_transitions!(state.phase(), state, event, ctx; {
                TogglePhase::Off => Self::on_off,
                TogglePhase::On  => Self::on_on
            })
        }
    }

    #[test]
    fn phase_transitions_with_terminal_arms() {
        let mut actor = Actor::<OrderMachine>::standalone(OrderPhase::Draft, ());
        let r1 = actor.step(&OrderEvent::Activate);
        assert!(r1.accepted);
        assert_eq!(r1.effects.into_vec(), vec!["activated"]);
        assert_eq!(actor.state(), &OrderPhase::Active);
        let r2 = actor.step(&OrderEvent::Complete);
        assert!(r2.accepted);
        assert_eq!(r2.effects.into_vec(), vec!["completed"]);
        assert_eq!(actor.state(), &OrderPhase::Completed);
        // Terminal phase stays immutable and emits no effects (rejected).
        let r3 = actor.step(&OrderEvent::Cancel);
        assert!(!r3.accepted);
        assert!(r3.effects.is_empty());
        assert_eq!(actor.state(), &OrderPhase::Completed);

        // Second terminal variant in the `|` pattern also stays immutable.
        let mut cancelled = Actor::<OrderMachine>::standalone(OrderPhase::Draft, ());
        let c1 = cancelled.step(&OrderEvent::Cancel);
        assert!(c1.accepted);
        assert_eq!(c1.effects.into_vec(), vec!["cancelled"]);
        let c2 = cancelled.step(&OrderEvent::Activate);
        assert!(!c2.accepted);
        assert!(c2.effects.is_empty());
        assert_eq!(cancelled.state(), &OrderPhase::Cancelled);
    }

    #[test]
    fn phase_transitions_without_terminal_arms() {
        let mut actor = Actor::<ToggleMachine>::standalone(TogglePhase::Off, 7);
        let t1 = actor.step(&());
        assert!(t1.accepted);
        assert_eq!(t1.effects.into_vec(), vec![1]);
        assert_eq!(actor.state(), &TogglePhase::On);
        let t2 = actor.step(&());
        assert!(t2.accepted);
        assert_eq!(t2.effects.into_vec(), vec![7]);
        assert_eq!(actor.state(), &TogglePhase::Off);
    }
}
