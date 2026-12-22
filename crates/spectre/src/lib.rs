//! Pure, deterministic state machines with built-in formal verification.
//!
//! Model protocol or workflow logic as a pure transition function via [`Machine`],
//! drive it synchronously with [`Driver`] (or asynchronously with `TokioDriver`),
//! and prove invariants, pre/post-conditions, phase reachability, and lock-order
//! freedom with the `verify` feature.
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
//! use spectre::{Driver, Machine};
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
//! let mut driver = Driver::<DoorMachine>::new(Door::Locked, ());
//! let effects = driver.dispatch(&Event::Unlock);
//! assert_eq!(driver.state(), &Door::Open);
//! assert_eq!(effects, vec!["beep"]);
//! ```

mod driver;
mod machine;

pub use driver::Driver;
pub use machine::{HasPhase, Machine};

#[cfg(feature = "derive")]
pub use spectre_macros::Phase;

#[cfg(feature = "tokio")]
mod tokio_driver;

#[cfg(feature = "tokio")]
pub use tokio_driver::TokioDriver;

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
