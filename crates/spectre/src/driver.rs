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
//! For synchronous stepping without a [`Driver<M>`] implementation, use
//! [`Actor::standalone`] (`Actor<M, ()>`), which provides [`Actor::step`].
//!
//! Additional specialized drivers live in this module:
//! - [`ReconcileDriver`]: zero-dependency Kubernetes-style `Observe -> Verified Transition -> Act`
//!   reconciliation loop with bounded effect steps and bounded rounds.
//!
//! [`Machine`]: crate::Machine

pub use crate::core::driver::*;
pub use crate::util::driver::{FnDriver, ReconcileDriver, ReconcileOutcome, fn_driver};
