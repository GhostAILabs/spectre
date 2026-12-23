//! Lock-order freedom verification re-exported under the verification rules namespace.
//!
//! See [`crate::concurrency`] for the full module documentation.

pub use crate::concurrency::{
    Cycle, LockOrderGraph, LockOrderReport, check_lock_order, check_lock_order_report,
};
