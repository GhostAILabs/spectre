pub mod machine;

pub use machine::{HasPhase, Machine};

#[cfg(feature = "derive")]
pub use spectre_macros::Phase;

#[cfg(feature = "verify")]
pub mod verify;
