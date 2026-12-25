//! Layer 0 symbolic prover: proof IR, solver stages, dual-mode types, and the [`SmtBackend`] trait.

pub mod backend;
mod expr;
mod interval;
mod probe;
mod proof;
mod smtlib;
mod types;

pub use backend::SmtBackend;
pub use proof::{SmtConfig, SmtOutcome, SmtPhase, SmtProof, SmtReport};
pub use types::{
    Bool, Enum, I32, I64, Int, SmtEnum, SmtEvent, SmtField, SmtFieldSpec, SmtProofBuilder,
    SmtState, Step, Symbolic, SymbolicEvent, U32, U64, run, when, when_with,
};

#[cfg(feature = "derive")]
#[cfg_attr(docsrs, doc(cfg(feature = "derive")))]
pub use spectre_macros::{SmtEnum, SmtEvent, SmtState};

/// Internal SMT IR primitives used by derive macros, FFI bindings, and solver soundness tests,
/// re-exported as `spectre::__private`.
///
/// Not part of the public API — construct SMT proofs exclusively via [`SmtProof::for_machine`].
#[doc(hidden)]
pub(crate) mod internal {
    use super::backend::SmtBackend;
    pub use super::expr::{SymBool, SymInt};
    use super::proof::{SmtConfig, SmtProof, SmtReport};

    #[derive(Clone, Debug)]
    pub struct RawSmtProof(SmtProof);

    impl RawSmtProof {
        pub fn new() -> Self {
            Self(SmtProof::new())
        }

        pub fn var(self, name: impl Into<String>, lo: i128, hi: i128) -> Self {
            Self(self.0.var(name, lo, hi))
        }

        pub fn unbounded_var(self, name: impl Into<String>) -> Self {
            Self(self.0.unbounded_var(name))
        }

        pub fn bool_var(self, name: impl Into<String>) -> Self {
            Self(self.0.bool_var(name))
        }

        pub fn init(self, cond: SymBool) -> Self {
            Self(self.0.init(cond))
        }

        pub fn assume(self, name: impl Into<String>, cond: SymBool) -> Self {
            Self(self.0.assume(name, cond))
        }

        pub fn invariant(self, name: impl Into<String>, cond: SymBool) -> Self {
            Self(self.0.invariant(name, cond))
        }

        pub fn transition<S: Into<String>>(
            self,
            name: impl Into<String>,
            guard: SymBool,
            updates: impl IntoIterator<Item = (S, SymInt)>,
        ) -> Self {
            Self(self.0.transition(name, guard, updates))
        }

        pub fn transition_with_params<P: Into<String>, S: Into<String>>(
            self,
            name: impl Into<String>,
            params: impl IntoIterator<Item = (P, Option<(i128, i128)>)>,
            guard: SymBool,
            updates: impl IntoIterator<Item = (S, SymInt)>,
        ) -> Self {
            Self(self.0.transition_with_params(name, params, guard, updates))
        }

        pub fn transition_always<S: Into<String>>(
            self,
            name: impl Into<String>,
            updates: impl IntoIterator<Item = (S, SymInt)>,
        ) -> Self {
            Self(self.0.transition_always(name, updates))
        }

        pub fn to_smtlib2_base(&self) -> String {
            self.0.to_smtlib2_base()
        }

        pub fn to_smtlib2_step(&self, transition_idx: usize) -> String {
            self.0.to_smtlib2_step(transition_idx)
        }

        pub fn verify<B: SmtBackend + Default>(&self) -> SmtReport {
            self.0.verify::<B>()
        }

        pub fn verify_with<B: SmtBackend>(&self, backend: &B, config: SmtConfig) -> SmtReport {
            self.0.verify_with(backend, config)
        }
    }

    impl Default for RawSmtProof {
        fn default() -> Self {
            Self::new()
        }
    }
}
