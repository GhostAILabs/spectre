//! Built-in graph diagnostic lint hooks on [`RuleSet`].

use core::fmt;

use crate::verify::RuleSet;
use crate::{Machine, MachinePhase};

impl<M: Machine> RuleSet<M> {
    /// Add a lint hook warning if any phase in `expected` was not reached during verification.
    #[must_use]
    pub fn require_phases(self, expected: &[MachinePhase<M>]) -> Self
    where
        MachinePhase<M>: PartialEq + Clone + fmt::Debug + Send + Sync + 'static,
    {
        let expected = expected.to_vec();
        self.lint("require_phases", move |report| {
            let missing = report.missing_phases(&expected);
            if missing.is_empty() {
                Ok(())
            } else {
                Err(format!("phase(s) not reached: {missing:?}"))
            }
        })
    }

    /// Add a lint hook warning if BFS discovered non-terminal dead-end states with no
    /// progress transitions (zero events or only self-loops).
    ///
    /// # Example
    ///
    /// ```
    /// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
    /// # use count::*;
    /// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
    /// use spectre::verify::{Proof, RuleSet};
    ///
    /// // With increments of 2 only, `N(2)` is non-terminal yet cannot move.
    /// let rules = RuleSet::<Count>::new().warn_dead_ends();
    /// let report = Proof::new(N(0), |_| vec![2], rules).verify(100).unwrap();
    ///
    /// assert_eq!(report.dead_end_states, 1);
    /// assert_eq!(report.lints[0].rule, "warn_dead_ends");
    /// ```
    #[must_use]
    pub fn warn_dead_ends(self) -> Self {
        self.lint("warn_dead_ends", |report| {
            if report.is_fuzz_only() {
                Err(
                    "warn_dead_ends skipped in fuzz mode (dead-end detection requires BFS)"
                        .to_owned(),
                )
            } else if report.dead_end_states == 0 {
                Ok(())
            } else {
                Err(format!(
                    "{} non-terminal dead-end state(s) with no progress transitions",
                    report.dead_end_states
                ))
            }
        })
    }

    /// Add a lint hook warning if any phase-scoped rule ([`Self::in_phase`],
    /// [`Self::on_enter`], [`Self::on_exit`], [`Self::on_transition`],
    /// [`Self::forbid_transition`], [`Self::no_effects_in`], or [`Self::forbid_effect_in`])
    /// was never triggered during verification (0 hits).
    #[must_use]
    pub fn warn_vacuous_rules(mut self) -> Self {
        self.enable_vacuous_rules_check();
        self
    }

    /// Add a lint hook warning if any explored state generated more than
    /// `max_events_per_state` candidate events.
    #[must_use]
    pub fn warn_high_branching(self, max_events_per_state: usize) -> Self {
        self.lint("high_branching", move |report| {
            if report.max_branching > max_events_per_state {
                Err(format!(
                    "observed max branching factor {} exceeds threshold {}",
                    report.max_branching, max_events_per_state
                ))
            } else {
                Ok(())
            }
        })
    }

    /// Add a lint hook warning if any generated event was a 100% no-op across the
    /// entire verification run (never mutated state and never emitted effects).
    ///
    /// Incurs zero overhead when disabled.
    #[must_use]
    pub fn warn_dead_events(mut self) -> Self
    where
        M::Event: fmt::Debug,
    {
        self.enable_dead_events_check(Box::new(|ev| format!("{ev:?}")));
        self
    }
}
