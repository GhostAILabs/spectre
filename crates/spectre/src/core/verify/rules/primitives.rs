//! Layer 0 verification primitives on [`RuleSet`]:
//! - [`RuleSet::assume`]
//! - [`RuleSet::invariant`]
//! - [`RuleSet::pre`]
//! - [`RuleSet::post`]
//! - [`RuleSet::post_accepted`]
//! - [`RuleSet::can_always_reach`]
//! - [`RuleSet::count_transitions`]
//! - [`RuleSet::track_max`]
//! - [`RuleSet::lint`]

use std::borrow::Cow;

use crate::Machine;

use super::super::report::VerifyReport;
use super::{Assumption, Invariant, LintRule, PostCondition, PreCondition, RuleOutcome, RuleSet};

impl<M: Machine> RuleSet<M> {
    /// Add a named assumption restricting the explored `(state, event)` input space
    /// (Layer 0 primitive).
    ///
    /// Unlike [`RuleSet::pre`] (which fails verification when violated), an assumption
    /// returning `false` (or `Err(_)`) skips exploring `(state, event)` completely:
    /// it is not treated as a violation and is not passed to `pre`, `post`, or
    /// `post_accepted` checks. All registered assumption names are recorded in
    /// [`VerifyReport::assumptions`].
    #[must_use]
    pub fn assume<F, R>(mut self, name: impl Into<Cow<'static, str>>, pred: F) -> Self
    where
        F: Fn(&M::State, &M::Event) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        self.assumptions.push(Assumption {
            name,
            check: Box::new(move |state, event| {
                pred(state, event).into_rule_result(&err_name).is_ok()
            }),
        });
        self
    }

    /// Add a state invariant (Layer 0 primitive).
    #[must_use]
    pub fn invariant<F, R>(mut self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        self.invariants.push(Invariant {
            name,
            check: Box::new(move |state| check(state).into_rule_result(&err_name)),
            phase_scoped: false,
        });
        self
    }

    /// Add a transition pre-condition (Layer 0 primitive).
    #[must_use]
    pub fn pre<F, R>(mut self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State, &M::Event) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        self.pre_conditions.push(PreCondition {
            name,
            check: Box::new(move |state, event| check(state, event).into_rule_result(&err_name)),
        });
        self
    }

    /// Add a transition post-condition (Layer 0 primitive).
    ///
    /// Runs on **both** accepted (`Some((next, effects))`) and rejected (`None`) transitions.
    /// For rejected stuttering steps, `next` equals `prev` and `effects` is empty (`&[]`).
    /// Use [`RuleSet::post_accepted`] to check only accepted transitions.
    #[must_use]
    pub fn post<F, R>(mut self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State, &M::Event, &M::State, &[M::Effect]) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        self.post_conditions.push(PostCondition {
            name,
            check: Box::new(move |prev, event, next, effects| {
                check(prev, event, next, effects).into_rule_result(&err_name)
            }),
            accepted_only: false,
            phase_scoped: false,
        });
        self
    }

    /// Add a transition post-condition that runs **only on accepted transitions**
    /// (Layer 0 primitive).
    ///
    /// Unlike [`RuleSet::post`], which runs on both accepted (`Some`) and rejected (`None`)
    /// stuttering steps, `post_accepted` is skipped whenever [`Machine::transition`] returns
    /// `None`.
    #[must_use]
    pub fn post_accepted<F, R>(mut self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State, &M::Event, &M::State, &[M::Effect]) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        self.post_conditions.push(PostCondition {
            name,
            check: Box::new(move |prev, event, next, effects| {
                check(prev, event, next, effects).into_rule_result(&err_name)
            }),
            accepted_only: true,
            phase_scoped: false,
        });
        self
    }

    /// Require that every reachable state can reach at least one state satisfying
    /// `target_pred` (Layer 0 reachability primitive).
    ///
    /// Checks that reaching a target state remains possible from every reachable state
    /// (`AG EF`), not that every execution inevitably reaches it. A state already
    /// satisfying the target passes.
    ///
    /// Checked via reverse-BFS after exhaustive BFS completes with no safety violation.
    /// All registered `can_always_reach` properties share a single reverse-edge graph
    /// (zero overhead when none are registered). When exploration is not exhaustive
    /// (bounded cap hit or fuzz mode), emits an advisory [`super::super::report::LintWarning`]
    /// instead of a false failure.
    #[must_use]
    pub fn can_always_reach<F>(mut self, name: impl Into<Cow<'static, str>>, target_pred: F) -> Self
    where
        F: Fn(&M::State) -> bool + Send + Sync + 'static,
    {
        self.reachability_targets
            .push((name.into(), Box::new(target_pred)));
        self
    }

    /// Count all evaluated transitions matching `pred` under `name` (Layer 0 stat tracker).
    ///
    /// Accumulated with pure commutative addition (`+`) across workers so results are
    /// 100% deterministic in both single-threaded and parallel BFS, and recorded in
    /// [`VerifyReport::counters`] before [`Self::lint`] hooks run. Incurs zero overhead
    /// when unused.
    ///
    /// # Panics
    ///
    /// Panics if a transition counter with the same `name` has already been registered.
    #[must_use]
    pub fn count_transitions<F>(mut self, name: impl Into<Cow<'static, str>>, pred: F) -> Self
    where
        F: Fn(&M::State, &M::Event, &M::State, &[M::Effect]) -> bool + Send + Sync + 'static,
    {
        let name: Cow<'static, str> = name.into();
        assert!(
            !self.transition_counters.iter().any(|(n, _)| *n == name),
            "RuleSet::count_transitions: duplicate counter name `{name}`"
        );
        self.transition_counters.push((name, Box::new(pred)));
        self
    }

    /// Track the maximum value of `metric(state)` across all explored states under `name`
    /// (Layer 0 stat tracker).
    ///
    /// Reduced with pure commutative `max` across workers so results are 100%
    /// deterministic in both single-threaded and parallel BFS, and recorded in
    /// [`VerifyReport::maxima`] before [`Self::lint`] hooks run. Incurs zero overhead
    /// when unused.
    ///
    /// # Panics
    ///
    /// Panics if a state maximum tracker with the same `name` has already been registered.
    ///
    /// # Example
    ///
    /// ```
    /// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
    /// # use count::*;
    /// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
    /// use spectre::VerifyResultExt;
    /// use spectre::verify::{Proof, RuleSet};
    ///
    /// let rules = RuleSet::<Count>::new()
    ///     .count_transitions("finishing", |_, _, next, _| next.0 == 3)
    ///     .track_max("highest", |s| u64::from(s.0));
    /// let report = Proof::new(N(0), |_| vec![1, 2], rules).verify(100).assert_ok();
    ///
    /// assert_eq!(report.counters["finishing"], 2); // 1 -> 3 and 2 -> 3
    /// assert_eq!(report.maxima["highest"], 3);
    /// ```
    #[must_use]
    pub fn track_max<F>(mut self, name: impl Into<Cow<'static, str>>, metric: F) -> Self
    where
        F: Fn(&M::State) -> u64 + Send + Sync + 'static,
    {
        let name: Cow<'static, str> = name.into();
        assert!(
            !self.state_maxima.iter().any(|(n, _)| *n == name),
            "RuleSet::track_max: duplicate metric name `{name}`"
        );
        self.state_maxima.push((name, Box::new(metric)));
        self
    }

    /// Add an advisory lint hook evaluated on a passing [`VerifyReport`] (Layer 0 primitive).
    #[must_use]
    pub fn lint(
        mut self,
        name: impl Into<String>,
        f: impl Fn(&VerifyReport<M>) -> Result<(), String> + Send + Sync + 'static,
    ) -> Self {
        self.lints.push(LintRule {
            name: Cow::Owned(name.into()),
            check: Box::new(f),
        });
        self
    }
}
