//! The one canonical `Mode::Auto` merge: bounded BFS followed by a fuzz fallback.
//!
//! Shared by the Rust engine and the language bindings (which run the two phases as
//! separate engine calls), so every surface reports an Auto run identically.

use crate::Machine;

use super::super::{LintWarning, VerifyReport, Violation};

/// Built-in lints that need phase-aware merging. Classification matches the message
/// as well as the rule name: lint names are not reserved, so a user rule named like a
/// built-in must not be mistaken for it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AutoLint {
    /// `vacuous_rule` / `empty_exploration`: valid only if both phases agree.
    NeverHappened,
    HighBranching,
    /// `dead_events` activity diagnostic, recomputed from both phases' activity.
    DeadEvents,
    /// Bindings' "never generated" lint over the observed-event set both phases
    /// share, so the later (fuzz) verdict is final.
    UngeneratedEvents,
    Other,
}

const DEAD_EVENTS_MSG: &str = " dead event(s) never mutated state or emitted effects: ";

fn classify(lint: &LintWarning) -> AutoLint {
    let msg = lint.message.as_str();
    match lint.rule.as_str() {
        "vacuous_rule"
            if msg.starts_with("phase-scoped rule `")
                && msg.ends_with("` was never triggered (0 hits)") =>
        {
            AutoLint::NeverHappened
        }
        "empty_exploration" if msg.starts_with("0 transitions explored") => AutoLint::NeverHappened,
        "high_branching" if msg.starts_with("observed max branching factor ") => {
            AutoLint::HighBranching
        }
        "dead_events"
            if msg
                .split_once(DEAD_EVENTS_MSG)
                .is_some_and(|(count, _)| count.parse::<usize>().is_ok()) =>
        {
            AutoLint::DeadEvents
        }
        "dead_events" if msg.starts_with("event(s) never generated during verification: ") => {
            AutoLint::UngeneratedEvents
        }
        _ => AutoLint::Other,
    }
}

/// BFS-only diagnostics (e.g. `state_key_soundness`) survive, lints both phases emit
/// are reported once, and "never happened" lints are kept only when neither phase saw
/// the thing happen.
fn merge_lints(
    bfs: Vec<LintWarning>,
    mut fuzz: Vec<LintWarning>,
    fuzz_branches_wider: bool,
    event_activity: impl FnOnce() -> Vec<(String, bool)>,
) -> Vec<LintWarning> {
    let mut merged = Vec::new();
    let mut any_dead = false;
    for lint in bfs {
        let kind = classify(&lint);
        let twin = fuzz
            .iter()
            .position(|w| match kind {
                AutoLint::HighBranching => classify(w) == kind,
                _ => *w == lint,
            })
            .map(|i| fuzz.remove(i));
        match kind {
            AutoLint::NeverHappened if twin.is_none() => {}
            AutoLint::HighBranching if fuzz_branches_wider => merged.push(twin.unwrap_or(lint)),
            AutoLint::DeadEvents => any_dead = true,
            AutoLint::UngeneratedEvents => merged.extend(twin),
            _ => merged.push(lint),
        }
    }
    fuzz.retain(|w| match classify(w) {
        AutoLint::NeverHappened => false,
        AutoLint::DeadEvents => {
            any_dead = true;
            false
        }
        _ => true,
    });
    merged.extend(fuzz);
    // An event is dead for the combined run only if no transition on it, in either
    // phase, changed state or emitted effects. If neither phase warned, every event
    // was already active within a single phase.
    if any_dead {
        let mut by_name = std::collections::BTreeMap::new();
        for (name, active) in event_activity() {
            *by_name.entry(name).or_insert(false) |= active;
        }
        let dead: Vec<String> = by_name
            .into_iter()
            .filter_map(|(name, active)| (!active).then_some(name))
            .collect();
        if !dead.is_empty() {
            merged.push(LintWarning::new(
                "dead_events",
                format!("{}{DEAD_EVENTS_MSG}{}", dead.len(), dead.join(", ")),
            ));
        }
    }
    merged
}

impl<M: Machine> VerifyReport<M> {
    /// Combine this non-exhaustive BFS report with the outcome of its fuzz fallback.
    ///
    /// `event_activity` yields `(event name, changed state or emitted effects)` pairs
    /// recorded across both phases; it is consulted only to recompute a `dead_events`
    /// lint that the phases reported separately.
    #[doc(hidden)]
    pub fn merge_auto(
        mut self,
        mut fuzz: Result<Self, Box<Violation<M>>>,
        event_activity: impl FnOnce() -> Vec<(String, bool)>,
    ) -> Result<Self, Box<Violation<M>>> {
        let (transitions, phases) = match &mut fuzz {
            Ok(report) => (&mut report.transitions_explored, &mut report.reached_phases),
            Err(v) => (&mut v.transitions_explored, &mut v.reached_phases),
        };
        *transitions += self.transitions_explored;
        for phase in std::mem::take(&mut self.reached_phases) {
            if !phases.contains(&phase) {
                phases.push(phase);
            }
        }
        // `states_explored` stays BFS-only: fuzz walks revisit states, so their step
        // count is reported via `transitions_explored` instead.
        let fuzz = fuzz.map_err(|mut violation| {
            violation.states_explored = self.states_explored;
            violation.phases_reached = violation.reached_phases.len();
            violation.scope.used_state_key =
                violation.scope.used_state_key || self.used_state_key || self.scope.used_state_key;
            violation
        })?;
        self.transitions_explored = fuzz.transitions_explored;
        self.phases_reached = fuzz.reached_phases.len();
        self.reached_phases = fuzz.reached_phases;
        self.exhaustive = false;
        self.lints = merge_lints(
            self.lints,
            fuzz.lints,
            fuzz.max_branching > self.max_branching,
            event_activity,
        );
        self.max_branching = self.max_branching.max(fuzz.max_branching);
        for (name, val) in fuzz.counters {
            let total = self.counters.entry(name).or_insert(0);
            *total = total.saturating_add(val);
        }
        for (name, val) in fuzz.maxima {
            let max = self.maxima.entry(name).or_insert(val);
            *max = (*max).max(val);
        }
        Ok(self)
    }
}
