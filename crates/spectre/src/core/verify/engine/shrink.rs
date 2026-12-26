use crate::Machine;

use super::super::report::{Violation, ViolationKind};
use super::super::rules::RuleSet;

/// Check whether `candidate` triggers a violation from `init` while ensuring
/// every step in the trace satisfies all registered assumptions on `rules`.
fn check_trace_assumed<M: Machine>(
    rules: &RuleSet<M>,
    init: &M::State,
    candidate: &[M::Event],
    ctx: &M::Ctx,
) -> Option<Violation<M>> {
    if let Err(violation) = rules.check_invariants(init) {
        return Some(*violation);
    }

    let mut state = init.clone();
    for (idx, event) in candidate.iter().enumerate() {
        if !rules.check_assumptions(&state, event) {
            return None;
        }
        match rules.check_step(&state, event, ctx) {
            Ok(Some((next, _))) => state = next,
            Ok(None) => {}
            Err(mut violation) => {
                violation.trace = candidate[..=idx].to_vec();
                return Some(*violation);
            }
        }
    }

    None
}

/// Minimize a failing event sequence by removing redundant chunks and events
/// while preserving the same rule violation.
///
/// Returns `None` if `trace` does not trigger a violation from `init` (or contains
/// any step excluded by a registered [`RuleSet::assume`] predicate).
pub fn shrink_trace<M: Machine>(
    rules: &RuleSet<M>,
    init: &M::State,
    trace: &[M::Event],
    ctx: &M::Ctx,
) -> Option<Violation<M>> {
    let mut best = check_trace_assumed(rules, init, trace, ctx)?;
    let target_kind = best.kind;
    let target_rule = best.rule.clone();

    let mut chunk_size = best.trace.len() / 2;
    while chunk_size >= 1 {
        let mut idx = 0;
        let mut improved = false;

        while idx < best.trace.len() {
            let end = (idx + chunk_size).min(best.trace.len());
            let mut candidate = Vec::with_capacity(best.trace.len() - (end - idx));
            candidate.extend_from_slice(&best.trace[..idx]);
            candidate.extend_from_slice(&best.trace[end..]);

            if let Some(violation) = check_trace_assumed(rules, init, &candidate, ctx) {
                if violation.kind == target_kind
                    && violation.rule == target_rule
                    && violation.trace.len() < best.trace.len()
                {
                    best = violation;
                    improved = true;
                    chunk_size = chunk_size.min(best.trace.len() / 2).max(1);
                    if best.trace.len() <= 1 {
                        return Some(best);
                    }
                    continue;
                }
            }

            idx += chunk_size;
        }

        if !improved {
            chunk_size /= 2;
        }
    }

    Some(best)
}

/// Check whether `candidate` reproduces `(target_kind, target_rule)` from `init`
/// using only events enabled by `events(&cur_state)` at every step.
///
/// Operates without requiring `M::Event: PartialEq`: at each step `i`, an event
/// returned by `events(&cur_state)` must witness either the same `next` state
/// (for non-failing steps) or the same `(target_kind, target_rule)` violation
/// (for the failing step), and the witnessed enabled event is recorded in the
/// returned violation's trace.
fn check_trace_enabled<M, F>(
    rules: &RuleSet<M>,
    init: &M::State,
    candidate: &[M::Event],
    ctx: &M::Ctx,
    events: &F,
    target_kind: ViolationKind,
    target_rule: &str,
) -> Option<Violation<M>>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    if let Err(violation) = rules.check_invariants(init) {
        return (violation.kind == target_kind && violation.rule == target_rule)
            .then_some(*violation);
    }

    let mut cur_state = init.clone();
    let mut verified_trace = Vec::with_capacity(candidate.len());

    for cand_event in candidate {
        if !rules.check_assumptions(&cur_state, cand_event) {
            return None;
        }
        let mut enabled = events(&cur_state);
        if rules.has_assumptions() {
            enabled.retain(|ev| rules.check_assumptions(&cur_state, ev));
        }
        if enabled.is_empty() {
            return None;
        }

        match rules.check_step(&cur_state, cand_event, ctx) {
            Ok(cand_out) => {
                let target_next = match &cand_out {
                    Some((next, _)) => next,
                    None => &cur_state,
                };
                let mut matched = None;
                for ev in enabled {
                    if let Ok(ev_out) = rules.check_step(&cur_state, &ev, ctx) {
                        let ev_next_ref = match &ev_out {
                            Some((next, _)) => next,
                            None => &cur_state,
                        };
                        if ev_next_ref == target_next {
                            let ev_next = ev_out.map_or_else(|| cur_state.clone(), |(n, _)| n);
                            matched = Some((ev, ev_next));
                            break;
                        }
                    }
                }
                let (ev, ev_next) = matched?;
                verified_trace.push(ev);
                cur_state = ev_next;
            }
            Err(cand_violation) => {
                if cand_violation.kind != target_kind || cand_violation.rule != target_rule {
                    return None;
                }
                for ev in enabled {
                    if let Err(mut ev_violation) = rules.check_step(&cur_state, &ev, ctx) {
                        if ev_violation.kind == target_kind && ev_violation.rule == target_rule {
                            verified_trace.push(ev);
                            ev_violation.trace = verified_trace;
                            return Some(*ev_violation);
                        }
                    }
                }
                return None;
            }
        }
    }

    None
}

/// Minimize a failing event sequence by removing redundant chunks and events
/// while preserving the same rule violation **and** guaranteeing that every step
/// `i` in the shrunk trace uses an event enabled by `events(&cur_state)`.
///
/// Returns `None` if `trace` does not trigger a violation from `init`.
pub fn shrink_trace_with_events<M, F>(
    rules: &RuleSet<M>,
    init: &M::State,
    trace: &[M::Event],
    ctx: &M::Ctx,
    events: F,
) -> Option<Violation<M>>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    let mut best = check_trace_assumed(rules, init, trace, ctx)?;
    let target_kind = best.kind;
    let target_rule = best.rule.clone();

    let mut chunk_size = best.trace.len() / 2;
    while chunk_size >= 1 {
        let mut idx = 0;
        let mut improved = false;

        while idx < best.trace.len() {
            let end = (idx + chunk_size).min(best.trace.len());
            let mut candidate = Vec::with_capacity(best.trace.len() - (end - idx));
            candidate.extend_from_slice(&best.trace[..idx]);
            candidate.extend_from_slice(&best.trace[end..]);

            if let Some(violation) = check_trace_enabled(
                rules,
                init,
                &candidate,
                ctx,
                &events,
                target_kind,
                &target_rule,
            ) {
                if violation.trace.len() < best.trace.len() {
                    best = violation;
                    improved = true;
                    chunk_size = chunk_size.min(best.trace.len() / 2).max(1);
                    if best.trace.len() <= 1 {
                        return Some(best);
                    }
                    continue;
                }
            }

            idx += chunk_size;
        }

        if !improved {
            chunk_size /= 2;
        }
    }

    Some(best)
}

#[cfg(test)]
mod tests {
    use crate::{HasPhase, Machine};

    use super::{RuleSet, ViolationKind, check_trace_enabled};

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    struct S(i32);

    impl HasPhase for S {
        type Phase = bool;
        fn phase(&self) -> bool {
            self.0 >= 0
        }
    }

    struct M;
    impl Machine for M {
        type State = S;
        type Event = i32;
        type Effect = ();
        type Ctx = ();

        fn transition(s: &S, e: &i32, _: &()) -> Option<(S, Vec<()>)> {
            Some((S(s.0 + *e), vec![]))
        }
    }

    #[test]
    fn check_trace_enabled_matches_initial_invariant_kind_and_rule() {
        let rules = RuleSet::<M>::new().invariant("non_neg", |s| s.0 >= 0);
        let events = |_: &S| vec![1];
        assert!(
            check_trace_enabled(
                &rules,
                &S(-1),
                &[],
                &(),
                &events,
                ViolationKind::Invariant,
                "non_neg",
            )
            .is_some()
        );
        assert!(
            check_trace_enabled(
                &rules,
                &S(-1),
                &[],
                &(),
                &events,
                ViolationKind::PostCondition,
                "non_neg",
            )
            .is_none()
        );
        assert!(
            check_trace_enabled(
                &rules,
                &S(-1),
                &[],
                &(),
                &events,
                ViolationKind::Invariant,
                "other_rule",
            )
            .is_none()
        );
    }
}
