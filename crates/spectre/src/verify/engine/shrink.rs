use crate::Machine;

use super::super::report::Violation;
use super::super::rules::RuleSet;

/// Minimize a failing event sequence by removing redundant chunks and events
/// while preserving the same rule violation.
///
/// Returns `None` if `trace` does not trigger a violation from `init`.
pub fn shrink_trace<M: Machine>(
    rules: &RuleSet<M>,
    init: &M::State,
    trace: &[M::Event],
    ctx: &M::Ctx,
) -> Option<Violation<M>> {
    shrink_trace_with(
        |state, events, c| rules.check_trace(state, events, c),
        init,
        trace,
        ctx,
    )
}

pub(crate) fn shrink_trace_with<M: Machine>(
    check_trace: impl Fn(&M::State, &[M::Event], &M::Ctx) -> Result<M::State, Violation<M>>,
    init: &M::State,
    trace: &[M::Event],
    ctx: &M::Ctx,
) -> Option<Violation<M>> {
    let mut best = check_trace(init, trace, ctx).err()?;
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

            if let Err(violation) = check_trace(init, &candidate, ctx)
                && violation.kind == target_kind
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

            idx += chunk_size;
        }

        if !improved {
            chunk_size /= 2;
        }
    }

    Some(best)
}
