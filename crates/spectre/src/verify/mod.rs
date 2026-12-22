pub mod concurrency;
pub mod world;

mod bfs;
mod fuzz;
mod report;
mod rules;
mod shrink;

use core::hash::Hash;

use crate::Machine;

pub use bfs::{BfsConfig, verify_bfs};
pub use fuzz::{FuzzConfig, verify_fuzz};
pub use report::{VerifyReport, Violation, ViolationKind};
pub use rules::{
    Invariant, InvariantFn, PostCondition, PostConditionFn, PreCondition, PreConditionFn, RuleSet,
    StepOutput, ensure,
};
pub use shrink::shrink_trace;

/// Configuration for hybrid verification (Phase 1: bounded BFS, Phase 2: seeded fuzzing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HybridConfig {
    pub bfs: BfsConfig,
    pub fuzz: FuzzConfig,
}

/// Run hybrid verification:
/// 1. Bounded BFS (`verify_bfs`)
/// 2. If BFS does not exhaust the state space, seeded coverage-guided fuzzing (`verify_fuzz`)
/// 3. Automatic trace shrinking (`shrink_trace`) if a violation is found
pub fn verify_hybrid<M, F>(
    rules: &RuleSet<M>,
    init: M::State,
    events: F,
    ctx: &M::Ctx,
    config: HybridConfig,
) -> Result<VerifyReport, Violation<M>>
where
    M: Machine,
    M::State: Hash,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    let bfs_report = match verify_bfs(rules, init.clone(), &events, ctx, config.bfs) {
        Ok(report) => report,
        Err(violation) => {
            let shrunk = shrink_trace(rules, &init, &violation.trace, ctx).unwrap_or(violation);
            return Err(shrunk);
        }
    };

    if bfs_report.exhaustive {
        return Ok(bfs_report);
    }

    let fuzz_report = match verify_fuzz(rules, init.clone(), &events, ctx, config.fuzz) {
        Ok(report) => report,
        Err(violation) => {
            let shrunk = shrink_trace(rules, &init, &violation.trace, ctx).unwrap_or(violation);
            return Err(shrunk);
        }
    };

    Ok(VerifyReport {
        states_explored: bfs_report.states_explored + fuzz_report.states_explored,
        transitions_checked: bfs_report.transitions_checked + fuzz_report.transitions_checked,
        phases_covered: bfs_report.phases_covered.max(fuzz_report.phases_covered),
        exhaustive: false,
    })
}
