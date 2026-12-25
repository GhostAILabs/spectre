//! The pure-Rust solver stages: Stage 1 concrete refutation and Stage 2 interval proof.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use super::super::expr::{BoolExpr, collect_consts_bool, collect_consts_int};
use super::super::interval::{
    Interval, IntervalEnv, TriBool, WorkBudget, eval_bool_interval, eval_int_interval,
    initial_interval_env, is_env_feasible, refine_all,
};
use super::super::probe::{
    build_candidates, eval_bool_concrete, eval_next_concrete, generate_probes,
};
use super::report::{SmtOutcome, SmtPhase};
use super::{
    Invariant, ObligationKind, SmtConfig, SmtProof, Stage1Result, Stage2Result,
    UnresolvedObligation, VarDecl,
};

impl SmtProof {
    // ========================================================================
    // Stage 1: Fast Concrete Boundary & Heuristic Refuter
    // ========================================================================

    pub(super) fn stage1_refute(
        &self,
        all_vars: &[VarDecl],
        eff_invs: &[Invariant],
        config: &SmtConfig,
        deadline: Instant,
        obligations_checked: &mut usize,
    ) -> Stage1Result {
        if Instant::now() >= deadline {
            return Stage1Result::TimedOut {
                phase: SmtPhase::Base,
                invariant: eff_invs[0].name.clone(),
            };
        }

        let mut ast_consts = BTreeSet::new();
        for init in &self.inits {
            collect_consts_bool(init, &mut ast_consts);
        }
        for assumption in &self.assumptions {
            collect_consts_bool(&assumption.cond, &mut ast_consts);
        }
        for inv in eff_invs {
            collect_consts_bool(&inv.cond, &mut ast_consts);
        }
        for tr in &self.transitions {
            collect_consts_bool(&tr.guard, &mut ast_consts);
            for expr in tr.updates.values() {
                collect_consts_int(expr, &mut ast_consts);
            }
            for p in &tr.params {
                if let Some((lo, hi)) = p.bounds {
                    ast_consts.insert(lo);
                    ast_consts.insert(hi);
                }
            }
        }

        // Base-case probes do NOT clamp to variable bounds so out-of-bounds `init`
        // assignments (e.g. `var("x", 0, 10)` with `init: x == 11`) are caught immediately.
        let mut base_consts = ast_consts.clone();
        for v in all_vars {
            if let Some((lo, hi)) = v.bounds {
                base_consts.insert(lo);
                base_consts.insert(hi);
            }
        }
        let base_per_var: Vec<Vec<i128>> = all_vars
            .iter()
            .map(|_| build_candidates(None, &base_consts))
            .collect();
        let Some(base_probes) = generate_probes(
            all_vars,
            &base_per_var,
            config.heuristic_probes,
            config.rng_seed,
            deadline,
        ) else {
            return Stage1Result::TimedOut {
                phase: SmtPhase::Base,
                invariant: eff_invs[0].name.clone(),
            };
        };

        // Check base case concretely: Init(s) => Bounds(s) ∧ Inv(s).
        *obligations_checked += eff_invs.len();
        for env in &base_probes {
            if Instant::now() >= deadline {
                return Stage1Result::TimedOut {
                    phase: SmtPhase::Base,
                    invariant: eff_invs[0].name.clone(),
                };
            }
            let init_holds = self
                .inits
                .iter()
                .all(|cond| eval_bool_concrete(cond, env) == Some(true))
                && self
                    .assumptions
                    .iter()
                    .all(|a| eval_bool_concrete(&a.cond, env) == Some(true));
            if !init_holds {
                continue;
            }
            for inv in eff_invs {
                if eval_bool_concrete(&inv.cond, env) == Some(false) {
                    return Stage1Result::Counterexample(SmtOutcome::Counterexample {
                        phase: SmtPhase::Base,
                        invariant: inv.name.clone(),
                        values: env.clone(),
                        method: "heuristic-boundary",
                    });
                }
            }
        }

        if self.transitions.is_empty() {
            return Stage1Result::NoCounterexample;
        }

        // Step-case probes respect declared pre-state bounds `Bounds(s)` (part of the
        // inductive hypothesis) while checking `Bounds(next(s)) ∧ Inv(next(s))`.
        let mut shared_step_probes: Option<Vec<BTreeMap<String, i128>>> = None;

        // Check each transition step concretely.
        for tr in &self.transitions {
            *obligations_checked += eff_invs.len();

            // If any transition parameter has an empty domain (`lo > hi`), the
            // transition can never fire.
            if tr
                .params
                .iter()
                .any(|p| matches!(p.bounds, Some((lo, hi)) if lo > hi))
            {
                continue;
            }

            let tr_probes_owned;
            let probes: &[BTreeMap<String, i128>] = if tr.params.is_empty() {
                if shared_step_probes.is_none() {
                    let step_per_var: Vec<Vec<i128>> = all_vars
                        .iter()
                        .map(|v| build_candidates(v.bounds, &ast_consts))
                        .collect();
                    let Some(generated) = generate_probes(
                        all_vars,
                        &step_per_var,
                        config.heuristic_probes,
                        config.rng_seed,
                        deadline,
                    ) else {
                        return Stage1Result::TimedOut {
                            phase: SmtPhase::Step(tr.name.clone()),
                            invariant: eff_invs[0].name.clone(),
                        };
                    };
                    shared_step_probes = Some(generated);
                }
                shared_step_probes.as_deref().unwrap_or(&[])
            } else {
                let mut tr_vars = Vec::with_capacity(all_vars.len() + tr.params.len());
                tr_vars.extend_from_slice(all_vars);
                tr_vars.extend_from_slice(&tr.params);
                let tr_per_var: Vec<Vec<i128>> = tr_vars
                    .iter()
                    .map(|v| build_candidates(v.bounds, &ast_consts))
                    .collect();
                let Some(generated) = generate_probes(
                    &tr_vars,
                    &tr_per_var,
                    config.heuristic_probes,
                    config.rng_seed,
                    deadline,
                ) else {
                    return Stage1Result::TimedOut {
                        phase: SmtPhase::Step(tr.name.clone()),
                        invariant: eff_invs[0].name.clone(),
                    };
                };
                tr_probes_owned = generated;
                &tr_probes_owned
            };

            for env in probes {
                if Instant::now() >= deadline {
                    return Stage1Result::TimedOut {
                        phase: SmtPhase::Step(tr.name.clone()),
                        invariant: eff_invs[0].name.clone(),
                    };
                }
                let params_in_bounds = tr.params.iter().all(|p| match p.bounds {
                    Some((lo, hi)) => env.get(&p.name).is_some_and(|&v| v >= lo && v <= hi),
                    None => true,
                });
                if !params_in_bounds {
                    continue;
                }
                let inv_holds = eff_invs
                    .iter()
                    .all(|inv| eval_bool_concrete(&inv.cond, env) == Some(true));
                if !inv_holds {
                    continue;
                }
                let assumptions_hold = self
                    .assumptions
                    .iter()
                    .all(|a| eval_bool_concrete(&a.cond, env) == Some(true));
                if !assumptions_hold {
                    continue;
                }
                if eval_bool_concrete(&tr.guard, env) != Some(true) {
                    continue;
                }
                let Some(next_env) = eval_next_concrete(env, &tr.updates) else {
                    continue;
                };
                for inv in eff_invs {
                    if eval_bool_concrete(&inv.cond, &next_env) == Some(false) {
                        return Stage1Result::Counterexample(SmtOutcome::Counterexample {
                            phase: SmtPhase::Step(tr.name.clone()),
                            invariant: inv.name.clone(),
                            values: env.clone(),
                            method: "heuristic-boundary",
                        });
                    }
                }
            }
        }

        Stage1Result::NoCounterexample
    }

    // ========================================================================
    // Stage 2: Sound Pure-Rust Interval & Guard-Refinement Prover
    // ========================================================================

    pub(super) fn stage2_interval_prove(
        &self,
        all_vars: &[VarDecl],
        eff_invs: &[Invariant],
        deadline: Instant,
        obligations_checked: &mut usize,
    ) -> Stage2Result {
        if Instant::now() >= deadline {
            return Stage2Result::TimedOut {
                phase: SmtPhase::Base,
                invariant: eff_invs[0].name.clone(),
            };
        }

        let mut unresolved = Vec::new();
        let base_bounds = initial_interval_env(all_vars);

        // Base case: start from unconstrained TOP intervals (do NOT assume Bounds(s))
        // so that Init(s) ∧ Assumptions(s) => Bounds(s) ∧ Inv(s) is soundly verified.
        let base_conds = self.init_and_assumption_conds();
        let mut base_env: IntervalEnv = all_vars
            .iter()
            .map(|v| (v.name.clone(), Interval::TOP))
            .collect();
        let mut base_refine_budget = WorkBudget::new(deadline);
        if !refine_all(&base_conds, &mut base_env, &mut base_refine_budget)
            && base_refine_budget.is_timed_out()
        {
            return Stage2Result::TimedOut {
                phase: SmtPhase::Base,
                invariant: eff_invs[0].name.clone(),
            };
        }
        let base_feasible = is_env_feasible(&base_env);
        for (inv_idx, inv) in eff_invs.iter().enumerate() {
            if Instant::now() >= deadline {
                return Stage2Result::TimedOut {
                    phase: SmtPhase::Base,
                    invariant: inv.name.clone(),
                };
            }
            *obligations_checked += 1;
            let mut ob_budget = WorkBudget::new(deadline);
            let proved = !base_feasible
                || eval_bool_interval(&inv.cond, &base_env, &mut ob_budget) == TriBool::True;
            if ob_budget.is_timed_out() {
                return Stage2Result::TimedOut {
                    phase: SmtPhase::Base,
                    invariant: inv.name.clone(),
                };
            }
            if !proved {
                unresolved.push(UnresolvedObligation {
                    kind: ObligationKind::Base,
                    inv_idx,
                    phase: SmtPhase::Base,
                    invariant_name: inv.name.clone(),
                });
            }
        }

        // Inductive steps: assume Bounds(s) ∧ Inv(s) ∧ Assumptions(s) ∧ Guard(s), prove Bounds(next(s)) ∧ Inv(next(s)).
        let mut base_step_conds: Vec<BoolExpr> =
            self.invariants.iter().map(|i| i.cond.clone()).collect();
        base_step_conds.extend(self.assumptions.iter().map(|a| a.cond.clone()));
        for (t_idx, tr) in self.transitions.iter().enumerate() {
            if Instant::now() >= deadline {
                return Stage2Result::TimedOut {
                    phase: SmtPhase::Step(tr.name.clone()),
                    invariant: eff_invs[0].name.clone(),
                };
            }
            let mut step_env = base_bounds.clone();
            for p in &tr.params {
                let iv = match p.bounds {
                    Some((lo, hi)) => Interval::from_bounds(lo, hi),
                    None => Interval::TOP,
                };
                step_env.insert(p.name.clone(), iv);
            }
            let mut assumptions = base_step_conds.clone();
            assumptions.push(tr.guard.clone());
            let mut step_budget = WorkBudget::new(deadline);
            if !refine_all(&assumptions, &mut step_env, &mut step_budget)
                && step_budget.is_timed_out()
            {
                return Stage2Result::TimedOut {
                    phase: SmtPhase::Step(tr.name.clone()),
                    invariant: eff_invs[0].name.clone(),
                };
            }

            let step_feasible = is_env_feasible(&step_env);
            let next_env = if step_feasible {
                let mut next = step_env.clone();
                for (name, expr) in &tr.updates {
                    let mut upd_budget = WorkBudget::new(deadline);
                    let iv = eval_int_interval(expr, &step_env, &mut upd_budget);
                    if upd_budget.is_timed_out() {
                        return Stage2Result::TimedOut {
                            phase: SmtPhase::Step(tr.name.clone()),
                            invariant: eff_invs[0].name.clone(),
                        };
                    }
                    next.insert(name.clone(), iv);
                }
                next
            } else {
                step_env.clone()
            };

            for (inv_idx, inv) in eff_invs.iter().enumerate() {
                if Instant::now() >= deadline {
                    return Stage2Result::TimedOut {
                        phase: SmtPhase::Step(tr.name.clone()),
                        invariant: inv.name.clone(),
                    };
                }
                *obligations_checked += 1;
                let mut ob_budget = WorkBudget::new(deadline);
                let proved = !step_feasible
                    || eval_bool_interval(&inv.cond, &next_env, &mut ob_budget) == TriBool::True;
                if ob_budget.is_timed_out() {
                    return Stage2Result::TimedOut {
                        phase: SmtPhase::Step(tr.name.clone()),
                        invariant: inv.name.clone(),
                    };
                }
                if !proved {
                    unresolved.push(UnresolvedObligation {
                        kind: ObligationKind::Step(t_idx),
                        inv_idx,
                        phase: SmtPhase::Step(tr.name.clone()),
                        invariant_name: inv.name.clone(),
                    });
                }
            }
        }

        Stage2Result::Done(unresolved)
    }
}
