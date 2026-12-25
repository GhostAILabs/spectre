use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::Instant;

use super::super::backend::ExternalSolverSpec;
use super::super::expr::{BoolExpr, CmpOp, IntExpr, collect_consts_bool};
use super::super::interval::{
    Interval, IntervalEnv, TriBool, WorkBudget, eval_bool_interval, infeasible_reason, refine_all,
};
use super::super::probe::{
    build_candidates, enumerate_small_domain, eval_bool_concrete, generate_probes,
};
use super::super::smtlib::{
    ExternalResult, fmt_smt_bool, fresh_temp_prefix, quote_smt_ident, run_external_solver,
};
use super::{InitSatResult, SmtConfig, SmtProof, VarDecl};

impl SmtProof {
    pub(super) fn emit_init_sat_query(&self) -> String {
        let all_vars = &self.vars;
        let temp_prefix = fresh_temp_prefix(all_vars.iter().map(|v| v.name.as_str()));
        let logic = self.logic();
        let mut s = String::new();
        let _ = writeln!(s, "(set-logic {logic})");
        for v in all_vars {
            let _ = writeln!(s, "(declare-const {} Int)", quote_smt_ident(&v.name));
        }
        for init in &self.inits {
            let _ = writeln!(s, "(assert {})", fmt_smt_bool(init, None, &temp_prefix));
        }
        for assumption in &self.assumptions {
            let _ = writeln!(
                s,
                "(assert {})",
                fmt_smt_bool(&assumption.cond, None, &temp_prefix)
            );
        }
        let _ = writeln!(s, "(check-sat)");
        let _ = writeln!(s, "(get-model)");
        s
    }

    pub(super) fn check_init_satisfiable(
        &self,
        all_vars: &[VarDecl],
        config: &SmtConfig,
        external: Option<ExternalSolverSpec<'_>>,
        deadline: Instant,
        obligations_checked: &mut usize,
    ) -> InitSatResult {
        for v in all_vars {
            if let Some((lo, hi)) = v.bounds {
                if lo > hi {
                    return InitSatResult::Vacuous(format!(
                        "variable '{}' has empty domain [{lo}, {hi}] (lo > hi)",
                        v.name
                    ));
                }
            }
        }
        let init_conds = self.init_and_assumption_conds();
        if init_conds.is_empty() {
            return InitSatResult::Satisfiable;
        }
        if Instant::now() >= deadline {
            return InitSatResult::Unknown(
                "timed out during initial-state satisfiability check".to_string(),
            );
        }

        *obligations_checked += 1;

        // 1. Interval feasibility check over unconstrained TOP intervals.
        let mut init_env: IntervalEnv = all_vars
            .iter()
            .map(|v| (v.name.clone(), Interval::TOP))
            .collect();
        let mut init_budget = WorkBudget::new(deadline);
        if !refine_all(&init_conds, &mut init_env, &mut init_budget) {
            return InitSatResult::Unknown(
                "timed out during initial-state satisfiability check".to_string(),
            );
        }
        if let Some(reason) = infeasible_reason(&init_env) {
            return InitSatResult::Vacuous(reason);
        }
        for cond in &init_conds {
            let res = eval_bool_interval(cond, &init_env, &mut init_budget);
            if init_budget.is_timed_out() {
                return InitSatResult::Unknown(
                    "timed out during initial-state satisfiability check".to_string(),
                );
            }
            if res == TriBool::False {
                return InitSatResult::Vacuous(
                    "an initial constraint evaluates to false under the refined init bounds"
                        .to_string(),
                );
            }
        }

        // 1b. Sound difference-constraint negative-cycle check (catches relational
        // contradictions like `x < y && y < x` even on unbounded variables).
        if has_difference_contradiction(all_vars, &init_conds) {
            return InitSatResult::Vacuous(
                "initial constraints contain a contradictory relational cycle".to_string(),
            );
        }

        // 2a. Exhaustive enumeration over small finite refined domains (proves UNSAT if empty).
        if let Some(domain_ranges) = finite_init_ranges(all_vars, &init_env, 1024) {
            let Some(all_points) = enumerate_small_domain(all_vars, &domain_ranges, deadline)
            else {
                return InitSatResult::Unknown(
                    "timed out during exhaustive initial-state enumeration".to_string(),
                );
            };
            let mut saw_unknown = false;
            for env in &all_points {
                let mut all_true = true;
                let mut any_false = false;
                for cond in &init_conds {
                    match eval_bool_concrete(cond, env) {
                        Some(true) => {}
                        Some(false) => {
                            any_false = true;
                            break;
                        }
                        None => {
                            all_true = false;
                        }
                    }
                }
                if !any_false && all_true {
                    return InitSatResult::Satisfiable;
                }
                if !any_false && !all_true {
                    saw_unknown = true;
                }
            }
            if !saw_unknown {
                return InitSatResult::Vacuous(
                    "exhaustive enumeration over finite init domain found no satisfying state"
                        .to_string(),
                );
            }
        }

        // 2b. Concrete witness probing guided by refined `init_env` intervals and AST constants.
        let mut init_consts = BTreeSet::new();
        for cond in &init_conds {
            collect_consts_bool(cond, &mut init_consts);
        }
        for v in all_vars {
            if let Some((lo, hi)) = v.bounds {
                init_consts.insert(lo);
                init_consts.insert(hi);
            }
        }
        let per_var: Vec<Vec<i128>> = all_vars
            .iter()
            .map(|v| {
                let refined = init_env.get(&v.name).copied().unwrap_or(Interval::TOP);
                match refined.bounds() {
                    (Some(lo), Some(hi)) if lo == hi => vec![lo],
                    (Some(lo), Some(hi)) => build_candidates(Some((lo, hi)), &init_consts),
                    (Some(lo), None) => {
                        let mut cands = init_consts.clone();
                        cands.insert(lo);
                        if let Some(next) = lo.checked_add(1) {
                            cands.insert(next);
                        }
                        let mut vals = build_candidates(None, &cands);
                        vals.retain(|&x| x >= lo);
                        if vals.is_empty() {
                            vals.push(lo);
                        }
                        vals
                    }
                    (None, Some(hi)) => {
                        let mut cands = init_consts.clone();
                        cands.insert(hi);
                        if let Some(prev) = hi.checked_sub(1) {
                            cands.insert(prev);
                        }
                        let mut vals = build_candidates(None, &cands);
                        vals.retain(|&x| x <= hi);
                        if vals.is_empty() {
                            vals.push(hi);
                        }
                        vals
                    }
                    (None, None) => build_candidates(None, &init_consts),
                }
            })
            .collect();

        let Some(probes) = generate_probes(
            all_vars,
            &per_var,
            config.heuristic_probes,
            config.rng_seed,
            deadline,
        ) else {
            return InitSatResult::Unknown(
                "timed out during initial-state witness probing".to_string(),
            );
        };

        for env in &probes {
            if Instant::now() >= deadline {
                return InitSatResult::Unknown(
                    "timed out during initial-state witness probing".to_string(),
                );
            }
            if init_conds
                .iter()
                .all(|cond| eval_bool_concrete(cond, env) == Some(true))
            {
                return InitSatResult::Satisfiable;
            }
        }

        // 3. External SMT-LIB2 satisfiability check if an external solver is configured.
        if let Some(solver) = external {
            let declared_names: BTreeSet<String> =
                all_vars.iter().map(|v| v.name.clone()).collect();
            let script = self.emit_init_sat_query();
            return match run_external_solver(
                solver.bin,
                solver.args,
                &script,
                deadline,
                &declared_names,
            ) {
                ExternalResult::Sat(_) => InitSatResult::Satisfiable,
                ExternalResult::Unsat => InitSatResult::Vacuous(format!(
                    "external solver ({}) proved initial constraints unsatisfiable",
                    solver.name
                )),
                ExternalResult::Unknown(reason) => InitSatResult::Unknown(format!(
                    "could not confirm initial constraints are satisfiable: {reason}"
                )),
            };
        }

        InitSatResult::Unknown(
            "could not find a concrete initial state satisfying the init constraints within the probing budget; use smt::backend::Z3 or increase heuristic_probes"
                .to_string(),
        )
    }
}

fn finite_init_ranges(
    all_vars: &[VarDecl],
    init_env: &IntervalEnv,
    max_points: u128,
) -> Option<Vec<(i128, i128)>> {
    let mut ranges = Vec::with_capacity(all_vars.len());
    let mut product: u128 = 1;
    for v in all_vars {
        let refined = init_env.get(&v.name).copied().unwrap_or(Interval::TOP);
        let (Some(lo), Some(hi)) = refined.bounds() else {
            return None;
        };
        if lo > hi {
            return None;
        }
        let width = hi.abs_diff(lo).saturating_add(1);
        product = product.saturating_mul(width);
        if product > max_points {
            return None;
        }
        ranges.push((lo, hi));
    }
    Some(ranges)
}

/// Sound difference-logic negative-cycle check over conjoined `init` constraints.
///
/// Only extracts exact `u - v <= c` inequalities (`u <= v + c`); if Bellman-Ford
/// finds a negative-weight cycle, the conjunction is mathematically unsatisfiable.
fn has_difference_contradiction(all_vars: &[VarDecl], inits: &[BoolExpr]) -> bool {
    if all_vars.is_empty() {
        return false;
    }
    let idx_by_name: BTreeMap<&str, usize> = all_vars
        .iter()
        .enumerate()
        .map(|(i, v)| (v.name.as_str(), i))
        .collect();
    // Each edge `(from, to, w)` represents `var[to] - var[from] <= w`.
    let mut edges: Vec<(usize, usize, i128)> = Vec::new();
    for expr in inits {
        collect_diff_edges(expr, &idx_by_name, &mut edges);
    }
    if edges.is_empty() {
        return false;
    }
    let n = all_vars.len();
    let mut dist = vec![0_i128; n];
    for _ in 0..n.saturating_sub(1) {
        let mut changed = false;
        for &(from, to, w) in &edges {
            if let Some(cand) = dist[from].checked_add(w) {
                if cand < dist[to] {
                    dist[to] = cand;
                    changed = true;
                }
            }
        }
        if !changed {
            return false;
        }
    }
    for &(from, to, w) in &edges {
        if let Some(cand) = dist[from].checked_add(w) {
            if cand < dist[to] {
                return true;
            }
        }
    }
    false
}

fn collect_diff_edges(
    expr: &BoolExpr,
    idx_by_name: &BTreeMap<&str, usize>,
    edges: &mut Vec<(usize, usize, i128)>,
) {
    match expr {
        BoolExpr::And(a, b) => {
            collect_diff_edges(a, idx_by_name, edges);
            collect_diff_edges(b, idx_by_name, edges);
        }
        BoolExpr::Cmp(op, lhs, rhs) => {
            let push_le = |u: usize, v: usize, c: i128, out: &mut Vec<(usize, usize, i128)>| {
                // u - v <= c  ==>  edge v -> u with weight c
                out.push((v, u, c));
            };
            let diff_pair = match (lhs.as_ref(), rhs.as_ref()) {
                (IntExpr::Var(a), IntExpr::Var(b)) => Some((a.as_str(), b.as_str(), 0_i128)),
                (IntExpr::Sub(a, b), IntExpr::Const(c)) => match (a.as_ref(), b.as_ref()) {
                    (IntExpr::Var(va), IntExpr::Var(vb)) => Some((va.as_str(), vb.as_str(), *c)),
                    _ => None,
                },
                _ => None,
            };
            if let Some((a, b, c)) = diff_pair {
                if let (Some(&u), Some(&v)) = (idx_by_name.get(a), idx_by_name.get(b)) {
                    match op {
                        CmpOp::Le => push_le(u, v, c, edges),
                        CmpOp::Lt => {
                            if let Some(w) = c.checked_sub(1) {
                                push_le(u, v, w, edges);
                            }
                        }
                        CmpOp::Ge => {
                            if let Some(w) = c.checked_neg() {
                                push_le(v, u, w, edges);
                            }
                        }
                        CmpOp::Gt => {
                            if let Some(w) = c.checked_neg().and_then(|x| x.checked_sub(1)) {
                                push_le(v, u, w, edges);
                            }
                        }
                        CmpOp::Eq => {
                            push_le(u, v, c, edges);
                            if let Some(w) = c.checked_neg() {
                                push_le(v, u, w, edges);
                            }
                        }
                        CmpOp::Ne => {}
                    }
                }
            }
        }
        _ => {}
    }
}
