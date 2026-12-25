//! The staged solve pipeline: validation, init satisfiability, Stage 1 refutation,
//! Stage 2 interval proof, then external discharge of whatever remains.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use super::super::backend::ExternalSolverSpec;
use super::super::expr::{
    MAX_EXPR_DEPTH, check_bool_depth, check_int_depth, collect_vars_bool, collect_vars_int,
    validate_var_name,
};
use super::super::smtlib::{ExternalResult, PersistentSolverSession, run_external_solver};
use super::report::{SmtOutcome, SmtReport};
use super::{InitSatResult, ObligationKind, SmtConfig, SmtProof, Stage1Result, Stage2Result};

impl SmtProof {
    pub(in crate::core::smt) fn run_pipeline(
        &self,
        config: &SmtConfig,
        external: Option<ExternalSolverSpec<'_>>,
    ) -> SmtReport {
        let start = Instant::now();
        let deadline = start
            .checked_add(Duration::from_millis(config.timeout_ms))
            .unwrap_or_else(|| start + Duration::from_secs(365 * 24 * 3600));
        let mut obligations_checked = 0usize;

        // Validate AST depth (iteratively, before any recursive traversal),
        // variable names, duplicate declarations, and undeclared variable references.
        if let Err(reason) = self.validate() {
            return self.make_report(
                SmtOutcome::Unknown {
                    phase: "validation".to_string(),
                    invariant: String::new(),
                    reason,
                },
                0,
                start,
            );
        }

        let all_vars = &self.vars;

        // Fail fast if initial constraints are contradictory / unsatisfiable so we
        // never return a vacuous `Proved` on `false => Inv`.
        match self.check_init_satisfiable(
            all_vars,
            config,
            external,
            deadline,
            &mut obligations_checked,
        ) {
            InitSatResult::Satisfiable => {}
            InitSatResult::Vacuous(reason) => {
                return self.make_report(
                    SmtOutcome::Vacuous { reason },
                    obligations_checked,
                    start,
                );
            }
            InitSatResult::Unknown(reason) => {
                return self.make_report(
                    SmtOutcome::Unknown {
                        phase: "init".to_string(),
                        invariant: String::new(),
                        reason,
                    },
                    obligations_checked,
                    start,
                );
            }
        }

        if self.invariants.is_empty() {
            return self.make_report(
                SmtOutcome::Vacuous {
                    reason: "no invariants specified".to_string(),
                },
                obligations_checked,
                start,
            );
        }

        let eff_invs = self.effective_invariants();

        // Stage 1: Fast concrete boundary & heuristic refuter.
        match self.stage1_refute(
            all_vars,
            &eff_invs,
            config,
            deadline,
            &mut obligations_checked,
        ) {
            Stage1Result::Counterexample(cex) => {
                return self.make_report(cex, obligations_checked, start);
            }
            Stage1Result::TimedOut { phase, invariant } => {
                return self.make_report(
                    SmtOutcome::Unknown {
                        phase,
                        invariant,
                        reason: "timed out during Stage 1 boundary refutation".to_string(),
                    },
                    obligations_checked,
                    start,
                );
            }
            Stage1Result::NoCounterexample => {}
        }

        // Stage 2: Sound pure-Rust interval & guard-refinement prover.
        let unresolved = match self.stage2_interval_prove(
            all_vars,
            &eff_invs,
            deadline,
            &mut obligations_checked,
        ) {
            Stage2Result::Done(u) => u,
            Stage2Result::TimedOut { phase, invariant } => {
                return self.make_report(
                    SmtOutcome::Unknown {
                        phase,
                        invariant,
                        reason: "timed out during Stage 2 interval refinement".to_string(),
                    },
                    obligations_checked,
                    start,
                );
            }
        };
        if unresolved.is_empty() {
            return self.make_report(
                SmtOutcome::Proved {
                    method: "interval-refinement",
                },
                obligations_checked,
                start,
            );
        }

        // Stage 3: Optional external SMT-LIB2 subprocess.
        let Some(solver) = external else {
            let first = &unresolved[0];
            return self.make_report(
                SmtOutcome::Unknown {
                    phase: first.phase.clone(),
                    invariant: first.invariant_name.clone(),
                    reason: "interval-refinement was inconclusive under the BuiltIn backend; use smt::backend::Z3 or fall back to VerifyConfig::fuzz(...)"
                        .to_string(),
                },
                obligations_checked,
                start,
            );
        };

        let state_var_names: BTreeSet<String> = all_vars.iter().map(|v| v.name.clone()).collect();
        let logic = if self.is_nonlinear() {
            "QF_NIA"
        } else {
            "QF_LIA"
        };

        if solver.incremental && unresolved.len() > 1 {
            let mut session =
                match PersistentSolverSession::spawn(solver.bin, solver.args, logic, deadline) {
                    Ok(s) => s,
                    Err(reason) => {
                        let first = &unresolved[0];
                        return self.make_report(
                            SmtOutcome::Unknown {
                                phase: first.phase.clone(),
                                invariant: first.invariant_name.clone(),
                                reason,
                            },
                            obligations_checked,
                            start,
                        );
                    }
                };

            for ob in &unresolved {
                obligations_checked += 1;
                let (body, ob_declared) = match ob.kind {
                    ObligationKind::Base => (
                        self.emit_base_body(&[&eff_invs[ob.inv_idx].cond]),
                        state_var_names.clone(),
                    ),
                    ObligationKind::Step(t_idx) => {
                        let tr = &self.transitions[t_idx];
                        let mut names = state_var_names.clone();
                        for p in &tr.params {
                            names.insert(p.name.clone());
                        }
                        (
                            self.emit_step_body(tr, &[&eff_invs[ob.inv_idx].cond]),
                            names,
                        )
                    }
                };

                match session.check_obligation(&body, &ob_declared, deadline) {
                    ExternalResult::Unsat => {}
                    ExternalResult::Sat(values) => {
                        return self.make_report(
                            SmtOutcome::Counterexample {
                                phase: ob.phase.clone(),
                                invariant: ob.invariant_name.clone(),
                                values,
                                method: solver.name,
                            },
                            obligations_checked,
                            start,
                        );
                    }
                    ExternalResult::Unknown(reason) => {
                        return self.make_report(
                            SmtOutcome::Unknown {
                                phase: ob.phase.clone(),
                                invariant: ob.invariant_name.clone(),
                                reason,
                            },
                            obligations_checked,
                            start,
                        );
                    }
                }
            }
        } else {
            for ob in &unresolved {
                obligations_checked += 1;
                let (script, ob_declared) = match ob.kind {
                    ObligationKind::Base => (
                        self.emit_base_query(&[&eff_invs[ob.inv_idx].cond]),
                        state_var_names.clone(),
                    ),
                    ObligationKind::Step(t_idx) => {
                        let tr = &self.transitions[t_idx];
                        let mut names = state_var_names.clone();
                        for p in &tr.params {
                            names.insert(p.name.clone());
                        }
                        (
                            self.emit_step_query(tr, &[&eff_invs[ob.inv_idx].cond]),
                            names,
                        )
                    }
                };

                match run_external_solver(solver.bin, solver.args, &script, deadline, &ob_declared)
                {
                    ExternalResult::Unsat => {}
                    ExternalResult::Sat(values) => {
                        return self.make_report(
                            SmtOutcome::Counterexample {
                                phase: ob.phase.clone(),
                                invariant: ob.invariant_name.clone(),
                                values,
                                method: solver.name,
                            },
                            obligations_checked,
                            start,
                        );
                    }
                    ExternalResult::Unknown(reason) => {
                        return self.make_report(
                            SmtOutcome::Unknown {
                                phase: ob.phase.clone(),
                                invariant: ob.invariant_name.clone(),
                                reason,
                            },
                            obligations_checked,
                            start,
                        );
                    }
                }
            }
        }

        self.make_report(
            SmtOutcome::Proved {
                method: solver.name,
            },
            obligations_checked,
            start,
        )
    }

    pub(in crate::core::smt) fn validate(&self) -> Result<(), String> {
        // 1. Check AST depth iteratively first so subsequent traversals cannot stack-overflow.
        for init in &self.inits {
            check_bool_depth(init, MAX_EXPR_DEPTH)?;
        }
        for assumption in &self.assumptions {
            check_bool_depth(&assumption.cond, MAX_EXPR_DEPTH)?;
        }
        for inv in &self.invariants {
            check_bool_depth(&inv.cond, MAX_EXPR_DEPTH)?;
        }
        for tr in &self.transitions {
            check_bool_depth(&tr.guard, MAX_EXPR_DEPTH)?;
            for expr in tr.updates.values() {
                check_int_depth(expr, MAX_EXPR_DEPTH)?;
            }
        }

        // 2. Validate declared variable names and reject duplicates.
        let mut declared = BTreeSet::new();
        for v in &self.vars {
            validate_var_name(&v.name)?;
            if !declared.insert(v.name.clone()) {
                return Err(format!("duplicate variable declaration: '{}'", v.name));
            }
        }

        // 3. Reject undeclared variable references in init, assumptions, and invariants (state vars only).
        let mut global_referenced = BTreeSet::new();
        for init in &self.inits {
            collect_vars_bool(init, &mut global_referenced);
        }
        for assumption in &self.assumptions {
            collect_vars_bool(&assumption.cond, &mut global_referenced);
        }
        for inv in &self.invariants {
            collect_vars_bool(&inv.cond, &mut global_referenced);
        }
        for name in global_referenced {
            if !declared.contains(&name) {
                return Err(format!("undeclared variable '{name}'"));
            }
        }

        // 4. Validate per-transition parameters, guards, and updates.
        for tr in &self.transitions {
            let mut param_names = BTreeSet::new();
            for p in &tr.params {
                validate_var_name(&p.name)?;
                if declared.contains(&p.name) {
                    return Err(format!(
                        "transition '{}' parameter '{}' collides with state variable",
                        tr.name, p.name
                    ));
                }
                if !param_names.insert(p.name.clone()) {
                    return Err(format!(
                        "duplicate parameter '{}' in transition '{}'",
                        p.name, tr.name
                    ));
                }
            }

            let mut tr_referenced = BTreeSet::new();
            collect_vars_bool(&tr.guard, &mut tr_referenced);
            for (k, v) in &tr.updates {
                if param_names.contains(k) {
                    return Err(format!(
                        "transition '{}' cannot update parameter '{k}' (only state variables can be updated)",
                        tr.name
                    ));
                }
                if !declared.contains(k) {
                    return Err(format!("undeclared variable '{k}'"));
                }
                collect_vars_int(v, &mut tr_referenced);
            }
            for name in tr_referenced {
                if !declared.contains(&name) && !param_names.contains(&name) {
                    return Err(format!("undeclared variable '{name}'"));
                }
            }
        }

        Ok(())
    }
}
