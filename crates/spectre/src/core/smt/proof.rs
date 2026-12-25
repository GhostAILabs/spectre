use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::time::{Duration, Instant};

use crate::fmt_util::write_json_str;

use super::backend::{ExternalSolverSpec, SmtBackend};
use super::expr::{
    BoolExpr, CmpOp, IntExpr, MAX_EXPR_DEPTH, SymBool, SymInt, check_bool_depth, check_int_depth,
    collect_consts_bool, collect_consts_int, collect_vars_bool, collect_vars_int,
    has_nonlinear_bool, has_nonlinear_int, validate_var_name,
};
use super::interval::{
    Interval, IntervalEnv, TriBool, WorkBudget, eval_bool_interval, eval_int_interval,
    infeasible_reason, initial_interval_env, is_env_feasible, refine_all,
};
use super::probe::{
    build_candidates, enumerate_small_domain, eval_bool_concrete, eval_next_concrete,
    generate_probes,
};
use super::smtlib::{
    ExternalResult, PersistentSolverSession, fmt_smt_bool, fmt_smt_conjunction, fmt_smt_int,
    fmt_smt_int_expr, fresh_temp_prefix, quote_smt_ident, run_external_solver,
};

// ============================================================================
// Proof Builder & Configuration Types
// ============================================================================

#[derive(Clone, Debug)]
pub(super) struct VarDecl {
    pub(super) name: String,
    pub(super) bounds: Option<(i128, i128)>,
}

#[derive(Clone, Debug)]
pub(super) struct Invariant {
    pub(super) name: String,
    pub(super) cond: BoolExpr,
}

#[derive(Clone, Debug)]
pub(super) struct Assumption {
    pub(super) name: String,
    pub(super) cond: BoolExpr,
}

#[derive(Clone, Debug)]
pub(super) struct Transition {
    pub(super) name: String,
    pub(super) params: Vec<VarDecl>,
    pub(super) guard: BoolExpr,
    pub(super) updates: BTreeMap<String, IntExpr>,
}

/// Inductive safety verifier derived from a [`Symbolic`](super::Symbolic) [`Machine`](crate::Machine).
///
/// Construct a proof via [`SmtProof::for_machine`].
///
/// # Example
///
/// ```
/// # #[cfg(feature = "derive")] {
/// use spectre::{HasPhase, Machine};
/// use spectre::smt::backend::BuiltIn;
/// use spectre::smt::{self, SmtEvent, SmtProof, SmtState, Symbolic, U64};
///
/// #[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
/// struct Counter { count: U64 }
///
/// impl HasPhase for Counter {
///     type Phase = ();
///     fn phase(&self) {}
/// }
///
/// #[derive(Clone, Debug, SmtEvent)]
/// enum Event { Inc, Dec }
///
/// struct CounterMachine;
/// impl Machine for CounterMachine {
///     type State = Counter;
///     type Event = Event;
///     type Effect = ();
///     type Ctx = ();
///     fn transition(s: &Counter, e: &Event, _: &()) -> Option<(Counter, Vec<()>)> {
///         smt::run(Self::step(s, e))
///     }
/// }
/// impl Symbolic for CounterMachine {
///     fn step(s: &Counter, e: &Event) -> smt::Step<Counter> {
///         match e {
///             Event::Inc => smt::when(s.count.lt(1_000_000), Counter { count: s.count.clone() + 1 }),
///             Event::Dec => smt::when(s.count.gt(0), Counter { count: s.count.clone() - 1 }),
///         }
///     }
/// }
///
/// let report = SmtProof::for_machine::<CounterMachine>(&Counter { count: U64::new(0) })
///     .invariant("within_cap", |s| s.count.le(1_000_000))
///     .verify::<BuiltIn>()
///     .assert_ok();
/// assert!(report.is_proved());
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct SmtProof {
    pub(super) vars: Vec<VarDecl>,
    pub(super) inits: Vec<BoolExpr>,
    pub(super) assumptions: Vec<Assumption>,
    pub(super) invariants: Vec<Invariant>,
    pub(super) transitions: Vec<Transition>,
}

/// Configuration for [`super::SmtProofBuilder::verify_with`].
///
/// # Example
///
/// ```
/// use spectre::smt::SmtConfig;
///
/// let config = SmtConfig::default().with_timeout_ms(1_000).with_rng_seed(7);
/// assert_eq!((config.timeout_ms, config.heuristic_probes, config.rng_seed), (1_000, 256, 7));
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtConfig {
    /// Overall wall-clock timeout in milliseconds for verification (default: `5_000`).
    pub timeout_ms: u64,
    /// Number of deterministic random probes used in Stage 1 (default: `256`).
    pub heuristic_probes: usize,
    /// Seed for the deterministic SplitMix64 PRNG in Stage 1 (default: `0x5EED_5A17`).
    pub rng_seed: u64,
}

impl SmtConfig {
    /// Set the overall wall-clock timeout in milliseconds.
    #[must_use]
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    /// Set the number of deterministic random probes used in Stage 1.
    #[must_use]
    pub fn with_heuristic_probes(mut self, heuristic_probes: usize) -> Self {
        self.heuristic_probes = heuristic_probes;
        self
    }

    /// Set the deterministic PRNG seed used in Stage 1.
    #[must_use]
    pub fn with_rng_seed(mut self, rng_seed: u64) -> Self {
        self.rng_seed = rng_seed;
        self
    }
}

impl Default for SmtConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 5_000,
            heuristic_probes: 256,
            rng_seed: 0x5EED_5A17,
        }
    }
}

/// Outcome of an inductive safety verification run.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SmtOutcome {
    /// Every base-case and inductive-step obligation was soundly proved.
    Proved {
        /// Name of the stage/backend that discharged the proof (e.g. `"interval-refinement"`, `"z3"`, or a custom backend's [`SmtBackend::name`]).
        method: &'static str,
    },
    /// A concrete state violating an invariant was found.
    Counterexample {
        /// `"base"` for an initial-state violation, or `"step:<transition>"` for a step violation.
        phase: String,
        /// Name of the violated invariant.
        invariant: String,
        /// Concrete pre-state variable assignment witnessing the violation.
        values: BTreeMap<String, i128>,
        /// Name of the stage/backend that found the counterexample.
        method: &'static str,
    },
    /// Initial-state constraints (`init`) are contradictory / unsatisfiable, so the
    /// inductive proof would hold vacuously without covering any reachable state.
    Vacuous {
        /// Human-readable explanation of why the initial constraints are unsatisfiable.
        reason: String,
    },
    /// Verification could neither prove nor refute an obligation within the configured budget.
    Unknown {
        /// `"base"` or `"step:<transition>"`.
        phase: String,
        /// Name of the unresolved invariant.
        invariant: String,
        /// Human-readable reason (e.g. timeout, solver returned `unknown`, or no solver on `PATH`).
        reason: String,
    },
}

/// Summary report returned by [`super::SmtProofBuilder::verify`].
///
/// # Example
///
/// ```
/// # #[cfg(feature = "derive")] {
/// # use spectre::{HasPhase, Machine};
/// use spectre::smt::backend::BuiltIn;
/// use spectre::smt::{self, SmtEvent, SmtProof, SmtState, Symbolic, U64};
///
/// #[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
/// struct Counter { count: U64 }
/// # impl HasPhase for Counter {
/// #     type Phase = ();
/// #     fn phase(&self) {}
/// # }
///
/// #[derive(Clone, Debug, SmtEvent)]
/// enum Event { Inc }
///
/// struct Unbounded;
/// # impl Machine for Unbounded {
/// #     type State = Counter; type Event = Event; type Effect = (); type Ctx = ();
/// #     fn transition(s: &Counter, e: &Event, _: &()) -> Option<(Counter, Vec<()>)> {
/// #         smt::run(Self::step(s, e))
/// #     }
/// # }
/// impl Symbolic for Unbounded {
///     fn step(s: &Counter, _: &Event) -> smt::Step<Counter> {
///         smt::when(s.count.lt(1_000), Counter { count: s.count.clone() + 1 })
///     }
/// }
///
/// // `Inc` from 99 breaks the claimed bound, so the inductive step is refuted.
/// let report = SmtProof::for_machine::<Unbounded>(&Counter { count: U64::new(0) })
///     .invariant("below_100", |s| s.count.lt(100))
///     .verify::<BuiltIn>();
/// assert!(report.is_counterexample() && report.is_inductive_step());
/// assert!(report.format_pretty().contains("below_100"));
/// # }
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtReport {
    /// Final proof outcome.
    pub outcome: SmtOutcome,
    /// Number of `(phase, invariant)` proof obligations checked.
    pub obligations_checked: usize,
    /// Total wall-clock time elapsed in milliseconds.
    pub elapsed_ms: u64,
    /// Names of assumptions registered via [`super::SmtProofBuilder::assume`].
    pub assumptions: Vec<String>,
}

impl SmtReport {
    /// Return the names of all assumptions registered on the [`SmtProof`].
    #[must_use]
    pub fn assumptions(&self) -> &[String] {
        &self.assumptions
    }

    /// Returns `true` if all proof obligations were proved.
    pub fn is_proved(&self) -> bool {
        matches!(self.outcome, SmtOutcome::Proved { .. })
    }

    /// Returns `true` if a counterexample was found.
    pub fn is_counterexample(&self) -> bool {
        matches!(self.outcome, SmtOutcome::Counterexample { .. })
    }

    /// Returns `true` if a counterexample was found during an inductive step
    /// (`phase` starts with `"step:"`).
    pub fn is_inductive_step(&self) -> bool {
        matches!(
            &self.outcome,
            SmtOutcome::Counterexample { phase, .. } if phase.starts_with("step:")
        )
    }

    /// Returns `true` if the initial constraints are contradictory / unsatisfiable (vacuous proof).
    pub fn is_vacuous(&self) -> bool {
        matches!(self.outcome, SmtOutcome::Vacuous { .. })
    }

    /// Returns `true` if verification ended inconclusively.
    pub fn is_unknown(&self) -> bool {
        matches!(self.outcome, SmtOutcome::Unknown { .. })
    }

    /// Assert that verification proved all obligations, panicking with [`Self::format_pretty`]
    /// on any counterexample, vacuous initial constraints, or inconclusive outcome.
    ///
    /// # Panics
    ///
    /// Panics if `self.outcome` is not [`SmtOutcome::Proved`].
    #[track_caller]
    pub fn assert_ok(self) -> Self {
        if !self.is_proved() {
            panic!("SMT proof failed:\n{}", self.format_pretty());
        }
        self
    }

    /// Render a `rustc`-style human-readable diagnostic for this SMT proof report.
    #[must_use]
    pub fn format_pretty(&self) -> String {
        let queries = self.obligations_checked;
        let mut out = match &self.outcome {
            SmtOutcome::Proved { method } => {
                format!("ok[smt]: proved via {method} ({queries} queries)")
            }
            SmtOutcome::Counterexample {
                phase,
                invariant,
                values,
                method,
            } => {
                let mut out =
                    format!("error[smt]: {invariant}\n  = phase: {phase}\n  = method: {method}");
                if !values.is_empty() {
                    out.push_str("\n  = counterexample:");
                    for (var, val) in values {
                        let _ = write!(out, "\n      {var} = {val}");
                    }
                }
                if phase.starts_with("step:") {
                    let _ = write!(
                        out,
                        "\n  = note: {queries} queries run (inductive step failed: pre-state may be unreachable unless constrained by an auxiliary invariant)"
                    );
                } else {
                    let _ = write!(
                        out,
                        "\n  = note: {queries} queries run (base case failed: initial state violates invariant)"
                    );
                }
                out
            }
            SmtOutcome::Vacuous { reason } => {
                format!(
                    "error[smt]: vacuous proof: initial constraints are contradictory / unsatisfiable ({reason})\n  = phase: init\n  = note: {queries} queries run"
                )
            }
            SmtOutcome::Unknown {
                phase,
                invariant,
                reason,
            } => {
                format!(
                    "warning[smt]: {invariant}\n  = phase: {phase}\n  = reason: {reason}\n  = note: {queries} queries run (simplify the proof, raise timeout_ms, or try VerifyConfig::fuzz)"
                )
            }
        };
        if !self.assumptions.is_empty() {
            let _ = write!(out, "\n  Assumptions: {}", self.assumptions.join(", "));
        }
        out
    }

    /// Render a single-line compact CI summary for this SMT proof report.
    #[must_use]
    pub fn format_compact(&self) -> String {
        let queries = self.obligations_checked;
        match &self.outcome {
            SmtOutcome::Proved { method } => {
                format!("PASS [smt] proved via {method} ({queries} queries)")
            }
            SmtOutcome::Counterexample {
                phase,
                invariant,
                values,
                method,
            } => {
                let mut out = format!("FAIL [smt] {invariant} ({phase})");
                if !values.is_empty() {
                    out.push_str(": ");
                    for (idx, (var, val)) in values.iter().enumerate() {
                        if idx > 0 {
                            out.push_str(", ");
                        }
                        let _ = write!(out, "{var}={val}");
                    }
                }
                let _ = write!(out, " [method={method}]");
                out
            }
            SmtOutcome::Vacuous { reason } => {
                format!(
                    "VACUOUS [smt] init: vacuous proof: initial constraints are contradictory / unsatisfiable ({reason})"
                )
            }
            SmtOutcome::Unknown {
                phase,
                invariant,
                reason,
            } => {
                format!("UNKNOWN [smt] {invariant} ({phase}): {reason}")
            }
        }
    }

    /// Render a valid, zero-dependency, properly escaped JSON summary of this report.
    #[must_use]
    pub fn format_json(&self) -> String {
        let queries = self.obligations_checked;
        let mut out = String::with_capacity(160);
        out.push('{');
        match &self.outcome {
            SmtOutcome::Proved { method } => {
                out.push_str("\"status\":\"proved\",\"method\":");
                write_json_str(method, &mut out);
                let _ = write!(out, ",\"queries_run\":{queries}");
            }
            SmtOutcome::Counterexample {
                phase,
                invariant,
                values,
                method,
            } => {
                out.push_str("\"status\":\"counterexample\",\"phase\":");
                write_json_str(phase, &mut out);
                out.push_str(",\"invariant\":");
                write_json_str(invariant, &mut out);
                out.push_str(",\"method\":");
                write_json_str(method, &mut out);
                out.push_str(",\"values\":{");
                for (idx, (var, val)) in values.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_json_str(var, &mut out);
                    let _ = write!(out, ":{val}");
                }
                let _ = write!(out, "}},\"queries_run\":{queries}");
            }
            SmtOutcome::Vacuous { reason } => {
                out.push_str("\"status\":\"vacuous\",\"phase\":\"init\",\"reason\":");
                write_json_str(reason, &mut out);
                let _ = write!(out, ",\"queries_run\":{queries}");
            }
            SmtOutcome::Unknown {
                phase,
                invariant,
                reason,
            } => {
                out.push_str("\"status\":\"unknown\",\"phase\":");
                write_json_str(phase, &mut out);
                out.push_str(",\"invariant\":");
                write_json_str(invariant, &mut out);
                out.push_str(",\"reason\":");
                write_json_str(reason, &mut out);
                let _ = write!(out, ",\"queries_run\":{queries}");
            }
        }
        if !self.assumptions.is_empty() {
            out.push_str(",\"assumptions\":[");
            for (idx, name) in self.assumptions.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_str(name, &mut out);
            }
            out.push(']');
        }
        out.push('}');
        out
    }
}

impl fmt::Display for SmtReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_pretty())
    }
}

impl SmtProof {
    /// Create an empty inductive proof IR.
    pub(crate) fn new() -> Self {
        Self {
            vars: Vec::new(),
            inits: Vec::new(),
            assumptions: Vec::new(),
            invariants: Vec::new(),
            transitions: Vec::new(),
        }
    }

    /// Declare a bounded integer variable (`lo <= var <= hi`).
    pub(crate) fn var(mut self, name: impl Into<String>, lo: i128, hi: i128) -> Self {
        let name = name.into();
        self.vars.push(VarDecl {
            name,
            bounds: Some((lo, hi)),
        });
        self
    }

    /// Declare an unbounded integer variable (`-∞ < var < +∞`).
    pub(crate) fn unbounded_var(mut self, name: impl Into<String>) -> Self {
        let name = name.into();
        self.vars.push(VarDecl { name, bounds: None });
        self
    }

    /// Declare a symbolic boolean state variable encoded over `{0, 1}` (`0 = false`, `1 = true`).
    pub(crate) fn bool_var(self, name: impl Into<String>) -> Self {
        let name = name.into();
        let v = SymInt::var(name.as_str());
        let domain = v.ge(0).and(v.le(1));
        self.var(name, 0, 1).init(domain)
    }

    /// Add an initial-state constraint. Multiple calls are conjoined (`&&`).
    pub(crate) fn init(mut self, cond: SymBool) -> Self {
        self.inits.push(cond.0);
        self
    }

    /// Add a named assumption conjoined into both initial states (`init ∧ assumptions`)
    /// and every transition's pre-state (`bounds ∧ invariants ∧ assumptions ∧ guard`).
    pub(crate) fn assume(mut self, name: impl Into<String>, cond: SymBool) -> Self {
        self.assumptions.push(Assumption {
            name: name.into(),
            cond: cond.0,
        });
        self
    }

    /// Add a named safety invariant to prove inductively.
    pub(crate) fn invariant(mut self, name: impl Into<String>, cond: SymBool) -> Self {
        self.invariants.push(Invariant {
            name: name.into(),
            cond: cond.0,
        });
        self
    }

    /// Add a named symbolic transition with a guard and variable updates.
    pub(crate) fn transition<S: Into<String>>(
        self,
        name: impl Into<String>,
        guard: SymBool,
        updates: impl IntoIterator<Item = (S, SymInt)>,
    ) -> Self {
        self.transition_with_params::<&str, S>(name, [], guard, updates)
    }

    /// Add a named symbolic transition with per-transition event parameters,
    /// a guard, and state variable updates.
    pub(crate) fn transition_with_params<P: Into<String>, S: Into<String>>(
        mut self,
        name: impl Into<String>,
        params: impl IntoIterator<Item = (P, Option<(i128, i128)>)>,
        guard: SymBool,
        updates: impl IntoIterator<Item = (S, SymInt)>,
    ) -> Self {
        let param_decls: Vec<VarDecl> = params
            .into_iter()
            .map(|(p, bounds)| VarDecl {
                name: p.into(),
                bounds,
            })
            .collect();
        let mut map = BTreeMap::new();
        for (k, v) in updates {
            map.insert(k.into(), v.0);
        }
        self.transitions.push(Transition {
            name: name.into(),
            params: param_decls,
            guard: guard.0,
            updates: map,
        });
        self
    }

    /// Add an unguarded named symbolic transition (`guard = true`).
    pub(crate) fn transition_always<S: Into<String>>(
        self,
        name: impl Into<String>,
        updates: impl IntoIterator<Item = (S, SymInt)>,
    ) -> Self {
        self.transition(name, SymBool::constant(true), updates)
    }

    /// Emit a standalone SMT-LIB2 script checking the base case for all invariants.
    pub(crate) fn to_smtlib2_base(&self) -> String {
        let eff_invs = self.effective_invariants();
        let inv_refs: Vec<&BoolExpr> = eff_invs.iter().map(|i| &i.cond).collect();
        self.emit_base_query(&inv_refs)
    }

    /// Emit a standalone SMT-LIB2 script checking the inductive step for `transitions[transition_idx]`.
    pub(crate) fn to_smtlib2_step(&self, transition_idx: usize) -> String {
        let tr = &self.transitions[transition_idx];
        let eff_invs = self.effective_invariants();
        let inv_refs: Vec<&BoolExpr> = eff_invs.iter().map(|i| &i.cond).collect();
        self.emit_step_query(tr, &inv_refs)
    }

    /// Execute the verification pipeline using the default instance of backend `B`.
    pub(crate) fn verify<B: SmtBackend + Default>(&self) -> SmtReport {
        self.verify_with(&B::default(), SmtConfig::default())
    }

    /// Execute the verification pipeline using an explicit backend instance and [`SmtConfig`].
    pub(crate) fn verify_with<B: SmtBackend>(&self, backend: &B, config: SmtConfig) -> SmtReport {
        backend.solve(self, &config)
    }

    fn assumption_names(&self) -> Vec<String> {
        self.assumptions.iter().map(|a| a.name.clone()).collect()
    }

    fn make_report(
        &self,
        outcome: SmtOutcome,
        obligations_checked: usize,
        start: Instant,
    ) -> SmtReport {
        SmtReport {
            outcome,
            obligations_checked,
            elapsed_ms: elapsed_ms(start),
            assumptions: self.assumption_names(),
        }
    }

    pub(super) fn run_pipeline(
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

    pub(super) fn validate(&self) -> Result<(), String> {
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

    fn effective_invariants(&self) -> Vec<Invariant> {
        let mut out = self.invariants.clone();
        for v in &self.vars {
            if let Some((lo, hi)) = v.bounds {
                let cond = BoolExpr::And(
                    Box::new(BoolExpr::Cmp(
                        CmpOp::Ge,
                        Box::new(IntExpr::Var(v.name.clone())),
                        Box::new(IntExpr::Const(lo)),
                    )),
                    Box::new(BoolExpr::Cmp(
                        CmpOp::Le,
                        Box::new(IntExpr::Var(v.name.clone())),
                        Box::new(IntExpr::Const(hi)),
                    )),
                );
                out.push(Invariant {
                    name: format!("bounds:{}", v.name),
                    cond,
                });
            }
        }
        out
    }

    fn is_nonlinear(&self) -> bool {
        self.inits.iter().any(has_nonlinear_bool)
            || self.assumptions.iter().any(|a| has_nonlinear_bool(&a.cond))
            || self.invariants.iter().any(|i| has_nonlinear_bool(&i.cond))
            || self
                .transitions
                .iter()
                .any(|t| has_nonlinear_bool(&t.guard) || t.updates.values().any(has_nonlinear_int))
    }

    fn init_and_assumption_conds(&self) -> Vec<BoolExpr> {
        let mut conds = Vec::with_capacity(self.inits.len() + self.assumptions.len());
        conds.extend(self.inits.iter().cloned());
        conds.extend(self.assumptions.iter().map(|a| a.cond.clone()));
        conds
    }

    fn emit_init_sat_query(&self) -> String {
        let all_vars = &self.vars;
        let temp_prefix = fresh_temp_prefix(all_vars.iter().map(|v| v.name.as_str()));
        let logic = if self.is_nonlinear() {
            "QF_NIA"
        } else {
            "QF_LIA"
        };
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

    fn check_init_satisfiable(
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

    fn emit_base_body(&self, target_invs: &[&BoolExpr]) -> String {
        let all_vars = &self.vars;
        let temp_prefix = fresh_temp_prefix(all_vars.iter().map(|v| v.name.as_str()));
        let mut s = String::new();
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
        if !target_invs.is_empty() {
            let conj = fmt_smt_conjunction(target_invs, None, &temp_prefix);
            let _ = writeln!(s, "(assert (not {conj}))");
        } else {
            let _ = writeln!(s, "(assert false)");
        }
        s
    }

    fn emit_base_query(&self, target_invs: &[&BoolExpr]) -> String {
        let logic = if self.is_nonlinear() {
            "QF_NIA"
        } else {
            "QF_LIA"
        };
        let mut s = format!("(set-logic {logic})\n");
        s.push_str(&self.emit_base_body(target_invs));
        let _ = writeln!(s, "(check-sat)");
        let _ = writeln!(s, "(get-model)");
        s
    }

    fn emit_step_body(&self, tr: &Transition, target_invs: &[&BoolExpr]) -> String {
        let all_vars = &self.vars;
        let mut declared_names: BTreeSet<&str> = all_vars.iter().map(|v| v.name.as_str()).collect();
        for p in &tr.params {
            declared_names.insert(p.name.as_str());
        }
        let temp_prefix = fresh_temp_prefix(declared_names.iter().copied());
        let mut s = String::new();
        for v in all_vars {
            let _ = writeln!(s, "(declare-const {} Int)", quote_smt_ident(&v.name));
        }
        for p in &tr.params {
            let _ = writeln!(s, "(declare-const {} Int)", quote_smt_ident(&p.name));
        }
        let mut next_names = BTreeMap::new();
        for (idx, v) in all_vars.iter().enumerate() {
            let mut raw_next = format!("__spectre_next_{idx}_{}", v.name);
            while declared_names.contains(raw_next.as_str()) {
                raw_next.push('_');
            }
            let quoted_next = quote_smt_ident(&raw_next);
            let _ = writeln!(s, "(declare-const {quoted_next} Int)");
            next_names.insert(v.name.clone(), quoted_next);
        }
        for v in all_vars {
            if let Some((lo, hi)) = v.bounds {
                let q = quote_smt_ident(&v.name);
                let _ = writeln!(
                    s,
                    "(assert (and (>= {q} {}) (<= {q} {})))",
                    fmt_smt_int(lo),
                    fmt_smt_int(hi)
                );
            }
        }
        for p in &tr.params {
            if let Some((lo, hi)) = p.bounds {
                let q = quote_smt_ident(&p.name);
                let _ = writeln!(
                    s,
                    "(assert (and (>= {q} {}) (<= {q} {})))",
                    fmt_smt_int(lo),
                    fmt_smt_int(hi)
                );
            }
        }
        for inv in &self.invariants {
            let _ = writeln!(
                s,
                "(assert {})",
                fmt_smt_bool(&inv.cond, None, &temp_prefix)
            );
        }
        for assumption in &self.assumptions {
            let _ = writeln!(
                s,
                "(assert {})",
                fmt_smt_bool(&assumption.cond, None, &temp_prefix)
            );
        }
        let _ = writeln!(
            s,
            "(assert {})",
            fmt_smt_bool(&tr.guard, None, &temp_prefix)
        );
        for v in all_vars {
            let next_name = &next_names[&v.name];
            if let Some(upd) = tr.updates.get(&v.name) {
                let _ = writeln!(
                    s,
                    "(assert (= {next_name} {}))",
                    fmt_smt_int_expr(upd, None, &temp_prefix)
                );
            } else {
                let _ = writeln!(s, "(assert (= {next_name} {}))", quote_smt_ident(&v.name));
            }
        }
        if !target_invs.is_empty() {
            let conj = fmt_smt_conjunction(target_invs, Some(&next_names), &temp_prefix);
            let _ = writeln!(s, "(assert (not {conj}))");
        } else {
            let _ = writeln!(s, "(assert false)");
        }
        s
    }

    fn emit_step_query(&self, tr: &Transition, target_invs: &[&BoolExpr]) -> String {
        let logic = if self.is_nonlinear() {
            "QF_NIA"
        } else {
            "QF_LIA"
        };
        let mut s = format!("(set-logic {logic})\n");
        s.push_str(&self.emit_step_body(tr, target_invs));
        let _ = writeln!(s, "(check-sat)");
        let _ = writeln!(s, "(get-model)");
        s
    }

    // ========================================================================
    // Stage 1: Fast Concrete Boundary & Heuristic Refuter
    // ========================================================================

    fn stage1_refute(
        &self,
        all_vars: &[VarDecl],
        eff_invs: &[Invariant],
        config: &SmtConfig,
        deadline: Instant,
        obligations_checked: &mut usize,
    ) -> Stage1Result {
        if Instant::now() >= deadline {
            return Stage1Result::TimedOut {
                phase: "base".to_string(),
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
                phase: "base".to_string(),
                invariant: eff_invs[0].name.clone(),
            };
        };

        // Check base case concretely: Init(s) => Bounds(s) ∧ Inv(s).
        *obligations_checked += eff_invs.len();
        for env in &base_probes {
            if Instant::now() >= deadline {
                return Stage1Result::TimedOut {
                    phase: "base".to_string(),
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
                        phase: "base".to_string(),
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
                            phase: format!("step:{}", tr.name),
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
                        phase: format!("step:{}", tr.name),
                        invariant: eff_invs[0].name.clone(),
                    };
                };
                tr_probes_owned = generated;
                &tr_probes_owned
            };

            for env in probes {
                if Instant::now() >= deadline {
                    return Stage1Result::TimedOut {
                        phase: format!("step:{}", tr.name),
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
                            phase: format!("step:{}", tr.name),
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

    fn stage2_interval_prove(
        &self,
        all_vars: &[VarDecl],
        eff_invs: &[Invariant],
        deadline: Instant,
        obligations_checked: &mut usize,
    ) -> Stage2Result {
        if Instant::now() >= deadline {
            return Stage2Result::TimedOut {
                phase: "base".to_string(),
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
                phase: "base".to_string(),
                invariant: eff_invs[0].name.clone(),
            };
        }
        let base_feasible = is_env_feasible(&base_env);
        for (inv_idx, inv) in eff_invs.iter().enumerate() {
            if Instant::now() >= deadline {
                return Stage2Result::TimedOut {
                    phase: "base".to_string(),
                    invariant: inv.name.clone(),
                };
            }
            *obligations_checked += 1;
            let mut ob_budget = WorkBudget::new(deadline);
            let proved = !base_feasible
                || eval_bool_interval(&inv.cond, &base_env, &mut ob_budget) == TriBool::True;
            if ob_budget.is_timed_out() {
                return Stage2Result::TimedOut {
                    phase: "base".to_string(),
                    invariant: inv.name.clone(),
                };
            }
            if !proved {
                unresolved.push(UnresolvedObligation {
                    kind: ObligationKind::Base,
                    inv_idx,
                    phase: "base".to_string(),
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
                    phase: format!("step:{}", tr.name),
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
                    phase: format!("step:{}", tr.name),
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
                            phase: format!("step:{}", tr.name),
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
                        phase: format!("step:{}", tr.name),
                        invariant: inv.name.clone(),
                    };
                }
                *obligations_checked += 1;
                let mut ob_budget = WorkBudget::new(deadline);
                let proved = !step_feasible
                    || eval_bool_interval(&inv.cond, &next_env, &mut ob_budget) == TriBool::True;
                if ob_budget.is_timed_out() {
                    return Stage2Result::TimedOut {
                        phase: format!("step:{}", tr.name),
                        invariant: inv.name.clone(),
                    };
                }
                if !proved {
                    unresolved.push(UnresolvedObligation {
                        kind: ObligationKind::Step(t_idx),
                        inv_idx,
                        phase: format!("step:{}", tr.name),
                        invariant_name: inv.name.clone(),
                    });
                }
            }
        }

        Stage2Result::Done(unresolved)
    }
}

enum InitSatResult {
    Satisfiable,
    Vacuous(String),
    Unknown(String),
}

enum Stage1Result {
    NoCounterexample,
    Counterexample(SmtOutcome),
    TimedOut { phase: String, invariant: String },
}

enum Stage2Result {
    Done(Vec<UnresolvedObligation>),
    TimedOut { phase: String, invariant: String },
}

#[derive(Clone, Copy, Debug)]
enum ObligationKind {
    Base,
    Step(usize),
}

#[derive(Clone, Debug)]
struct UnresolvedObligation {
    kind: ObligationKind,
    inv_idx: usize,
    phase: String,
    invariant_name: String,
}

fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smt_report_synthetic_counterexample_and_unknown_formatters() {
        let multi_cex = SmtReport {
            outcome: SmtOutcome::Counterexample {
                phase: "step:transfer".to_string(),
                invariant: "conservation".to_string(),
                values: BTreeMap::from([("x".to_string(), -5_i128), ("y".to_string(), 15_i128)]),
                method: "z3",
            },
            obligations_checked: 3,
            elapsed_ms: 12,
            assumptions: Vec::new(),
        };
        assert!(multi_cex.is_inductive_step());
        assert_eq!(
            multi_cex.format_pretty(),
            "error[smt]: conservation\n  = phase: step:transfer\n  = method: z3\n  = counterexample:\n      x = -5\n      y = 15\n  = note: 3 queries run (inductive step failed: pre-state may be unreachable unless constrained by an auxiliary invariant)"
        );
        assert_eq!(
            multi_cex.format_compact(),
            "FAIL [smt] conservation (step:transfer): x=-5, y=15 [method=z3]"
        );
        assert_eq!(
            multi_cex.format_json(),
            "{\"status\":\"counterexample\",\"phase\":\"step:transfer\",\"invariant\":\"conservation\",\"method\":\"z3\",\"values\":{\"x\":-5,\"y\":15},\"queries_run\":3}"
        );

        let unknown = SmtReport {
            outcome: SmtOutcome::Unknown {
                phase: "step:settle".to_string(),
                invariant: "balance_ok".to_string(),
                reason: "solver \"z3\" timed out\nafter \\5000ms".to_string(),
            },
            obligations_checked: 4,
            elapsed_ms: 5000,
            assumptions: Vec::new(),
        };
        assert_eq!(
            unknown.format_pretty(),
            "warning[smt]: balance_ok\n  = phase: step:settle\n  = reason: solver \"z3\" timed out\nafter \\5000ms\n  = note: 4 queries run (simplify the proof, raise timeout_ms, or try VerifyConfig::fuzz)"
        );
        assert_eq!(unknown.to_string(), unknown.format_pretty());
        assert_eq!(
            unknown.format_compact(),
            "UNKNOWN [smt] balance_ok (step:settle): solver \"z3\" timed out\nafter \\5000ms"
        );
        assert_eq!(
            unknown.format_json(),
            "{\"status\":\"unknown\",\"phase\":\"step:settle\",\"invariant\":\"balance_ok\",\"reason\":\"solver \\\"z3\\\" timed out\\nafter \\\\5000ms\",\"queries_run\":4}"
        );
    }
}
