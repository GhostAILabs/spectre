//! Symbolic inductive safety prover over large or unbounded integer domains.
//!
//! Unlike explicit-state BFS (which explores concrete states one by one),
//! [`SmtProof`] proves state invariants by **mathematical induction**:
//!
//! - **Base case:** `Bounds(s) ∧ Init(s) ⇒ Inv(s)`
//! - **Inductive step (for every transition):** `Bounds(s) ∧ Inv(s) ∧ Guard(s) ⇒ Inv(next(s))`
//!
//! This allows proving safety over huge or unbounded integer domains such as
//! `0 <= orders <= 1_000_000_000` in microseconds without enumerating a billion
//! states.
//!
//! # 3-Stage Solver Pipeline
//!
//! 1. **Boundary & heuristic refuter** (pure Rust): tests boundary values
//!    extracted from variable bounds and AST constants plus deterministic
//!    SplitMix64 probes to catch counterexamples in microseconds.
//! 2. **Sound interval & guard-refinement prover** (pure Rust): refines
//!    per-variable integer intervals from `init`, `invariant`, `guard`, and
//!    `ite` branch conditions, then evaluates next-state invariants with sound
//!    interval arithmetic.
//! 3. **External SMT-LIB2 subprocess** (`z3`, `cvc5`, or [`SmtBackend::Custom`]):
//!    invoked only when Stage 1 did not refute, Stage 2 was inconclusive, and
//!    `backend != SmtBackend::HeuristicOnly`, under a strict wall-clock
//!    deadline (`SmtConfig::timeout_ms`).
//!
//! # Performance Disclaimer
//!
//! SMT solving is NP-hard and can blow up in runtime on non-linear (`QF_NIA`)
//! or deeply branching formulas. Always set a bounded [`SmtConfig::timeout_ms`]
//! and fall back to `VerifyConfig::fuzz(...)` when a query returns
//! [`SmtOutcome::Unknown`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::ops::{Add, Mul, Neg, Sub};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

// ============================================================================
// Expression AST
// ============================================================================

/// Symbolic integer expression over unbounded mathematical integers (`Int`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymInt(IntExpr);

#[derive(Clone, Debug, PartialEq, Eq)]
enum IntExpr {
    Var(String),
    Const(i128),
    Neg(Box<IntExpr>),
    Add(Box<IntExpr>, Box<IntExpr>),
    Sub(Box<IntExpr>, Box<IntExpr>),
    Mul(Box<IntExpr>, Box<IntExpr>),
    Min(Box<IntExpr>, Box<IntExpr>),
    Max(Box<IntExpr>, Box<IntExpr>),
    Ite(Box<BoolExpr>, Box<IntExpr>, Box<IntExpr>),
}

/// Symbolic boolean formula over [`SymInt`] expressions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymBool(BoolExpr);

#[derive(Clone, Debug, PartialEq, Eq)]
enum BoolExpr {
    Const(bool),
    Not(Box<BoolExpr>),
    And(Box<BoolExpr>, Box<BoolExpr>),
    Or(Box<BoolExpr>, Box<BoolExpr>),
    Implies(Box<BoolExpr>, Box<BoolExpr>),
    Cmp(CmpOp, Box<IntExpr>, Box<IntExpr>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpOp {
    fn negate(self) -> Self {
        match self {
            Self::Eq => Self::Ne,
            Self::Ne => Self::Eq,
            Self::Lt => Self::Ge,
            Self::Le => Self::Gt,
            Self::Gt => Self::Le,
            Self::Ge => Self::Lt,
        }
    }

    fn flip(self) -> Self {
        match self {
            Self::Eq => Self::Eq,
            Self::Ne => Self::Ne,
            Self::Lt => Self::Gt,
            Self::Le => Self::Ge,
            Self::Gt => Self::Lt,
            Self::Ge => Self::Le,
        }
    }
}

impl SymInt {
    /// Reference a symbolic integer state variable by name.
    pub fn var(name: impl Into<String>) -> Self {
        Self(IntExpr::Var(name.into()))
    }

    /// Construct a symbolic integer constant.
    pub fn constant(val: i128) -> Self {
        Self(IntExpr::Const(val))
    }

    /// Conditional expression: `if cond { then_e } else { else_e }`.
    pub fn ite(cond: SymBool, then_e: SymInt, else_e: SymInt) -> Self {
        Self(IntExpr::Ite(
            Box::new(cond.0),
            Box::new(then_e.0),
            Box::new(else_e.0),
        ))
    }

    /// Minimum of two symbolic integers.
    pub fn min(a: SymInt, b: SymInt) -> Self {
        Self(IntExpr::Min(Box::new(a.0), Box::new(b.0)))
    }

    /// Maximum of two symbolic integers.
    pub fn max(a: SymInt, b: SymInt) -> Self {
        Self(IntExpr::Max(Box::new(a.0), Box::new(b.0)))
    }

    /// Symbolic equality (`self == other`).
    pub fn eq(&self, other: impl Into<SymInt>) -> SymBool {
        SymBool(BoolExpr::Cmp(
            CmpOp::Eq,
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }

    /// Symbolic inequality (`self != other`).
    pub fn ne(&self, other: impl Into<SymInt>) -> SymBool {
        SymBool(BoolExpr::Cmp(
            CmpOp::Ne,
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }

    /// Symbolic strict less-than (`self < other`).
    pub fn lt(&self, other: impl Into<SymInt>) -> SymBool {
        SymBool(BoolExpr::Cmp(
            CmpOp::Lt,
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }

    /// Symbolic less-than-or-equal (`self <= other`).
    pub fn le(&self, other: impl Into<SymInt>) -> SymBool {
        SymBool(BoolExpr::Cmp(
            CmpOp::Le,
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }

    /// Symbolic strict greater-than (`self > other`).
    pub fn gt(&self, other: impl Into<SymInt>) -> SymBool {
        SymBool(BoolExpr::Cmp(
            CmpOp::Gt,
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }

    /// Symbolic greater-than-or-equal (`self >= other`).
    pub fn ge(&self, other: impl Into<SymInt>) -> SymBool {
        SymBool(BoolExpr::Cmp(
            CmpOp::Ge,
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }
}

impl From<i64> for SymInt {
    fn from(val: i64) -> Self {
        Self::constant(i128::from(val))
    }
}

impl From<i128> for SymInt {
    fn from(val: i128) -> Self {
        Self::constant(val)
    }
}

impl From<&SymInt> for SymInt {
    fn from(val: &SymInt) -> Self {
        val.clone()
    }
}

impl Add for SymInt {
    type Output = SymInt;

    fn add(self, rhs: SymInt) -> SymInt {
        SymInt(IntExpr::Add(Box::new(self.0), Box::new(rhs.0)))
    }
}

impl Sub for SymInt {
    type Output = SymInt;

    fn sub(self, rhs: SymInt) -> SymInt {
        SymInt(IntExpr::Sub(Box::new(self.0), Box::new(rhs.0)))
    }
}

impl Mul for SymInt {
    type Output = SymInt;

    fn mul(self, rhs: SymInt) -> SymInt {
        SymInt(IntExpr::Mul(Box::new(self.0), Box::new(rhs.0)))
    }
}

impl Neg for SymInt {
    type Output = SymInt;

    fn neg(self) -> SymInt {
        SymInt(IntExpr::Neg(Box::new(self.0)))
    }
}

impl SymBool {
    /// Construct a boolean constant (`true` or `false`).
    pub fn constant(val: bool) -> Self {
        Self(BoolExpr::Const(val))
    }

    /// Logical conjunction (`self && other`).
    pub fn and(&self, other: impl Into<SymBool>) -> Self {
        Self(BoolExpr::And(
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }

    /// Logical disjunction (`self || other`).
    pub fn or(&self, other: impl Into<SymBool>) -> Self {
        Self(BoolExpr::Or(
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }

    /// Logical negation (`!self`).
    #[allow(clippy::should_implement_trait)]
    pub fn not(&self) -> Self {
        Self(BoolExpr::Not(Box::new(self.0.clone())))
    }

    /// Logical implication (`self => other`).
    pub fn implies(&self, other: impl Into<SymBool>) -> Self {
        Self(BoolExpr::Implies(
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }
}

impl From<&SymBool> for SymBool {
    fn from(val: &SymBool) -> Self {
        val.clone()
    }
}

// ============================================================================
// Proof Builder & Configuration Types
// ============================================================================

#[derive(Clone, Debug)]
struct VarDecl {
    name: String,
    bounds: Option<(i128, i128)>,
}

#[derive(Clone, Debug)]
struct Invariant {
    name: String,
    cond: BoolExpr,
}

#[derive(Clone, Debug)]
struct Transition {
    name: String,
    guard: BoolExpr,
    updates: BTreeMap<String, IntExpr>,
}

/// Inductive safety proof builder over symbolic integer variables.
#[derive(Clone, Debug, Default)]
pub struct SmtProof {
    vars: Vec<VarDecl>,
    inits: Vec<BoolExpr>,
    invariants: Vec<Invariant>,
    transitions: Vec<Transition>,
}

/// Solver backend selection for [`SmtProof::verify`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SmtBackend {
    /// Run pure-Rust Stage 1 (boundary refuter) and Stage 2 (interval prover),
    /// then fall back to `z3` or `cvc5` on `PATH` if inconclusive.
    #[default]
    Auto,
    /// Pure-Rust Stage 1 + Stage 2 only; never spawns an external subprocess.
    HeuristicOnly,
    /// Run Stage 1 + Stage 2, then invoke `z3 -in -smt2` if inconclusive.
    Z3,
    /// Run Stage 1 + Stage 2, then invoke `cvc5 --lang smt2 --produce-models` if inconclusive.
    Cvc5,
    /// Run Stage 1 + Stage 2, then invoke a custom SMT-LIB2 solver command if inconclusive.
    Custom {
        /// Executable path or name on `PATH`.
        program: String,
        /// CLI arguments passed to `program`.
        args: Vec<String>,
    },
}

/// Configuration for [`SmtProof::verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtConfig {
    /// Solver backend strategy (default: [`SmtBackend::Auto`]).
    pub backend: SmtBackend,
    /// Overall wall-clock timeout in milliseconds for verification (default: `5_000`).
    pub timeout_ms: u64,
    /// Number of deterministic random probes used in Stage 1 (default: `256`).
    pub heuristic_probes: usize,
    /// Seed for the deterministic SplitMix64 PRNG in Stage 1 (default: `0x5EED_5A17`).
    pub rng_seed: u64,
}

impl Default for SmtConfig {
    fn default() -> Self {
        Self {
            backend: SmtBackend::Auto,
            timeout_ms: 5_000,
            heuristic_probes: 256,
            rng_seed: 0x5EED_5A17,
        }
    }
}

/// Outcome of an inductive safety verification run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SmtOutcome {
    /// Every base-case and inductive-step obligation was soundly proved.
    Proved {
        /// Name of the stage/backend that discharged the proof (e.g. `"interval-refinement"`, `"z3"`, `"cvc5"`, `"custom"`).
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

/// Summary report returned by [`SmtProof::verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtReport {
    /// Final proof outcome.
    pub outcome: SmtOutcome,
    /// Number of `(phase, invariant)` proof obligations checked.
    pub obligations_checked: usize,
    /// Total wall-clock time elapsed in milliseconds.
    pub elapsed_ms: u64,
}

impl SmtReport {
    /// Returns `true` if all proof obligations were proved.
    pub fn is_proved(&self) -> bool {
        matches!(self.outcome, SmtOutcome::Proved { .. })
    }

    /// Returns `true` if a counterexample was found.
    pub fn is_counterexample(&self) -> bool {
        matches!(self.outcome, SmtOutcome::Counterexample { .. })
    }

    /// Returns `true` if verification ended inconclusively.
    pub fn is_unknown(&self) -> bool {
        matches!(self.outcome, SmtOutcome::Unknown { .. })
    }
}

impl SmtProof {
    /// Create an empty inductive proof builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Declare a bounded integer variable (`lo <= var <= hi`).
    pub fn var(mut self, name: impl Into<String>, lo: i128, hi: i128) -> Self {
        let name = name.into();
        let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
        if let Some(existing) = self.vars.iter_mut().find(|v| v.name == name) {
            existing.bounds = Some((lo, hi));
        } else {
            self.vars.push(VarDecl {
                name,
                bounds: Some((lo, hi)),
            });
        }
        self
    }

    /// Declare an unbounded integer variable (`-∞ < var < +∞`).
    pub fn unbounded_var(mut self, name: impl Into<String>) -> Self {
        let name = name.into();
        if let Some(existing) = self.vars.iter_mut().find(|v| v.name == name) {
            existing.bounds = None;
        } else {
            self.vars.push(VarDecl { name, bounds: None });
        }
        self
    }

    /// Add an initial-state constraint. Multiple calls are conjoined (`&&`).
    pub fn init(mut self, cond: SymBool) -> Self {
        self.inits.push(cond.0);
        self
    }

    /// Add a named safety invariant to prove inductively.
    pub fn invariant(mut self, name: impl Into<String>, cond: SymBool) -> Self {
        self.invariants.push(Invariant {
            name: name.into(),
            cond: cond.0,
        });
        self
    }

    /// Add a named symbolic transition with a guard and variable updates.
    ///
    /// Any declared variable omitted from `updates` stays unchanged in the next state.
    pub fn transition<S: Into<String>>(
        mut self,
        name: impl Into<String>,
        guard: SymBool,
        updates: impl IntoIterator<Item = (S, SymInt)>,
    ) -> Self {
        let mut map = BTreeMap::new();
        for (k, v) in updates {
            map.insert(k.into(), v.0);
        }
        self.transitions.push(Transition {
            name: name.into(),
            guard: guard.0,
            updates: map,
        });
        self
    }

    /// Emit a standalone SMT-LIB2 script checking the base case for all invariants.
    ///
    /// `unsat` means `Bounds(s) ∧ Init(s) ⇒ ∀i. Inv_i(s)`.
    pub fn to_smtlib2_base(&self) -> String {
        let inv_refs: Vec<&BoolExpr> = self.invariants.iter().map(|i| &i.cond).collect();
        self.emit_base_query(&inv_refs)
    }

    /// Emit a standalone SMT-LIB2 script checking the inductive step for `transitions[transition_idx]`.
    ///
    /// `unsat` means `Bounds(s) ∧ Inv(s) ∧ Guard(s) ⇒ ∀i. Inv_i(next(s))`.
    ///
    /// # Panics
    ///
    /// Panics if `transition_idx >= number of transitions`.
    pub fn to_smtlib2_step(&self, transition_idx: usize) -> String {
        let tr = &self.transitions[transition_idx];
        let inv_refs: Vec<&BoolExpr> = self.invariants.iter().map(|i| &i.cond).collect();
        self.emit_step_query(tr, &inv_refs)
    }

    /// Execute the 3-stage verification pipeline.
    pub fn verify(&self, config: &SmtConfig) -> SmtReport {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(config.timeout_ms);
        let all_vars = self.effective_vars();
        let mut obligations_checked = 0usize;

        if self.invariants.is_empty() {
            return SmtReport {
                outcome: SmtOutcome::Proved {
                    method: "interval-refinement",
                },
                obligations_checked: 0,
                elapsed_ms: elapsed_ms(start),
            };
        }

        // Stage 1: Fast concrete boundary & heuristic refuter.
        if let Some(cex) = self.stage1_refute(&all_vars, config, &mut obligations_checked) {
            return SmtReport {
                outcome: cex,
                obligations_checked,
                elapsed_ms: elapsed_ms(start),
            };
        }

        // Stage 2: Sound pure-Rust interval & guard-refinement prover.
        let unresolved = self.stage2_interval_prove(&all_vars, &mut obligations_checked);
        if unresolved.is_empty() {
            return SmtReport {
                outcome: SmtOutcome::Proved {
                    method: "interval-refinement",
                },
                obligations_checked,
                elapsed_ms: elapsed_ms(start),
            };
        }

        // Stage 3: Optional external SMT-LIB2 subprocess.
        if config.backend == SmtBackend::HeuristicOnly {
            let first = &unresolved[0];
            return SmtReport {
                outcome: SmtOutcome::Unknown {
                    phase: first.phase.clone(),
                    invariant: first.invariant_name.clone(),
                    reason: "interval-refinement was inconclusive and backend is HeuristicOnly; use SmtBackend::Auto/Z3/Cvc5 or fall back to VerifyConfig::fuzz(...)"
                        .to_string(),
                },
                obligations_checked,
                elapsed_ms: elapsed_ms(start),
            };
        }

        let Some((program, args, method)) = resolve_solver(&config.backend) else {
            let first = &unresolved[0];
            return SmtReport {
                outcome: SmtOutcome::Unknown {
                    phase: first.phase.clone(),
                    invariant: first.invariant_name.clone(),
                    reason: "no external SMT solver (z3 or cvc5) found on PATH; install z3/cvc5 or fall back to VerifyConfig::fuzz(...)"
                        .to_string(),
                },
                obligations_checked,
                elapsed_ms: elapsed_ms(start),
            };
        };

        let declared_names: BTreeSet<String> = all_vars.iter().map(|v| v.name.clone()).collect();

        for ob in &unresolved {
            obligations_checked += 1;
            let script = match ob.kind {
                ObligationKind::Base => self.emit_base_query(&[&self.invariants[ob.inv_idx].cond]),
                ObligationKind::Step(t_idx) => self.emit_step_query(
                    &self.transitions[t_idx],
                    &[&self.invariants[ob.inv_idx].cond],
                ),
            };

            match run_external_solver(&program, &args, &script, deadline, &declared_names) {
                ExternalResult::Unsat => {}
                ExternalResult::Sat(values) => {
                    return SmtReport {
                        outcome: SmtOutcome::Counterexample {
                            phase: ob.phase.clone(),
                            invariant: ob.invariant_name.clone(),
                            values,
                            method,
                        },
                        obligations_checked,
                        elapsed_ms: elapsed_ms(start),
                    };
                }
                ExternalResult::Unknown(reason) => {
                    return SmtReport {
                        outcome: SmtOutcome::Unknown {
                            phase: ob.phase.clone(),
                            invariant: ob.invariant_name.clone(),
                            reason,
                        },
                        obligations_checked,
                        elapsed_ms: elapsed_ms(start),
                    };
                }
            }
        }

        SmtReport {
            outcome: SmtOutcome::Proved { method },
            obligations_checked,
            elapsed_ms: elapsed_ms(start),
        }
    }

    fn effective_vars(&self) -> Vec<VarDecl> {
        let mut out = self.vars.clone();
        let mut seen: BTreeSet<String> = out.iter().map(|v| v.name.clone()).collect();
        let mut referenced = BTreeSet::new();

        for init in &self.inits {
            collect_vars_bool(init, &mut referenced);
        }
        for inv in &self.invariants {
            collect_vars_bool(&inv.cond, &mut referenced);
        }
        for tr in &self.transitions {
            collect_vars_bool(&tr.guard, &mut referenced);
            for (k, v) in &tr.updates {
                referenced.insert(k.clone());
                collect_vars_int(v, &mut referenced);
            }
        }

        for name in referenced {
            if seen.insert(name.clone()) {
                out.push(VarDecl { name, bounds: None });
            }
        }
        out
    }

    fn is_nonlinear(&self) -> bool {
        self.inits.iter().any(has_nonlinear_bool)
            || self.invariants.iter().any(|i| has_nonlinear_bool(&i.cond))
            || self
                .transitions
                .iter()
                .any(|t| has_nonlinear_bool(&t.guard) || t.updates.values().any(has_nonlinear_int))
    }

    fn emit_base_query(&self, target_invs: &[&BoolExpr]) -> String {
        let all_vars = self.effective_vars();
        let logic = if self.is_nonlinear() {
            "QF_NIA"
        } else {
            "QF_LIA"
        };
        let mut s = String::new();
        let _ = writeln!(s, "(set-logic {logic})");
        for v in &all_vars {
            let _ = writeln!(s, "(declare-const {} Int)", v.name);
        }
        for v in &all_vars {
            if let Some((lo, hi)) = v.bounds {
                let _ = writeln!(
                    s,
                    "(assert (and (>= {} {}) (<= {} {})))",
                    v.name,
                    fmt_smt_int(lo),
                    v.name,
                    fmt_smt_int(hi)
                );
            }
        }
        for init in &self.inits {
            let _ = writeln!(s, "(assert {})", fmt_smt_bool(init, None));
        }
        if !target_invs.is_empty() {
            let conj = fmt_smt_conjunction(target_invs, None);
            let _ = writeln!(s, "(assert (not {conj}))");
        } else {
            let _ = writeln!(s, "(assert false)");
        }
        let _ = writeln!(s, "(check-sat)");
        let _ = writeln!(s, "(get-model)");
        s
    }

    fn emit_step_query(&self, tr: &Transition, target_invs: &[&BoolExpr]) -> String {
        let all_vars = self.effective_vars();
        let logic = if self.is_nonlinear() {
            "QF_NIA"
        } else {
            "QF_LIA"
        };
        let mut s = String::new();
        let _ = writeln!(s, "(set-logic {logic})");
        for v in &all_vars {
            let _ = writeln!(s, "(declare-const {} Int)", v.name);
        }
        let mut next_names = BTreeMap::new();
        for v in &all_vars {
            let next_name = format!("{}__next", v.name);
            let _ = writeln!(s, "(declare-const {next_name} Int)");
            next_names.insert(v.name.clone(), next_name);
        }
        for v in &all_vars {
            if let Some((lo, hi)) = v.bounds {
                let _ = writeln!(
                    s,
                    "(assert (and (>= {} {}) (<= {} {})))",
                    v.name,
                    fmt_smt_int(lo),
                    v.name,
                    fmt_smt_int(hi)
                );
            }
        }
        for inv in &self.invariants {
            let _ = writeln!(s, "(assert {})", fmt_smt_bool(&inv.cond, None));
        }
        let _ = writeln!(s, "(assert {})", fmt_smt_bool(&tr.guard, None));
        for v in &all_vars {
            let next_name = &next_names[&v.name];
            if let Some(upd) = tr.updates.get(&v.name) {
                let _ = writeln!(
                    s,
                    "(assert (= {next_name} {}))",
                    fmt_smt_int_expr(upd, None)
                );
            } else {
                let _ = writeln!(s, "(assert (= {next_name} {}))", v.name);
            }
        }
        if !target_invs.is_empty() {
            let conj = fmt_smt_conjunction(target_invs, Some(&next_names));
            let _ = writeln!(s, "(assert (not {conj}))");
        } else {
            let _ = writeln!(s, "(assert false)");
        }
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
        config: &SmtConfig,
        obligations_checked: &mut usize,
    ) -> Option<SmtOutcome> {
        let mut ast_consts = BTreeSet::new();
        for init in &self.inits {
            collect_consts_bool(init, &mut ast_consts);
        }
        for inv in &self.invariants {
            collect_consts_bool(&inv.cond, &mut ast_consts);
        }
        for tr in &self.transitions {
            collect_consts_bool(&tr.guard, &mut ast_consts);
            for expr in tr.updates.values() {
                collect_consts_int(expr, &mut ast_consts);
            }
        }

        let per_var_candidates: Vec<Vec<i128>> = all_vars
            .iter()
            .map(|v| build_candidates(v.bounds, &ast_consts))
            .collect();

        let probes = generate_probes(
            all_vars,
            &per_var_candidates,
            config.heuristic_probes,
            config.rng_seed,
        );

        // Check base case concretely.
        *obligations_checked += self.invariants.len();
        for env in &probes {
            let init_holds = self
                .inits
                .iter()
                .all(|cond| eval_bool_concrete(cond, env) == Some(true));
            if !init_holds {
                continue;
            }
            for inv in &self.invariants {
                if eval_bool_concrete(&inv.cond, env) == Some(false) {
                    return Some(SmtOutcome::Counterexample {
                        phase: "base".to_string(),
                        invariant: inv.name.clone(),
                        values: env.clone(),
                        method: "heuristic-boundary",
                    });
                }
            }
        }

        // Check each transition step concretely.
        for tr in &self.transitions {
            *obligations_checked += self.invariants.len();
            for env in &probes {
                let inv_holds = self
                    .invariants
                    .iter()
                    .all(|inv| eval_bool_concrete(&inv.cond, env) == Some(true));
                if !inv_holds {
                    continue;
                }
                if eval_bool_concrete(&tr.guard, env) != Some(true) {
                    continue;
                }
                let Some(next_env) = eval_next_concrete(env, &tr.updates) else {
                    continue;
                };
                for inv in &self.invariants {
                    if eval_bool_concrete(&inv.cond, &next_env) == Some(false) {
                        return Some(SmtOutcome::Counterexample {
                            phase: format!("step:{}", tr.name),
                            invariant: inv.name.clone(),
                            values: env.clone(),
                            method: "heuristic-boundary",
                        });
                    }
                }
            }
        }

        None
    }

    // ========================================================================
    // Stage 2: Sound Pure-Rust Interval & Guard-Refinement Prover
    // ========================================================================

    fn stage2_interval_prove(
        &self,
        all_vars: &[VarDecl],
        obligations_checked: &mut usize,
    ) -> Vec<UnresolvedObligation> {
        let mut unresolved = Vec::new();
        let base_bounds = initial_interval_env(all_vars);

        // Base case
        let mut base_env = base_bounds.clone();
        refine_all(&self.inits, &mut base_env);
        let base_feasible = is_env_feasible(&base_env);
        for (inv_idx, inv) in self.invariants.iter().enumerate() {
            *obligations_checked += 1;
            if base_feasible && eval_bool_interval(&inv.cond, &base_env) != TriBool::True {
                unresolved.push(UnresolvedObligation {
                    kind: ObligationKind::Base,
                    inv_idx,
                    phase: "base".to_string(),
                    invariant_name: inv.name.clone(),
                });
            }
        }

        // Inductive steps
        let inv_conds: Vec<BoolExpr> = self.invariants.iter().map(|i| i.cond.clone()).collect();
        for (t_idx, tr) in self.transitions.iter().enumerate() {
            let mut step_env = base_bounds.clone();
            let mut assumptions = inv_conds.clone();
            assumptions.push(tr.guard.clone());
            refine_all(&assumptions, &mut step_env);

            let step_feasible = is_env_feasible(&step_env);
            let next_env = if step_feasible {
                let mut next = step_env.clone();
                for (name, expr) in &tr.updates {
                    let iv = eval_int_interval(expr, &step_env);
                    next.insert(name.clone(), iv);
                }
                next
            } else {
                step_env.clone()
            };

            for (inv_idx, inv) in self.invariants.iter().enumerate() {
                *obligations_checked += 1;
                if step_feasible && eval_bool_interval(&inv.cond, &next_env) != TriBool::True {
                    unresolved.push(UnresolvedObligation {
                        kind: ObligationKind::Step(t_idx),
                        inv_idx,
                        phase: format!("step:{}", tr.name),
                        invariant_name: inv.name.clone(),
                    });
                }
            }
        }

        unresolved
    }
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

// ============================================================================
// AST Traversal & SMT-LIB2 Formatting Helpers
// ============================================================================

fn collect_vars_int(expr: &IntExpr, out: &mut BTreeSet<String>) {
    match expr {
        IntExpr::Var(name) => {
            out.insert(name.clone());
        }
        IntExpr::Const(_) => {}
        IntExpr::Neg(a) => collect_vars_int(a, out),
        IntExpr::Add(a, b)
        | IntExpr::Sub(a, b)
        | IntExpr::Mul(a, b)
        | IntExpr::Min(a, b)
        | IntExpr::Max(a, b) => {
            collect_vars_int(a, out);
            collect_vars_int(b, out);
        }
        IntExpr::Ite(c, t, e) => {
            collect_vars_bool(c, out);
            collect_vars_int(t, out);
            collect_vars_int(e, out);
        }
    }
}

fn collect_vars_bool(expr: &BoolExpr, out: &mut BTreeSet<String>) {
    match expr {
        BoolExpr::Const(_) => {}
        BoolExpr::Not(a) => collect_vars_bool(a, out),
        BoolExpr::And(a, b) | BoolExpr::Or(a, b) | BoolExpr::Implies(a, b) => {
            collect_vars_bool(a, out);
            collect_vars_bool(b, out);
        }
        BoolExpr::Cmp(_, a, b) => {
            collect_vars_int(a, out);
            collect_vars_int(b, out);
        }
    }
}

fn collect_consts_int(expr: &IntExpr, out: &mut BTreeSet<i128>) {
    match expr {
        IntExpr::Var(_) => {}
        IntExpr::Const(c) => {
            out.insert(*c);
        }
        IntExpr::Neg(a) => collect_consts_int(a, out),
        IntExpr::Add(a, b)
        | IntExpr::Sub(a, b)
        | IntExpr::Mul(a, b)
        | IntExpr::Min(a, b)
        | IntExpr::Max(a, b) => {
            collect_consts_int(a, out);
            collect_consts_int(b, out);
        }
        IntExpr::Ite(c, t, e) => {
            collect_consts_bool(c, out);
            collect_consts_int(t, out);
            collect_consts_int(e, out);
        }
    }
}

fn collect_consts_bool(expr: &BoolExpr, out: &mut BTreeSet<i128>) {
    match expr {
        BoolExpr::Const(_) => {}
        BoolExpr::Not(a) => collect_consts_bool(a, out),
        BoolExpr::And(a, b) | BoolExpr::Or(a, b) | BoolExpr::Implies(a, b) => {
            collect_consts_bool(a, out);
            collect_consts_bool(b, out);
        }
        BoolExpr::Cmp(_, a, b) => {
            collect_consts_int(a, out);
            collect_consts_int(b, out);
        }
    }
}

fn is_const_int(expr: &IntExpr) -> bool {
    match expr {
        IntExpr::Const(_) => true,
        IntExpr::Neg(a) => is_const_int(a),
        IntExpr::Add(a, b)
        | IntExpr::Sub(a, b)
        | IntExpr::Mul(a, b)
        | IntExpr::Min(a, b)
        | IntExpr::Max(a, b) => is_const_int(a) && is_const_int(b),
        IntExpr::Var(_) | IntExpr::Ite(_, _, _) => false,
    }
}

fn has_nonlinear_int(expr: &IntExpr) -> bool {
    match expr {
        IntExpr::Var(_) | IntExpr::Const(_) => false,
        IntExpr::Neg(a) => has_nonlinear_int(a),
        IntExpr::Mul(a, b) => {
            (!is_const_int(a) && !is_const_int(b)) || has_nonlinear_int(a) || has_nonlinear_int(b)
        }
        IntExpr::Add(a, b) | IntExpr::Sub(a, b) | IntExpr::Min(a, b) | IntExpr::Max(a, b) => {
            has_nonlinear_int(a) || has_nonlinear_int(b)
        }
        IntExpr::Ite(c, t, e) => {
            has_nonlinear_bool(c) || has_nonlinear_int(t) || has_nonlinear_int(e)
        }
    }
}

fn has_nonlinear_bool(expr: &BoolExpr) -> bool {
    match expr {
        BoolExpr::Const(_) => false,
        BoolExpr::Not(a) => has_nonlinear_bool(a),
        BoolExpr::And(a, b) | BoolExpr::Or(a, b) | BoolExpr::Implies(a, b) => {
            has_nonlinear_bool(a) || has_nonlinear_bool(b)
        }
        BoolExpr::Cmp(_, a, b) => has_nonlinear_int(a) || has_nonlinear_int(b),
    }
}

fn fmt_smt_int(val: i128) -> String {
    if val < 0 {
        format!("(- {})", val.unsigned_abs())
    } else {
        val.to_string()
    }
}

fn fmt_smt_int_expr(expr: &IntExpr, rename: Option<&BTreeMap<String, String>>) -> String {
    match expr {
        IntExpr::Var(name) => rename
            .and_then(|m| m.get(name))
            .cloned()
            .unwrap_or_else(|| name.clone()),
        IntExpr::Const(c) => fmt_smt_int(*c),
        IntExpr::Neg(a) => format!("(- {})", fmt_smt_int_expr(a, rename)),
        IntExpr::Add(a, b) => format!(
            "(+ {} {})",
            fmt_smt_int_expr(a, rename),
            fmt_smt_int_expr(b, rename)
        ),
        IntExpr::Sub(a, b) => format!(
            "(- {} {})",
            fmt_smt_int_expr(a, rename),
            fmt_smt_int_expr(b, rename)
        ),
        IntExpr::Mul(a, b) => format!(
            "(* {} {})",
            fmt_smt_int_expr(a, rename),
            fmt_smt_int_expr(b, rename)
        ),
        IntExpr::Min(a, b) => {
            let fa = fmt_smt_int_expr(a, rename);
            let fb = fmt_smt_int_expr(b, rename);
            format!("(ite (<= {fa} {fb}) {fa} {fb})")
        }
        IntExpr::Max(a, b) => {
            let fa = fmt_smt_int_expr(a, rename);
            let fb = fmt_smt_int_expr(b, rename);
            format!("(ite (>= {fa} {fb}) {fa} {fb})")
        }
        IntExpr::Ite(c, t, e) => format!(
            "(ite {} {} {})",
            fmt_smt_bool(c, rename),
            fmt_smt_int_expr(t, rename),
            fmt_smt_int_expr(e, rename)
        ),
    }
}

fn fmt_smt_bool(expr: &BoolExpr, rename: Option<&BTreeMap<String, String>>) -> String {
    match expr {
        BoolExpr::Const(true) => "true".to_string(),
        BoolExpr::Const(false) => "false".to_string(),
        BoolExpr::Not(a) => format!("(not {})", fmt_smt_bool(a, rename)),
        BoolExpr::And(a, b) => format!(
            "(and {} {})",
            fmt_smt_bool(a, rename),
            fmt_smt_bool(b, rename)
        ),
        BoolExpr::Or(a, b) => format!(
            "(or {} {})",
            fmt_smt_bool(a, rename),
            fmt_smt_bool(b, rename)
        ),
        BoolExpr::Implies(a, b) => format!(
            "(=> {} {})",
            fmt_smt_bool(a, rename),
            fmt_smt_bool(b, rename)
        ),
        BoolExpr::Cmp(op, a, b) => {
            let fa = fmt_smt_int_expr(a, rename);
            let fb = fmt_smt_int_expr(b, rename);
            match op {
                CmpOp::Eq => format!("(= {fa} {fb})"),
                CmpOp::Ne => format!("(not (= {fa} {fb}))"),
                CmpOp::Lt => format!("(< {fa} {fb})"),
                CmpOp::Le => format!("(<= {fa} {fb})"),
                CmpOp::Gt => format!("(> {fa} {fb})"),
                CmpOp::Ge => format!("(>= {fa} {fb})"),
            }
        }
    }
}

fn fmt_smt_conjunction(exprs: &[&BoolExpr], rename: Option<&BTreeMap<String, String>>) -> String {
    match exprs.len() {
        0 => "true".to_string(),
        1 => fmt_smt_bool(exprs[0], rename),
        _ => {
            let mut s = String::from("(and");
            for e in exprs {
                let _ = write!(s, " {}", fmt_smt_bool(e, rename));
            }
            s.push(')');
            s
        }
    }
}

// ============================================================================
// Stage 1: Concrete Evaluation & Deterministic Boundary Probing
// ============================================================================

fn build_candidates(bounds: Option<(i128, i128)>, ast_consts: &BTreeSet<i128>) -> Vec<i128> {
    let mut vals = BTreeSet::new();
    for base in [-1_i128, 0, 1] {
        vals.insert(base);
    }
    if let Some((lo, hi)) = bounds {
        vals.insert(lo);
        vals.insert(lo.saturating_add(1));
        vals.insert(lo.saturating_add(2));
        vals.insert(hi);
        vals.insert(hi.saturating_sub(1));
        vals.insert(hi.saturating_sub(2));
        let mid = lo + (hi - lo) / 2;
        vals.insert(mid);
    }
    for &c in ast_consts {
        vals.insert(c.saturating_sub(2));
        vals.insert(c.saturating_sub(1));
        vals.insert(c);
        vals.insert(c.saturating_add(1));
        vals.insert(c.saturating_add(2));
    }
    if let Some((lo, hi)) = bounds {
        vals.retain(|&v| v >= lo && v <= hi);
        vals.insert(lo);
        vals.insert(hi);
    }
    vals.into_iter().collect()
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_range_i128(&mut self, lo: i128, hi: i128) -> i128 {
        if lo >= hi {
            return lo;
        }
        let span = hi.abs_diff(lo);
        let r_hi = u128::from(self.next_u64());
        let r_lo = u128::from(self.next_u64());
        let r = (r_hi << 64) | r_lo;
        let offset = if span == u128::MAX { r } else { r % (span + 1) };
        lo.wrapping_add(offset as i128)
    }
}

fn generate_probes(
    all_vars: &[VarDecl],
    per_var: &[Vec<i128>],
    heuristic_probes: usize,
    rng_seed: u64,
) -> Vec<BTreeMap<String, i128>> {
    if all_vars.is_empty() {
        return vec![BTreeMap::new()];
    }

    let mut out = Vec::new();
    let max_cartesian = heuristic_probes.clamp(256, 1024);

    // Compute product size with saturation.
    let mut product: usize = 1;
    for cands in per_var {
        product = product.saturating_mul(cands.len().max(1));
    }

    if product <= max_cartesian {
        let mut cur = BTreeMap::new();
        cartesian_rec(all_vars, per_var, 0, &mut cur, &mut out);
    } else {
        // Per-variable boundary sweep around the first candidate of every other variable.
        let mut base = BTreeMap::new();
        for (v, cands) in all_vars.iter().zip(per_var.iter()) {
            base.insert(v.name.clone(), cands[0]);
        }
        out.push(base.clone());
        for (v, cands) in all_vars.iter().zip(per_var.iter()) {
            for &val in cands {
                let mut env = base.clone();
                env.insert(v.name.clone(), val);
                out.push(env);
            }
        }
    }

    // Deterministic SplitMix64 random probes (mix of candidate pool and uniform range).
    let mut rng = SplitMix64::new(rng_seed);
    for step in 0..heuristic_probes {
        let mut env = BTreeMap::new();
        for (v, cands) in all_vars.iter().zip(per_var.iter()) {
            let val = if step % 2 == 0 && !cands.is_empty() {
                let idx = (rng.next_u64() as usize) % cands.len();
                cands[idx]
            } else if let Some((lo, hi)) = v.bounds {
                rng.next_range_i128(lo, hi)
            } else {
                rng.next_range_i128(-1_000, 1_000)
            };
            env.insert(v.name.clone(), val);
        }
        out.push(env);
    }

    out
}

fn cartesian_rec(
    vars: &[VarDecl],
    per_var: &[Vec<i128>],
    idx: usize,
    cur: &mut BTreeMap<String, i128>,
    out: &mut Vec<BTreeMap<String, i128>>,
) {
    if idx == vars.len() {
        out.push(cur.clone());
        return;
    }
    for &val in &per_var[idx] {
        cur.insert(vars[idx].name.clone(), val);
        cartesian_rec(vars, per_var, idx + 1, cur, out);
    }
}

fn eval_int_concrete(expr: &IntExpr, env: &BTreeMap<String, i128>) -> Option<i128> {
    match expr {
        IntExpr::Var(name) => env.get(name).copied(),
        IntExpr::Const(c) => Some(*c),
        IntExpr::Neg(a) => eval_int_concrete(a, env)?.checked_neg(),
        IntExpr::Add(a, b) => eval_int_concrete(a, env)?.checked_add(eval_int_concrete(b, env)?),
        IntExpr::Sub(a, b) => eval_int_concrete(a, env)?.checked_sub(eval_int_concrete(b, env)?),
        IntExpr::Mul(a, b) => eval_int_concrete(a, env)?.checked_mul(eval_int_concrete(b, env)?),
        IntExpr::Min(a, b) => Some(eval_int_concrete(a, env)?.min(eval_int_concrete(b, env)?)),
        IntExpr::Max(a, b) => Some(eval_int_concrete(a, env)?.max(eval_int_concrete(b, env)?)),
        IntExpr::Ite(c, t, e) => {
            if eval_bool_concrete(c, env)? {
                eval_int_concrete(t, env)
            } else {
                eval_int_concrete(e, env)
            }
        }
    }
}

fn eval_bool_concrete(expr: &BoolExpr, env: &BTreeMap<String, i128>) -> Option<bool> {
    match expr {
        BoolExpr::Const(b) => Some(*b),
        BoolExpr::Not(a) => Some(!eval_bool_concrete(a, env)?),
        BoolExpr::And(a, b) => Some(eval_bool_concrete(a, env)? && eval_bool_concrete(b, env)?),
        BoolExpr::Or(a, b) => Some(eval_bool_concrete(a, env)? || eval_bool_concrete(b, env)?),
        BoolExpr::Implies(a, b) => {
            Some(!eval_bool_concrete(a, env)? || eval_bool_concrete(b, env)?)
        }
        BoolExpr::Cmp(op, a, b) => {
            let va = eval_int_concrete(a, env)?;
            let vb = eval_int_concrete(b, env)?;
            Some(match op {
                CmpOp::Eq => va == vb,
                CmpOp::Ne => va != vb,
                CmpOp::Lt => va < vb,
                CmpOp::Le => va <= vb,
                CmpOp::Gt => va > vb,
                CmpOp::Ge => va >= vb,
            })
        }
    }
}

fn eval_next_concrete(
    env: &BTreeMap<String, i128>,
    updates: &BTreeMap<String, IntExpr>,
) -> Option<BTreeMap<String, i128>> {
    let mut next = env.clone();
    for (k, expr) in updates {
        let val = eval_int_concrete(expr, env)?;
        next.insert(k.clone(), val);
    }
    Some(next)
}

// ============================================================================
// Stage 2: Sound Interval Arithmetic & Guard Refinement
// ============================================================================

/// Sound integer interval `[lo, hi]` where `None` denotes `-∞` / `+∞`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Interval {
    lo: Option<i128>,
    hi: Option<i128>,
}

impl Interval {
    const TOP: Self = Self { lo: None, hi: None };
    const EMPTY: Self = Self {
        lo: Some(1),
        hi: Some(0),
    };

    fn point(c: i128) -> Self {
        Self {
            lo: Some(c),
            hi: Some(c),
        }
    }

    fn is_empty(self) -> bool {
        matches!((self.lo, self.hi), (Some(l), Some(h)) if l > h)
    }

    fn intersect(self, other: Self) -> Self {
        let lo = match (self.lo, other.lo) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        let hi = match (self.hi, other.hi) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        Self { lo, hi }
    }

    fn join(self, other: Self) -> Self {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let lo = match (self.lo, other.lo) {
            (Some(a), Some(b)) => Some(a.min(b)),
            _ => None,
        };
        let hi = match (self.hi, other.hi) {
            (Some(a), Some(b)) => Some(a.max(b)),
            _ => None,
        };
        Self { lo, hi }
    }

    fn neg(self) -> Self {
        if self.is_empty() {
            return Self::EMPTY;
        }
        Self {
            lo: self.hi.and_then(i128::checked_neg),
            hi: self.lo.and_then(i128::checked_neg),
        }
    }

    fn add(self, other: Self) -> Self {
        if self.is_empty() || other.is_empty() {
            return Self::EMPTY;
        }
        let lo = match (self.lo, other.lo) {
            (Some(a), Some(b)) => a.checked_add(b),
            _ => None,
        };
        let hi = match (self.hi, other.hi) {
            (Some(a), Some(b)) => a.checked_add(b),
            _ => None,
        };
        Self { lo, hi }
    }

    fn sub(self, other: Self) -> Self {
        self.add(other.neg())
    }

    fn mul(self, other: Self) -> Self {
        if self.is_empty() || other.is_empty() {
            return Self::EMPTY;
        }
        if self == Self::point(0) || other == Self::point(0) {
            return Self::point(0);
        }
        if let (Some(a1), Some(a2), Some(b1), Some(b2)) = (self.lo, self.hi, other.lo, other.hi) {
            let Some(p1) = a1.checked_mul(b1) else {
                return Self::TOP;
            };
            let Some(p2) = a1.checked_mul(b2) else {
                return Self::TOP;
            };
            let Some(p3) = a2.checked_mul(b1) else {
                return Self::TOP;
            };
            let Some(p4) = a2.checked_mul(b2) else {
                return Self::TOP;
            };
            return Self {
                lo: Some(p1.min(p2).min(p3).min(p4)),
                hi: Some(p1.max(p2).max(p3).max(p4)),
            };
        }
        // Handle constant * unbounded interval soundly.
        if let (Some(c), Some(c2)) = (self.lo, self.hi)
            && c == c2
        {
            return scale_interval(other, c);
        }
        if let (Some(c), Some(c2)) = (other.lo, other.hi)
            && c == c2
        {
            return scale_interval(self, c);
        }
        Self::TOP
    }

    fn min(self, other: Self) -> Self {
        if self.is_empty() || other.is_empty() {
            return Self::EMPTY;
        }
        let lo = match (self.lo, other.lo) {
            (Some(a), Some(b)) => Some(a.min(b)),
            _ => None,
        };
        let hi = match (self.hi, other.hi) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        Self { lo, hi }
    }

    fn max(self, other: Self) -> Self {
        if self.is_empty() || other.is_empty() {
            return Self::EMPTY;
        }
        let lo = match (self.lo, other.lo) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        let hi = match (self.hi, other.hi) {
            (Some(a), Some(b)) => Some(a.max(b)),
            _ => None,
        };
        Self { lo, hi }
    }
}

fn scale_interval(iv: Interval, c: i128) -> Interval {
    if c == 0 {
        return Interval::point(0);
    }
    if c > 0 {
        Interval {
            lo: iv.lo.and_then(|v| v.checked_mul(c)),
            hi: iv.hi.and_then(|v| v.checked_mul(c)),
        }
    } else {
        Interval {
            lo: iv.hi.and_then(|v| v.checked_mul(c)),
            hi: iv.lo.and_then(|v| v.checked_mul(c)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TriBool {
    True,
    False,
    Unknown,
}

impl TriBool {
    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }
}

type IntervalEnv = BTreeMap<String, Interval>;

fn initial_interval_env(vars: &[VarDecl]) -> IntervalEnv {
    let mut env = IntervalEnv::new();
    for v in vars {
        let iv = match v.bounds {
            Some((lo, hi)) => Interval {
                lo: Some(lo),
                hi: Some(hi),
            },
            None => Interval::TOP,
        };
        env.insert(v.name.clone(), iv);
    }
    env
}

fn is_env_feasible(env: &IntervalEnv) -> bool {
    !env.values().any(|iv| iv.is_empty())
}

fn mark_infeasible(env: &mut IntervalEnv) {
    if let Some((_, iv)) = env.iter_mut().next() {
        *iv = Interval::EMPTY;
    } else {
        env.insert("__infeasible__".to_string(), Interval::EMPTY);
    }
}

fn refine_all(conds: &[BoolExpr], env: &mut IntervalEnv) {
    for _ in 0..4 {
        let before = env.clone();
        for cond in conds {
            refine_bool(cond, env);
            if !is_env_feasible(env) {
                return;
            }
        }
        if *env == before {
            break;
        }
    }
}

fn refine_bool(cond: &BoolExpr, env: &mut IntervalEnv) {
    match cond {
        BoolExpr::Const(true) => {}
        BoolExpr::Const(false) => mark_infeasible(env),
        BoolExpr::And(a, b) => {
            refine_bool(a, env);
            refine_bool(b, env);
        }
        BoolExpr::Not(inner) => match inner.as_ref() {
            BoolExpr::Const(true) => mark_infeasible(env),
            BoolExpr::Const(false) => {}
            BoolExpr::Not(a) => refine_bool(a, env),
            BoolExpr::Or(a, b) => {
                refine_bool(&BoolExpr::Not(a.clone()), env);
                refine_bool(&BoolExpr::Not(b.clone()), env);
            }
            BoolExpr::Cmp(op, a, b) => {
                refine_cmp(op.negate(), a, b, env);
            }
            BoolExpr::And(_, _) | BoolExpr::Implies(_, _) => {}
        },
        BoolExpr::Cmp(op, a, b) => {
            refine_cmp(*op, a, b, env);
        }
        BoolExpr::Or(_, _) | BoolExpr::Implies(_, _) => {}
    }
}

fn refine_cmp(op: CmpOp, a: &IntExpr, b: &IntExpr, env: &mut IntervalEnv) {
    if let IntExpr::Var(name) = a {
        let rhs = eval_int_interval(b, env);
        refine_var_against_interval(name, op, rhs, env);
    }
    if let IntExpr::Var(name) = b {
        let lhs = eval_int_interval(a, env);
        refine_var_against_interval(name, op.flip(), lhs, env);
    }
}

fn refine_var_against_interval(name: &str, op: CmpOp, rhs: Interval, env: &mut IntervalEnv) {
    let cur = env.get(name).copied().unwrap_or(Interval::TOP);
    let updated = match op {
        CmpOp::Eq => cur.intersect(rhs),
        CmpOp::Le => cur.intersect(Interval {
            lo: None,
            hi: rhs.hi,
        }),
        CmpOp::Lt => cur.intersect(Interval {
            lo: None,
            hi: rhs.hi.and_then(|h| h.checked_sub(1)),
        }),
        CmpOp::Ge => cur.intersect(Interval {
            lo: rhs.lo,
            hi: None,
        }),
        CmpOp::Gt => cur.intersect(Interval {
            lo: rhs.lo.and_then(|l| l.checked_add(1)),
            hi: None,
        }),
        CmpOp::Ne => {
            if let (Some(c1), Some(c2)) = (rhs.lo, rhs.hi)
                && c1 == c2
            {
                let mut next = cur;
                if next.lo == Some(c1) {
                    next.lo = c1.checked_add(1);
                }
                if next.hi == Some(c1) {
                    next.hi = c1.checked_sub(1);
                }
                next
            } else {
                cur
            }
        }
    };
    env.insert(name.to_string(), updated);
}

fn eval_int_interval(expr: &IntExpr, env: &IntervalEnv) -> Interval {
    match expr {
        IntExpr::Var(name) => env.get(name).copied().unwrap_or(Interval::TOP),
        IntExpr::Const(c) => Interval::point(*c),
        IntExpr::Neg(a) => eval_int_interval(a, env).neg(),
        IntExpr::Add(a, b) => eval_int_interval(a, env).add(eval_int_interval(b, env)),
        IntExpr::Sub(a, b) => eval_int_interval(a, env).sub(eval_int_interval(b, env)),
        IntExpr::Mul(a, b) => eval_int_interval(a, env).mul(eval_int_interval(b, env)),
        IntExpr::Min(a, b) => eval_int_interval(a, env).min(eval_int_interval(b, env)),
        IntExpr::Max(a, b) => eval_int_interval(a, env).max(eval_int_interval(b, env)),
        IntExpr::Ite(c, t, e) => match eval_bool_interval(c, env) {
            TriBool::True => eval_int_interval(t, env),
            TriBool::False => eval_int_interval(e, env),
            TriBool::Unknown => {
                let mut then_env = env.clone();
                refine_bool(c, &mut then_env);
                let then_iv = if is_env_feasible(&then_env) {
                    eval_int_interval(t, &then_env)
                } else {
                    Interval::EMPTY
                };

                let mut else_env = env.clone();
                refine_bool(&BoolExpr::Not(c.clone()), &mut else_env);
                let else_iv = if is_env_feasible(&else_env) {
                    eval_int_interval(e, &else_env)
                } else {
                    Interval::EMPTY
                };

                then_iv.join(else_iv)
            }
        },
    }
}

fn eval_bool_interval(expr: &BoolExpr, env: &IntervalEnv) -> TriBool {
    if !is_env_feasible(env) {
        return TriBool::True;
    }
    match expr {
        BoolExpr::Const(true) => TriBool::True,
        BoolExpr::Const(false) => TriBool::False,
        BoolExpr::Not(a) => eval_bool_interval(a, env).not(),
        BoolExpr::And(a, b) => eval_bool_interval(a, env).and(eval_bool_interval(b, env)),
        BoolExpr::Or(a, b) => eval_bool_interval(a, env).or(eval_bool_interval(b, env)),
        BoolExpr::Implies(a, b) => {
            let direct = eval_bool_interval(a, env)
                .not()
                .or(eval_bool_interval(b, env));
            if direct != TriBool::Unknown {
                return direct;
            }
            let mut refined = env.clone();
            refine_bool(a, &mut refined);
            if !is_env_feasible(&refined) || eval_bool_interval(b, &refined) == TriBool::True {
                TriBool::True
            } else {
                TriBool::Unknown
            }
        }
        BoolExpr::Cmp(op, a, b) => {
            let ia = eval_int_interval(a, env);
            let ib = eval_int_interval(b, env);
            eval_cmp_interval(*op, ia, ib)
        }
    }
}

fn eval_cmp_interval(op: CmpOp, a: Interval, b: Interval) -> TriBool {
    match op {
        CmpOp::Lt => {
            if let (Some(ah), Some(bl)) = (a.hi, b.lo)
                && ah < bl
            {
                return TriBool::True;
            }
            if let (Some(al), Some(bh)) = (a.lo, b.hi)
                && al >= bh
            {
                return TriBool::False;
            }
            TriBool::Unknown
        }
        CmpOp::Le => {
            if let (Some(ah), Some(bl)) = (a.hi, b.lo)
                && ah <= bl
            {
                return TriBool::True;
            }
            if let (Some(al), Some(bh)) = (a.lo, b.hi)
                && al > bh
            {
                return TriBool::False;
            }
            TriBool::Unknown
        }
        CmpOp::Gt => eval_cmp_interval(CmpOp::Lt, b, a),
        CmpOp::Ge => eval_cmp_interval(CmpOp::Le, b, a),
        CmpOp::Eq => {
            if let (Some(al), Some(ah), Some(bl), Some(bh)) = (a.lo, a.hi, b.lo, b.hi)
                && al == ah
                && bl == bh
                && al == bl
            {
                return TriBool::True;
            }
            if let (Some(ah), Some(bl)) = (a.hi, b.lo)
                && ah < bl
            {
                return TriBool::False;
            }
            if let (Some(bh), Some(al)) = (b.hi, a.lo)
                && bh < al
            {
                return TriBool::False;
            }
            TriBool::Unknown
        }
        CmpOp::Ne => eval_cmp_interval(CmpOp::Eq, a, b).not(),
    }
}

// ============================================================================
// Stage 3: External SMT-LIB2 Subprocess Execution & Model Parsing
// ============================================================================

fn resolve_solver(backend: &SmtBackend) -> Option<(String, Vec<String>, &'static str)> {
    match backend {
        SmtBackend::HeuristicOnly => None,
        SmtBackend::Z3 => Some((
            "z3".to_string(),
            vec!["-in".to_string(), "-smt2".to_string()],
            "z3",
        )),
        SmtBackend::Cvc5 => Some((
            "cvc5".to_string(),
            vec![
                "--lang".to_string(),
                "smt2".to_string(),
                "--produce-models".to_string(),
            ],
            "cvc5",
        )),
        SmtBackend::Custom { program, args } => Some((program.clone(), args.clone(), "custom")),
        SmtBackend::Auto => {
            if find_on_path("z3").is_some() {
                Some((
                    "z3".to_string(),
                    vec!["-in".to_string(), "-smt2".to_string()],
                    "z3",
                ))
            } else if find_on_path("cvc5").is_some() {
                Some((
                    "cvc5".to_string(),
                    vec![
                        "--lang".to_string(),
                        "smt2".to_string(),
                        "--produce-models".to_string(),
                    ],
                    "cvc5",
                ))
            } else {
                None
            }
        }
    }
}

fn find_on_path(program: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{program}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

enum ExternalResult {
    Unsat,
    Sat(BTreeMap<String, i128>),
    Unknown(String),
}

fn run_external_solver(
    program: &str,
    args: &[String],
    script: &str,
    deadline: Instant,
    declared_vars: &BTreeSet<String>,
) -> ExternalResult {
    if Instant::now() >= deadline {
        return ExternalResult::Unknown("timed out before launching external solver".to_string());
    }

    let mut child = match Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return ExternalResult::Unknown(format!("failed to spawn solver '{program}': {e}"));
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(script.as_bytes());
        let _ = stdin.flush();
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = thread::spawn(move || {
        let mut buf = String::new();
        if let Some(mut out) = stdout_pipe {
            let _ = out.read_to_string(&mut buf);
        }
        buf
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = String::new();
        if let Some(mut err) = stderr_pipe {
            let _ = err.read_to_string(&mut buf);
        }
        buf
    });

    let timed_out = loop {
        match child.try_wait() {
            Ok(Some(_status)) => break false,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break true;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };

    if timed_out {
        return ExternalResult::Unknown(format!(
            "timed out waiting for external solver '{program}'"
        ));
    }

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();

    parse_solver_output(&stdout, &stderr, declared_vars)
}

fn parse_solver_output(
    stdout: &str,
    stderr: &str,
    declared_vars: &BTreeSet<String>,
) -> ExternalResult {
    let mut lines = stdout.lines().peekable();
    let mut status_token = None;
    let mut rest = String::new();

    for line in lines.by_ref() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            continue;
        }
        if status_token.is_none() {
            // Take the first whitespace-delimited word if there is trailing content.
            let mut parts = trimmed.splitn(2, char::is_whitespace);
            status_token = parts.next().map(str::to_string);
            if let Some(rem) = parts.next() {
                rest.push_str(rem);
                rest.push('\n');
            }
        } else {
            rest.push_str(line);
            rest.push('\n');
        }
    }

    match status_token.as_deref() {
        Some("unsat") => ExternalResult::Unsat,
        Some("sat") => {
            let model = parse_smtlib2_model(&rest, declared_vars);
            ExternalResult::Sat(model)
        }
        Some("unknown") => ExternalResult::Unknown("solver returned unknown".to_string()),
        Some(other) => {
            let detail = if stderr.trim().is_empty() {
                format!("unexpected solver output: {other}")
            } else {
                format!(
                    "unexpected solver output: {other} (stderr: {})",
                    stderr.trim()
                )
            };
            ExternalResult::Unknown(detail)
        }
        None => {
            let detail = if stderr.trim().is_empty() {
                "solver produced empty output".to_string()
            } else {
                format!("solver failed: {}", stderr.trim())
            };
            ExternalResult::Unknown(detail)
        }
    }
}

/// Parse `(define-fun <name> () Int <value>)` entries from SMT-LIB2 `(get-model)` output.
fn parse_smtlib2_model(text: &str, declared_vars: &BTreeSet<String>) -> BTreeMap<String, i128> {
    let tokens = tokenize_sexp(text);
    let mut values = BTreeMap::new();
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i] == "define-fun" && i + 5 < tokens.len() {
            let name = &tokens[i + 1];
            // Expect: define-fun <name> ( ) Int <val-expr>
            if tokens[i + 2] == "(" && tokens[i + 3] == ")" && tokens[i + 4] == "Int" {
                if let Some((val, consumed)) = parse_int_tokens(&tokens[i + 5..]) {
                    if declared_vars.contains(name) {
                        values.insert(name.clone(), val);
                    }
                    i += 5 + consumed;
                    continue;
                }
            }
        }
        i += 1;
    }
    values
}

fn tokenize_sexp(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_comment = false;

    for ch in text.chars() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
            }
            continue;
        }
        match ch {
            ';' => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
                in_comment = true;
            }
            '(' | ')' => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
                tokens.push(ch.to_string());
            }
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn parse_int_tokens(tokens: &[String]) -> Option<(i128, usize)> {
    if tokens.is_empty() {
        return None;
    }
    // Plain integer literal (positive or `-5`).
    if let Ok(v) = tokens[0].parse::<i128>() {
        return Some((v, 1));
    }
    // Parenthesized negative integer: `( - 5 )` or `( -5 )`.
    if tokens[0] == "(" {
        if tokens.len() >= 4
            && tokens[1] == "-"
            && tokens[3] == ")"
            && let Ok(v) = tokens[2].parse::<u128>()
        {
            let neg = if v == (i128::MAX as u128) + 1 {
                i128::MIN
            } else {
                -(v as i128)
            };
            return Some((neg, 4));
        }
        if tokens.len() >= 3
            && tokens[2] == ")"
            && let Ok(v) = tokens[1].parse::<i128>()
        {
            return Some((v, 3));
        }
    }
    None
}

fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}
