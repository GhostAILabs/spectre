//! Inductive proof IR ([`SmtProof`]), its configuration, and the solve pipeline.
//!
//! - `pipeline`: validation and the staged `run_pipeline` orchestration.
//! - `init_sat`: init-constraint satisfiability (vacuity) check.
//! - `stages`: Stage 1 concrete refuter and Stage 2 interval prover.
//! - `emit`: SMT-LIB2 query emission.
//! - `report`: [`SmtOutcome`] / [`SmtReport`] and formatters.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::backend::SmtBackend;
use super::expr::{
    BoolExpr, CmpOp, IntExpr, SymBool, SymInt, has_nonlinear_bool, has_nonlinear_int,
};

mod emit;
mod init_sat;
mod pipeline;
mod report;
mod stages;

pub use report::{SmtOutcome, SmtPhase, SmtReport};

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
/// use std::time::Duration;
///
/// use spectre::smt::SmtConfig;
///
/// let config = SmtConfig::default().with_timeout(Duration::from_secs(1)).with_rng_seed(7);
/// assert_eq!(
///     (config.timeout, config.heuristic_probes, config.rng_seed),
///     (Duration::from_secs(1), 256, 7)
/// );
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtConfig {
    /// Overall wall-clock timeout for verification (default: 5 seconds).
    pub timeout: Duration,
    /// Number of deterministic random probes used in Stage 1 (default: `256`).
    pub heuristic_probes: usize,
    /// Seed for the deterministic SplitMix64 PRNG in Stage 1 (default: `0x5EED_5A17`).
    pub rng_seed: u64,
}

impl SmtConfig {
    /// Set the overall wall-clock timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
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
            timeout: Duration::from_secs(5),
            heuristic_probes: 256,
            rng_seed: 0x5EED_5A17,
        }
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
}

enum InitSatResult {
    Satisfiable,
    Vacuous(String),
    Unknown(String),
}

enum Stage1Result {
    NoCounterexample,
    Counterexample(SmtOutcome),
    TimedOut { phase: SmtPhase, invariant: String },
}

enum Stage2Result {
    Done(Vec<UnresolvedObligation>),
    TimedOut { phase: SmtPhase, invariant: String },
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
    phase: SmtPhase,
    invariant_name: String,
}

fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}
