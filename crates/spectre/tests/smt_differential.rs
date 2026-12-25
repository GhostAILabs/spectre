#![cfg(feature = "smt")]

use std::collections::BTreeMap;
use std::process::Command;

use spectre::__private::{RawSmtProof as SmtProof, SymBool, SymInt};
use spectre::smt::backend::{BuiltIn, Cvc5, Z3};
use spectre::smt::{SmtConfig, SmtOutcome};

// ============================================================================
// Deterministic SplitMix64 PRNG & Mirror Expression AST for Ground-Truth Eval
// ============================================================================

struct Rng(u64);

impl Rng {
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

    fn range(&mut self, lo: i128, hi: i128) -> i128 {
        let span = (hi - lo + 1) as u64;
        lo + (self.next_u64() % span) as i128
    }

    fn usize(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }
}

#[derive(Clone, Debug)]
enum AInt {
    X,
    Y,
    Const(i128),
    Neg(Box<AInt>),
    Add(Box<AInt>, Box<AInt>),
    Sub(Box<AInt>, Box<AInt>),
    Mul(Box<AInt>, Box<AInt>),
    Min(Box<AInt>, Box<AInt>),
    Max(Box<AInt>, Box<AInt>),
    Ite(Box<ABool>, Box<AInt>, Box<AInt>),
}

#[derive(Clone, Copy, Debug)]
enum ACmp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug)]
enum ABool {
    Const(bool),
    Not(Box<ABool>),
    And(Box<ABool>, Box<ABool>),
    Or(Box<ABool>, Box<ABool>),
    Implies(Box<ABool>, Box<ABool>),
    Cmp(ACmp, Box<AInt>, Box<AInt>),
}

impl AInt {
    fn eval(&self, x: i128, y: i128) -> i128 {
        match self {
            Self::X => x,
            Self::Y => y,
            Self::Const(c) => *c,
            Self::Neg(a) => -a.eval(x, y),
            Self::Add(a, b) => a.eval(x, y) + b.eval(x, y),
            Self::Sub(a, b) => a.eval(x, y) - b.eval(x, y),
            Self::Mul(a, b) => a.eval(x, y) * b.eval(x, y),
            Self::Min(a, b) => a.eval(x, y).min(b.eval(x, y)),
            Self::Max(a, b) => a.eval(x, y).max(b.eval(x, y)),
            Self::Ite(c, t, e) => {
                if c.eval(x, y) {
                    t.eval(x, y)
                } else {
                    e.eval(x, y)
                }
            }
        }
    }

    fn to_sym(&self, x: &SymInt, y: &SymInt) -> SymInt {
        match self {
            Self::X => x.clone(),
            Self::Y => y.clone(),
            Self::Const(c) => SymInt::constant(*c),
            Self::Neg(a) => -a.to_sym(x, y),
            Self::Add(a, b) => a.to_sym(x, y) + b.to_sym(x, y),
            Self::Sub(a, b) => a.to_sym(x, y) - b.to_sym(x, y),
            Self::Mul(a, b) => a.to_sym(x, y) * b.to_sym(x, y),
            Self::Min(a, b) => SymInt::min(a.to_sym(x, y), b.to_sym(x, y)),
            Self::Max(a, b) => SymInt::max(a.to_sym(x, y), b.to_sym(x, y)),
            Self::Ite(c, t, e) => SymInt::ite(c.to_sym(x, y), t.to_sym(x, y), e.to_sym(x, y)),
        }
    }
}

impl ABool {
    fn eval(&self, x: i128, y: i128) -> bool {
        match self {
            Self::Const(b) => *b,
            Self::Not(a) => !a.eval(x, y),
            Self::And(a, b) => a.eval(x, y) && b.eval(x, y),
            Self::Or(a, b) => a.eval(x, y) || b.eval(x, y),
            Self::Implies(a, b) => !a.eval(x, y) || b.eval(x, y),
            Self::Cmp(op, a, b) => {
                let va = a.eval(x, y);
                let vb = b.eval(x, y);
                match op {
                    ACmp::Eq => va == vb,
                    ACmp::Ne => va != vb,
                    ACmp::Lt => va < vb,
                    ACmp::Le => va <= vb,
                    ACmp::Gt => va > vb,
                    ACmp::Ge => va >= vb,
                }
            }
        }
    }

    fn to_sym(&self, x: &SymInt, y: &SymInt) -> SymBool {
        match self {
            Self::Const(b) => SymBool::constant(*b),
            Self::Not(a) => a.to_sym(x, y).not(),
            Self::And(a, b) => a.to_sym(x, y).and(b.to_sym(x, y)),
            Self::Or(a, b) => a.to_sym(x, y).or(b.to_sym(x, y)),
            Self::Implies(a, b) => a.to_sym(x, y).implies(b.to_sym(x, y)),
            Self::Cmp(op, a, b) => {
                let sa = a.to_sym(x, y);
                let sb = b.to_sym(x, y);
                match op {
                    ACmp::Eq => sa.eq(sb),
                    ACmp::Ne => sa.ne(sb),
                    ACmp::Lt => sa.lt(sb),
                    ACmp::Le => sa.le(sb),
                    ACmp::Gt => sa.gt(sb),
                    ACmp::Ge => sa.ge(sb),
                }
            }
        }
    }
}

fn gen_int(rng: &mut Rng, depth: usize) -> AInt {
    if depth == 0 {
        return match rng.usize(3) {
            0 => AInt::X,
            1 => AInt::Y,
            _ => AInt::Const(rng.range(-3, 3)),
        };
    }
    match rng.usize(11) {
        0 => AInt::X,
        1 => AInt::Y,
        2 => AInt::Const(rng.range(-4, 4)),
        3 => AInt::Neg(Box::new(gen_int(rng, depth - 1))),
        4 => AInt::Add(
            Box::new(gen_int(rng, depth - 1)),
            Box::new(gen_int(rng, depth - 1)),
        ),
        5 => AInt::Sub(
            Box::new(gen_int(rng, depth - 1)),
            Box::new(gen_int(rng, depth - 1)),
        ),
        6 => {
            // Mix linear constant-expression multiplication like (2 + 1) * x and nonlinear Mul.
            let lhs = if rng.usize(2) == 0 {
                AInt::Add(
                    Box::new(AInt::Const(rng.range(-2, 2))),
                    Box::new(AInt::Const(rng.range(-2, 2))),
                )
            } else {
                gen_int(rng, depth - 1)
            };
            AInt::Mul(Box::new(lhs), Box::new(gen_int(rng, depth - 1)))
        }
        7 => AInt::Min(
            Box::new(gen_int(rng, depth - 1)),
            Box::new(gen_int(rng, depth - 1)),
        ),
        8 => AInt::Max(
            Box::new(gen_int(rng, depth - 1)),
            Box::new(gen_int(rng, depth - 1)),
        ),
        _ => AInt::Ite(
            Box::new(gen_bool(rng, depth - 1)),
            Box::new(gen_int(rng, depth - 1)),
            Box::new(gen_int(rng, depth - 1)),
        ),
    }
}

fn gen_cmp(rng: &mut Rng) -> ACmp {
    match rng.usize(6) {
        0 => ACmp::Eq,
        1 => ACmp::Ne,
        2 => ACmp::Lt,
        3 => ACmp::Le,
        4 => ACmp::Gt,
        _ => ACmp::Ge,
    }
}

fn gen_bool(rng: &mut Rng, depth: usize) -> ABool {
    if depth == 0 {
        return match rng.usize(6) {
            0 => ABool::Const(rng.usize(2) == 0),
            _ => ABool::Cmp(
                gen_cmp(rng),
                Box::new(gen_int(rng, 1)),
                Box::new(gen_int(rng, 1)),
            ),
        };
    }
    match rng.usize(6) {
        0 => ABool::Not(Box::new(gen_bool(rng, depth - 1))),
        1 => ABool::And(
            Box::new(gen_bool(rng, depth - 1)),
            Box::new(gen_bool(rng, depth - 1)),
        ),
        2 => ABool::Or(
            Box::new(gen_bool(rng, depth - 1)),
            Box::new(gen_bool(rng, depth - 1)),
        ),
        3 => ABool::Implies(
            Box::new(gen_bool(rng, depth - 1)),
            Box::new(gen_bool(rng, depth - 1)),
        ),
        _ => ABool::Cmp(
            gen_cmp(rng),
            Box::new(gen_int(rng, depth - 1)),
            Box::new(gen_int(rng, depth - 1)),
        ),
    }
}

struct Case {
    x_bounds: (i128, i128),
    y_bounds: (i128, i128),
    init: ABool,
    inv: ABool,
    guard: ABool,
    upd_x: AInt,
    upd_y: AInt,
}

struct GroundTruth {
    init_sat: bool,
    base_holds: bool,
    step_holds: bool,
}

impl Case {
    fn generate(rng: &mut Rng) -> Self {
        let x_lo = rng.range(-4, 0);
        let x_hi = rng.range(x_lo, 4);
        let y_lo = rng.range(-4, 0);
        let y_hi = rng.range(y_lo, 4);

        let init = gen_bool(rng, 1);
        let inv = gen_bool(rng, 2);
        let guard = gen_bool(rng, 1);
        let upd_x = gen_int(rng, 1);
        let upd_y = gen_int(rng, 1);

        Self {
            x_bounds: (x_lo, x_hi),
            y_bounds: (y_lo, y_hi),
            init,
            inv,
            guard,
            upd_x,
            upd_y,
        }
    }

    fn in_bounds(&self, x: i128, y: i128) -> bool {
        x >= self.x_bounds.0 && x <= self.x_bounds.1 && y >= self.y_bounds.0 && y <= self.y_bounds.1
    }

    fn ground_truth(&self) -> GroundTruth {
        let mut init_sat = false;
        let mut base_holds = true;
        let mut step_holds = true;

        for x in self.x_bounds.0..=self.x_bounds.1 {
            for y in self.y_bounds.0..=self.y_bounds.1 {
                if self.init.eval(x, y) {
                    init_sat = true;
                    if !self.inv.eval(x, y) {
                        base_holds = false;
                    }
                }
                if self.inv.eval(x, y) && self.guard.eval(x, y) {
                    let nx = self.upd_x.eval(x, y);
                    let ny = self.upd_y.eval(x, y);
                    if !self.in_bounds(nx, ny) || !self.inv.eval(nx, ny) {
                        step_holds = false;
                    }
                }
            }
        }

        GroundTruth {
            init_sat,
            base_holds,
            step_holds,
        }
    }

    fn to_proof(&self) -> SmtProof {
        let x = SymInt::var("x");
        let y = SymInt::var("y");
        SmtProof::new()
            .var("x", self.x_bounds.0, self.x_bounds.1)
            .var("y", self.y_bounds.0, self.y_bounds.1)
            .init(
                x.ge(self.x_bounds.0)
                    .and(x.le(self.x_bounds.1))
                    .and(y.ge(self.y_bounds.0))
                    .and(y.le(self.y_bounds.1)),
            )
            .init(self.init.to_sym(&x, &y))
            .invariant("inv", self.inv.to_sym(&x, &y))
            .transition(
                "step",
                self.guard.to_sym(&x, &y),
                [
                    ("x", self.upd_x.to_sym(&x, &y)),
                    ("y", self.upd_y.to_sym(&x, &y)),
                ],
            )
    }

    fn verify_counterexample(&self, phase: &str, values: &BTreeMap<String, i128>) -> bool {
        let Some(&x) = values.get("x") else {
            return false;
        };
        let Some(&y) = values.get("y") else {
            return false;
        };
        if !self.in_bounds(x, y) {
            return false;
        }
        if phase == "base" {
            self.init.eval(x, y) && !self.inv.eval(x, y)
        } else if phase == "step:step" {
            if !(self.inv.eval(x, y) && self.guard.eval(x, y)) {
                return false;
            }
            let nx = self.upd_x.eval(x, y);
            let ny = self.upd_y.eval(x, y);
            !self.in_bounds(nx, ny) || !self.inv.eval(nx, ny)
        } else {
            false
        }
    }
}

fn check_soundness(case: &Case, outcome: &SmtOutcome, idx: usize, allow_solver_errors: bool) {
    let gt = case.ground_truth();
    match outcome {
        SmtOutcome::Proved { method } => {
            assert!(
                gt.init_sat && gt.base_holds && gt.step_holds,
                "FALSE PROOF on case #{idx} via {method}: init_sat={}, base_holds={}, step_holds={}\nsmt_base:\n{}\nsmt_step:\n{}",
                gt.init_sat,
                gt.base_holds,
                gt.step_holds,
                case.to_proof().to_smtlib2_base(),
                case.to_proof().to_smtlib2_step(0),
            );
        }
        SmtOutcome::Vacuous { reason } => {
            assert!(
                !gt.init_sat,
                "FALSE VACUITY on case #{idx} ({reason}): init is actually satisfiable!\nsmt_base:\n{}",
                case.to_proof().to_smtlib2_base(),
            );
        }
        SmtOutcome::Counterexample {
            phase,
            values,
            method,
            ..
        } => {
            assert!(
                case.verify_counterexample(phase, values),
                "FALSE COUNTEREXAMPLE on case #{idx} via {method} (phase={phase}, values={values:?}):\nsmt_base:\n{}\nsmt_step:\n{}",
                case.to_proof().to_smtlib2_base(),
                case.to_proof().to_smtlib2_step(0),
            );
        }
        SmtOutcome::Unknown { reason, .. } => {
            if !allow_solver_errors {
                assert!(
                    !reason.contains("(error") && !reason.contains("unexpected solver output"),
                    "UNEXPECTED SOLVER ERROR on case #{idx}: {reason}\nsmt_base:\n{}\nsmt_step:\n{}",
                    case.to_proof().to_smtlib2_base(),
                    case.to_proof().to_smtlib2_step(0),
                );
            }
        }
        other => panic!("unexpected SmtOutcome variant: {other:?}"),
    }
}

#[test]
fn heuristic_prover_differential_soundness() {
    let mut rng = Rng::new(0x5DEC_70E1_CAFE_BABEu64);

    let mut proved = 0usize;
    let mut refuted = 0usize;
    let mut vacuous = 0usize;

    for idx in 0..500 {
        let case = Case::generate(&mut rng);
        let report = case.to_proof().verify::<BuiltIn>();
        check_soundness(&case, &report.outcome, idx, true);
        match report.outcome {
            SmtOutcome::Proved { .. } => proved += 1,
            SmtOutcome::Counterexample { .. } => refuted += 1,
            SmtOutcome::Vacuous { .. } => vacuous += 1,
            _ => {}
        }
    }

    assert!(proved > 0, "expected at least some proved cases");
    assert!(refuted > 0, "expected at least some counterexample cases");
    assert!(vacuous > 0, "expected at least some vacuous cases");
}

#[test]
fn z3_differential_soundness() {
    let z3 = {
        let default = Z3::default();
        let runnable = Command::new(default.binary())
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if runnable {
            default
        } else if std::env::var("SPECTRE_REQUIRE_Z3").as_deref() == Ok("1") {
            #[cfg(feature = "smt-install")]
            {
                Z3::ensure_installed().expect(
                    "SPECTRE_REQUIRE_Z3=1 is set, but `z3` could not be located or installed",
                )
            }
            #[cfg(not(feature = "smt-install"))]
            panic!(
                "SPECTRE_REQUIRE_Z3=1 is set, but `z3` is not runnable (put it on PATH or enable `smt-install`)"
            )
        } else {
            eprintln!("skipping z3_differential_soundness: `z3` not found");
            return;
        }
    };

    let cfg = SmtConfig::default().with_timeout_ms(2_000);

    // Edge case 1: (2 + 1) * x constant-folded so QF_LIA succeeds in Z3 without syntax errors.
    let x = SymInt::var("x");
    let coeff = SymInt::constant(2) + SymInt::constant(1);
    let linear_fold_proof = SmtProof::new()
        .var("x", -100, 100)
        .init(x.eq(0))
        .invariant("linear_fold", (&coeff * &x).eq(&x + &x + &x))
        .transition("inc", x.lt(100), [("x", &x + 1)]);
    assert!(
        linear_fold_proof
            .to_smtlib2_base()
            .contains("(set-logic QF_LIA)")
    );
    let fold_report = linear_fold_proof.verify_with(&z3, cfg.clone());
    assert!(
        matches!(fold_report.outcome, SmtOutcome::Proved { method: "z3" }),
        "expected Z3 to prove constant-folded (2 + 1) * x under QF_LIA, got:\n{}",
        fold_report.format_pretty()
    );

    // Edge case 2: adversarial variable names (`_t0`, `__spectre_tmp_0`, `let`, `and`) with min/max.
    let t0 = SymInt::var("_t0");
    let tmp0 = SymInt::var("__spectre_tmp_0");
    let let_v = SymInt::var("let");
    let and_v = SymInt::var("and");
    let adversarial_proof = SmtProof::new()
        .var("_t0", -100, 100)
        .var("__spectre_tmp_0", -100, 100)
        .var("let", -100, 100)
        .var("and", -100, 100)
        .init(t0.eq(0).and(tmp0.eq(0)).and(let_v.eq(0)).and(and_v.eq(0)))
        .invariant(
            "adversarial_min_max",
            SymInt::min(&t0 + 1, &let_v + 1)
                .le(SymInt::max(&t0 + 1, &let_v + 1))
                .and((&tmp0 + &and_v).eq(&and_v + &tmp0)),
        )
        .transition(
            "bump",
            t0.lt(100).and(let_v.lt(100)),
            [("_t0", &t0 + 1), ("let", &let_v + 1)],
        );
    let adv_report = adversarial_proof.verify_with(&z3, cfg.clone());
    assert!(
        matches!(adv_report.outcome, SmtOutcome::Proved { method: "z3" }),
        "expected Z3 to prove adversarial variable-name formula, got:\n{}",
        adv_report.format_pretty()
    );

    // Random differential soundness checks against Z3.
    let mut rng = Rng::new(0x23_D1FF_500D_A11Eu64);
    for idx in 0..100 {
        let case = Case::generate(&mut rng);
        let report = case.to_proof().verify_with(&z3, cfg.clone());
        check_soundness(&case, &report.outcome, idx, false);
    }
}

#[test]
fn differential_builtin_vs_cvc5_random_formulas() {
    let cvc5 = {
        let default = Cvc5::default();
        let runnable = Command::new(default.binary())
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if runnable {
            default
        } else if std::env::var("SPECTRE_REQUIRE_CVC5").as_deref() == Ok("1") {
            #[cfg(feature = "smt-install")]
            {
                Cvc5::ensure_installed().expect(
                    "SPECTRE_REQUIRE_CVC5=1 is set, but `cvc5` could not be located or installed",
                )
            }
            #[cfg(not(feature = "smt-install"))]
            panic!(
                "SPECTRE_REQUIRE_CVC5=1 is set, but `cvc5` is not runnable (put it on PATH or enable `smt-install`)"
            )
        } else {
            eprintln!("skipping differential_builtin_vs_cvc5_random_formulas: `cvc5` not found");
            return;
        }
    };

    let cfg = SmtConfig::default().with_timeout_ms(2_000);

    // Edge case 1: (2 + 1) * x constant-folded so QF_LIA succeeds in cvc5 without syntax errors.
    let x = SymInt::var("x");
    let coeff = SymInt::constant(2) + SymInt::constant(1);
    let linear_fold_proof = SmtProof::new()
        .var("x", -100, 100)
        .init(x.eq(0))
        .invariant("linear_fold", (&coeff * &x).eq(&x + &x + &x))
        .transition("inc", x.lt(100), [("x", &x + 1)]);
    assert!(
        linear_fold_proof
            .to_smtlib2_base()
            .contains("(set-logic QF_LIA)")
    );
    let fold_report = linear_fold_proof.verify_with(&cvc5, cfg.clone());
    assert!(
        matches!(fold_report.outcome, SmtOutcome::Proved { method: "cvc5" }),
        "expected cvc5 to prove constant-folded (2 + 1) * x under QF_LIA, got:\n{}",
        fold_report.format_pretty()
    );

    // Edge case 2: adversarial variable names (`_t0`, `__spectre_tmp_0`, `let`, `foo bar`) with min/max.
    // (SMT-LIB 2.6 forbids shadowing built-in theory/binder symbols like `and`/`forall` in strict solvers
    // such as cvc5, while reserved symbols like `let`, whitespace names, and internal temp prefixes must be quoted.)
    let t0 = SymInt::var("_t0");
    let tmp0 = SymInt::var("__spectre_tmp_0");
    let let_v = SymInt::var("let");
    let space_v = SymInt::var("foo bar");
    let adversarial_proof = SmtProof::new()
        .var("_t0", -100, 100)
        .var("__spectre_tmp_0", -100, 100)
        .var("let", -100, 100)
        .var("foo bar", -100, 100)
        .init(t0.eq(0).and(tmp0.eq(0)).and(let_v.eq(0)).and(space_v.eq(0)))
        .invariant(
            "adversarial_min_max",
            SymInt::min(&t0 + 1, &let_v + 1)
                .le(SymInt::max(&t0 + 1, &let_v + 1))
                .and((&tmp0 + &space_v).eq(&space_v + &tmp0)),
        )
        .transition(
            "bump",
            t0.lt(100).and(let_v.lt(100)),
            [("_t0", &t0 + 1), ("let", &let_v + 1)],
        );
    let adv_report = adversarial_proof.verify_with(&cvc5, cfg.clone());
    assert!(
        matches!(adv_report.outcome, SmtOutcome::Proved { method: "cvc5" }),
        "expected cvc5 to prove adversarial variable-name formula, got:\n{}",
        adv_report.format_pretty()
    );

    // Edge case 3: negative integer counterexample parsing `(- 5)` from cvc5 `(get-model)`.
    let neg_proof = SmtProof::new()
        .var("x", -10, 10)
        .init(x.eq(-5))
        .invariant("must_be_non_negative", x.ge(0));
    let neg_report = neg_proof.verify_with(&cvc5, cfg.clone());
    match &neg_report.outcome {
        SmtOutcome::Counterexample { phase, values, .. } => {
            assert_eq!(phase, "base");
            assert_eq!(values.get("x"), Some(&-5));
        }
        other => panic!("expected Counterexample with x=-5, got {other:?}"),
    }

    // Random differential soundness checks comparing BuiltIn and cvc5 against ground truth.
    let mut rng = Rng::new(0xC7C5_D1FF_500D_A11Eu64);
    for idx in 0..100 {
        let case = Case::generate(&mut rng);
        let proof = case.to_proof();
        let builtin_report = proof.verify_with(&BuiltIn, cfg.clone());
        let cvc5_report = proof.verify_with(&cvc5, cfg.clone());
        check_soundness(&case, &builtin_report.outcome, idx, true);
        check_soundness(&case, &cvc5_report.outcome, idx, false);
    }
}
