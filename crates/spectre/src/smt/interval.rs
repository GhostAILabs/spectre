use std::collections::BTreeMap;
use std::time::Instant;

use super::expr::{BoolExpr, CmpOp, IntExpr};
use super::proof::VarDecl;

// ============================================================================
// Stage 2: Sound Interval Arithmetic & Guard Refinement
// ============================================================================

/// Sound integer interval `[lo, hi]` where `None` denotes `-∞` / `+∞`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Interval {
    lo: Option<i128>,
    hi: Option<i128>,
}

impl Interval {
    pub(super) const TOP: Self = Self { lo: None, hi: None };
    const EMPTY: Self = Self {
        lo: Some(1),
        hi: Some(0),
    };

    pub(super) fn from_bounds(lo: i128, hi: i128) -> Self {
        Self {
            lo: Some(lo),
            hi: Some(hi),
        }
    }

    fn point(c: i128) -> Self {
        Self {
            lo: Some(c),
            hi: Some(c),
        }
    }

    pub(super) fn is_empty(self) -> bool {
        matches!((self.lo, self.hi), (Some(l), Some(h)) if l > h)
    }

    pub(super) fn bounds(self) -> (Option<i128>, Option<i128>) {
        (self.lo, self.hi)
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
        if let (Some(c), Some(c2)) = (self.lo, self.hi) {
            if c == c2 {
                return scale_interval(other, c);
            }
        }
        if let (Some(c), Some(c2)) = (other.lo, other.hi) {
            if c == c2 {
                return scale_interval(self, c);
            }
        }
        Self::TOP
    }

    fn div_euclid(self, other: Self) -> Self {
        if self.is_empty() || other.is_empty() {
            return Self::EMPTY;
        }
        // Sound exact Euclidean division for positive constant divisors:
        // `x -> x.div_euclid(c)` is monotonically non-decreasing for `c > 0`.
        if let (Some(c1), Some(c2)) = (other.lo, other.hi) {
            if c1 == c2 && c1 > 0 {
                return Self {
                    lo: self.lo.and_then(|a| a.checked_div_euclid(c1)),
                    hi: self.hi.and_then(|a| a.checked_div_euclid(c1)),
                };
            }
        }
        Self::TOP
    }

    fn rem_euclid(self, other: Self) -> Self {
        if self.is_empty() || other.is_empty() {
            return Self::EMPTY;
        }
        // Sound Euclidean modulo for positive constant divisors:
        // `0 <= x.rem_euclid(c) <= c - 1`, and if `lo` and `hi` share the same
        // quotient block, the remainder is strictly increasing on `[lo, hi]`.
        if let (Some(c1), Some(c2)) = (other.lo, other.hi) {
            if c1 == c2 && c1 > 0 {
                if let (Some(lo), Some(hi)) = (self.lo, self.hi) {
                    if lo == hi {
                        return lo.checked_rem_euclid(c1).map_or(Self::TOP, Self::point);
                    }
                    if let (Some(q_lo), Some(q_hi)) =
                        (lo.checked_div_euclid(c1), hi.checked_div_euclid(c1))
                    {
                        if q_lo == q_hi {
                            if let (Some(r_lo), Some(r_hi)) =
                                (lo.checked_rem_euclid(c1), hi.checked_rem_euclid(c1))
                            {
                                return Self {
                                    lo: Some(r_lo),
                                    hi: Some(r_hi),
                                };
                            }
                        }
                    }
                }
                return Self {
                    lo: Some(0),
                    hi: Some(c1 - 1),
                };
            }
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

fn scale_interval(interval: Interval, c: i128) -> Interval {
    if c == 0 {
        return Interval::point(0);
    }
    if c > 0 {
        Interval {
            lo: interval.lo.and_then(|v| v.checked_mul(c)),
            hi: interval.hi.and_then(|v| v.checked_mul(c)),
        }
    } else {
        Interval {
            lo: interval.hi.and_then(|v| v.checked_mul(c)),
            hi: interval.lo.and_then(|v| v.checked_mul(c)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TriBool {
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

pub(super) type IntervalEnv = BTreeMap<String, Interval>;

/// Lightweight step & wall-clock budget threaded through recursive interval
/// evaluation and refinement so deeply nested branching formulas (`implies`,
/// `ite`) never hang past `SmtConfig::timeout_ms`.
pub(super) struct WorkBudget {
    steps: usize,
    max_steps: usize,
    deadline: Instant,
    exhausted: bool,
}

impl WorkBudget {
    /// Step cap for pure-Rust interval refinement / evaluation per obligation.
    /// Checking `Instant::now()` every 1024 steps keeps wall-clock timeouts
    /// accurate while avoiding syscall overhead on small formulas.
    pub(super) const DEFAULT_MAX_STEPS: usize = 250_000;

    pub(super) fn new(deadline: Instant) -> Self {
        Self {
            steps: 0,
            max_steps: Self::DEFAULT_MAX_STEPS,
            deadline,
            exhausted: Instant::now() >= deadline,
        }
    }

    #[inline]
    pub(super) fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    #[inline]
    pub(super) fn is_timed_out(&self) -> bool {
        self.exhausted && Instant::now() >= self.deadline
    }

    /// Consume one work step; returns `false` if the step cap or wall-clock
    /// deadline has been reached.
    #[inline]
    pub(super) fn tick(&mut self) -> bool {
        if self.exhausted {
            return false;
        }
        self.steps += 1;
        if self.steps >= self.max_steps
            || (self.steps & 1023 == 0 && Instant::now() >= self.deadline)
        {
            self.exhausted = true;
            return false;
        }
        true
    }
}

pub(super) fn initial_interval_env(vars: &[VarDecl]) -> IntervalEnv {
    let mut env = IntervalEnv::new();
    for v in vars {
        let interval = match v.bounds {
            Some((lo, hi)) => Interval {
                lo: Some(lo),
                hi: Some(hi),
            },
            None => Interval::TOP,
        };
        env.insert(v.name.clone(), interval);
    }
    env
}

pub(super) fn is_env_feasible(env: &IntervalEnv) -> bool {
    !env.values().any(|interval| interval.is_empty())
}

pub(super) fn infeasible_reason(env: &IntervalEnv) -> Option<String> {
    for (name, interval) in env {
        if interval.is_empty() {
            if name == "__infeasible__" {
                return Some("an initial constraint evaluated to false".to_string());
            }
            if let (Some(lo), Some(hi)) = (interval.lo, interval.hi) {
                return Some(format!(
                    "variable '{name}' has contradictory bounds ({name} >= {lo} && {name} <= {hi})"
                ));
            }
            return Some(format!("variable '{name}' has an empty feasible domain"));
        }
    }
    None
}

fn mark_infeasible(env: &mut IntervalEnv) {
    if let Some((_, interval)) = env.iter_mut().next() {
        *interval = Interval::EMPTY;
    } else {
        env.insert("__infeasible__".to_string(), Interval::EMPTY);
    }
}

pub(super) fn refine_all(
    conds: &[BoolExpr],
    env: &mut IntervalEnv,
    budget: &mut WorkBudget,
) -> bool {
    for _ in 0..4 {
        if !budget.tick() {
            return false;
        }
        let before = env.clone();
        for cond in conds {
            if !budget.tick() {
                return false;
            }
            refine_bool(cond, env, budget);
            if budget.is_exhausted() {
                return false;
            }
            if !is_env_feasible(env) {
                return true;
            }
        }
        if *env == before {
            break;
        }
    }
    true
}

fn refine_bool(cond: &BoolExpr, env: &mut IntervalEnv, budget: &mut WorkBudget) {
    if !budget.tick() {
        return;
    }
    match cond {
        BoolExpr::Const(true) => {}
        BoolExpr::Const(false) => mark_infeasible(env),
        BoolExpr::And(a, b) => {
            refine_bool(a, env, budget);
            if !budget.is_exhausted() {
                refine_bool(b, env, budget);
            }
        }
        BoolExpr::Not(inner) => match inner.as_ref() {
            BoolExpr::Const(true) => mark_infeasible(env),
            BoolExpr::Const(false) => {}
            BoolExpr::Not(a) => refine_bool(a, env, budget),
            BoolExpr::Or(a, b) => {
                refine_bool(&BoolExpr::Not(a.clone()), env, budget);
                if !budget.is_exhausted() {
                    refine_bool(&BoolExpr::Not(b.clone()), env, budget);
                }
            }
            BoolExpr::Cmp(op, a, b) => {
                refine_cmp(op.negate(), a, b, env, budget);
            }
            BoolExpr::And(_, _) | BoolExpr::Implies(_, _) => {}
        },
        BoolExpr::Cmp(op, a, b) => {
            refine_cmp(*op, a, b, env, budget);
        }
        BoolExpr::Or(_, _) | BoolExpr::Implies(_, _) => {}
    }
}

fn refine_cmp(op: CmpOp, a: &IntExpr, b: &IntExpr, env: &mut IntervalEnv, budget: &mut WorkBudget) {
    if let IntExpr::Var(name) = a {
        let rhs = eval_int_interval(b, env, budget);
        if budget.is_exhausted() {
            return;
        }
        refine_var_against_interval(name, op, rhs, env);
    }
    if let IntExpr::Var(name) = b {
        let lhs = eval_int_interval(a, env, budget);
        if budget.is_exhausted() {
            return;
        }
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
        CmpOp::Ne => match (rhs.lo, rhs.hi) {
            (Some(c1), Some(c2)) if c1 == c2 => {
                let mut next = cur;
                if next.lo == Some(c1) {
                    next.lo = c1.checked_add(1);
                }
                if next.hi == Some(c1) {
                    next.hi = c1.checked_sub(1);
                }
                next
            }
            _ => cur,
        },
    };
    env.insert(name.to_string(), updated);
}

pub(super) fn eval_int_interval(
    expr: &IntExpr,
    env: &IntervalEnv,
    budget: &mut WorkBudget,
) -> Interval {
    if !budget.tick() {
        return Interval::TOP;
    }
    match expr {
        IntExpr::Var(name) => env.get(name).copied().unwrap_or(Interval::TOP),
        IntExpr::Const(c) => Interval::point(*c),
        IntExpr::Neg(a) => eval_int_interval(a, env, budget).neg(),
        IntExpr::Add(a, b) => {
            let va = eval_int_interval(a, env, budget);
            if budget.is_exhausted() {
                return Interval::TOP;
            }
            va.add(eval_int_interval(b, env, budget))
        }
        IntExpr::Sub(a, b) => {
            let va = eval_int_interval(a, env, budget);
            if budget.is_exhausted() {
                return Interval::TOP;
            }
            va.sub(eval_int_interval(b, env, budget))
        }
        IntExpr::Mul(a, b) => {
            let va = eval_int_interval(a, env, budget);
            if budget.is_exhausted() {
                return Interval::TOP;
            }
            va.mul(eval_int_interval(b, env, budget))
        }
        IntExpr::Div(a, b) => {
            let va = eval_int_interval(a, env, budget);
            if budget.is_exhausted() {
                return Interval::TOP;
            }
            va.div_euclid(eval_int_interval(b, env, budget))
        }
        IntExpr::Mod(a, b) => {
            let va = eval_int_interval(a, env, budget);
            if budget.is_exhausted() {
                return Interval::TOP;
            }
            va.rem_euclid(eval_int_interval(b, env, budget))
        }
        IntExpr::Min(a, b) => {
            let va = eval_int_interval(a, env, budget);
            if budget.is_exhausted() {
                return Interval::TOP;
            }
            va.min(eval_int_interval(b, env, budget))
        }
        IntExpr::Max(a, b) => {
            let va = eval_int_interval(a, env, budget);
            if budget.is_exhausted() {
                return Interval::TOP;
            }
            va.max(eval_int_interval(b, env, budget))
        }
        IntExpr::Ite(c, t, e) => match eval_bool_interval(c, env, budget) {
            TriBool::True => eval_int_interval(t, env, budget),
            TriBool::False => eval_int_interval(e, env, budget),
            TriBool::Unknown => {
                if budget.is_exhausted() {
                    return Interval::TOP;
                }
                let mut then_env = env.clone();
                refine_bool(c, &mut then_env, budget);
                if budget.is_exhausted() {
                    return Interval::TOP;
                }
                let then_iv = if is_env_feasible(&then_env) {
                    eval_int_interval(t, &then_env, budget)
                } else {
                    Interval::EMPTY
                };
                if budget.is_exhausted() {
                    return Interval::TOP;
                }

                let mut else_env = env.clone();
                refine_bool(&BoolExpr::Not(c.clone()), &mut else_env, budget);
                if budget.is_exhausted() {
                    return Interval::TOP;
                }
                let else_iv = if is_env_feasible(&else_env) {
                    eval_int_interval(e, &else_env, budget)
                } else {
                    Interval::EMPTY
                };

                then_iv.join(else_iv)
            }
        },
    }
}

pub(super) fn eval_bool_interval(
    expr: &BoolExpr,
    env: &IntervalEnv,
    budget: &mut WorkBudget,
) -> TriBool {
    if !budget.tick() {
        return TriBool::Unknown;
    }
    if !is_env_feasible(env) {
        return TriBool::True;
    }
    match expr {
        BoolExpr::Const(true) => TriBool::True,
        BoolExpr::Const(false) => TriBool::False,
        BoolExpr::Not(a) => eval_bool_interval(a, env, budget).not(),
        BoolExpr::And(a, b) => {
            let va = eval_bool_interval(a, env, budget);
            if va == TriBool::False || budget.is_exhausted() {
                return va;
            }
            va.and(eval_bool_interval(b, env, budget))
        }
        BoolExpr::Or(a, b) => {
            let va = eval_bool_interval(a, env, budget);
            if va == TriBool::True || budget.is_exhausted() {
                return va;
            }
            va.or(eval_bool_interval(b, env, budget))
        }
        BoolExpr::Implies(a, b) => {
            let va = eval_bool_interval(a, env, budget);
            if budget.is_exhausted() {
                return TriBool::Unknown;
            }
            if va == TriBool::False {
                return TriBool::True;
            }
            let vb = eval_bool_interval(b, env, budget);
            if budget.is_exhausted() {
                return TriBool::Unknown;
            }
            let direct = va.not().or(vb);
            if direct != TriBool::Unknown {
                return direct;
            }
            let mut refined = env.clone();
            refine_bool(a, &mut refined, budget);
            if budget.is_exhausted() {
                return TriBool::Unknown;
            }
            if !is_env_feasible(&refined) {
                return TriBool::True;
            }
            if refined == *env {
                return TriBool::Unknown;
            }
            if eval_bool_interval(b, &refined, budget) == TriBool::True && !budget.is_exhausted() {
                TriBool::True
            } else {
                TriBool::Unknown
            }
        }
        BoolExpr::Cmp(op, a, b) => {
            let ia = eval_int_interval(a, env, budget);
            if budget.is_exhausted() {
                return TriBool::Unknown;
            }
            let ib = eval_int_interval(b, env, budget);
            if budget.is_exhausted() {
                return TriBool::Unknown;
            }
            eval_cmp_interval(*op, ia, ib)
        }
    }
}

fn eval_cmp_interval(op: CmpOp, a: Interval, b: Interval) -> TriBool {
    match op {
        CmpOp::Lt => {
            if matches!((a.hi, b.lo), (Some(ah), Some(bl)) if ah < bl) {
                return TriBool::True;
            }
            if matches!((a.lo, b.hi), (Some(al), Some(bh)) if al >= bh) {
                return TriBool::False;
            }
            TriBool::Unknown
        }
        CmpOp::Le => {
            if matches!((a.hi, b.lo), (Some(ah), Some(bl)) if ah <= bl) {
                return TriBool::True;
            }
            if matches!((a.lo, b.hi), (Some(al), Some(bh)) if al > bh) {
                return TriBool::False;
            }
            TriBool::Unknown
        }
        CmpOp::Gt => eval_cmp_interval(CmpOp::Lt, b, a),
        CmpOp::Ge => eval_cmp_interval(CmpOp::Le, b, a),
        CmpOp::Eq => {
            if matches!(
                (a.lo, a.hi, b.lo, b.hi),
                (Some(al), Some(ah), Some(bl), Some(bh)) if al == ah && bl == bh && al == bl
            ) {
                return TriBool::True;
            }
            if matches!((a.hi, b.lo), (Some(ah), Some(bl)) if ah < bl) {
                return TriBool::False;
            }
            if matches!((b.hi, a.lo), (Some(bh), Some(al)) if bh < al) {
                return TriBool::False;
            }
            TriBool::Unknown
        }
        CmpOp::Ne => eval_cmp_interval(CmpOp::Eq, a, b).not(),
    }
}
