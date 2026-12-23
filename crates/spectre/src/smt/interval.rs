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

pub(super) fn initial_interval_env(vars: &[VarDecl]) -> IntervalEnv {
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

pub(super) fn is_env_feasible(env: &IntervalEnv) -> bool {
    !env.values().any(|iv| iv.is_empty())
}

pub(super) fn infeasible_reason(env: &IntervalEnv) -> Option<String> {
    for (name, iv) in env {
        if iv.is_empty() {
            if name == "__infeasible__" {
                return Some("an initial constraint evaluated to false".to_string());
            }
            if let (Some(lo), Some(hi)) = (iv.lo, iv.hi) {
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
    if let Some((_, iv)) = env.iter_mut().next() {
        *iv = Interval::EMPTY;
    } else {
        env.insert("__infeasible__".to_string(), Interval::EMPTY);
    }
}

pub(super) fn refine_all(conds: &[BoolExpr], env: &mut IntervalEnv, deadline: Instant) -> bool {
    for _ in 0..4 {
        if Instant::now() >= deadline {
            return false;
        }
        let before = env.clone();
        for cond in conds {
            if Instant::now() >= deadline {
                return false;
            }
            refine_bool(cond, env);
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

pub(super) fn eval_int_interval(expr: &IntExpr, env: &IntervalEnv) -> Interval {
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

pub(super) fn eval_bool_interval(expr: &BoolExpr, env: &IntervalEnv) -> TriBool {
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
