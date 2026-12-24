use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use super::expr::{BoolExpr, CmpOp, IntExpr};
use super::proof::VarDecl;

// ============================================================================
// Stage 1: Concrete Evaluation & Deterministic Boundary Probing
// ============================================================================

pub(super) fn build_candidates(
    bounds: Option<(i128, i128)>,
    ast_consts: &BTreeSet<i128>,
) -> Vec<i128> {
    let mut vals = BTreeSet::new();
    for base in [-1_i128, 0, 1] {
        vals.insert(base);
    }
    if let Some((lo, hi)) = bounds {
        vals.insert(lo);
        if let Some(v) = lo.checked_add(1) {
            vals.insert(v);
        }
        if let Some(v) = lo.checked_add(2) {
            vals.insert(v);
        }
        vals.insert(hi);
        if let Some(v) = hi.checked_sub(1) {
            vals.insert(v);
        }
        if let Some(v) = hi.checked_sub(2) {
            vals.insert(v);
        }
        let mid = lo.wrapping_add((hi.abs_diff(lo) / 2) as i128);
        vals.insert(mid);
    }
    for &c in ast_consts {
        if let Some(v) = c.checked_sub(2) {
            vals.insert(v);
        }
        if let Some(v) = c.checked_sub(1) {
            vals.insert(v);
        }
        vals.insert(c);
        if let Some(v) = c.checked_add(1) {
            vals.insert(v);
        }
        if let Some(v) = c.checked_add(2) {
            vals.insert(v);
        }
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

pub(super) fn generate_probes(
    all_vars: &[VarDecl],
    per_var: &[Vec<i128>],
    heuristic_probes: usize,
    rng_seed: u64,
    deadline: Instant,
) -> Option<Vec<BTreeMap<String, i128>>> {
    if Instant::now() >= deadline {
        return None;
    }
    if all_vars.is_empty() {
        return Some(vec![BTreeMap::new()]);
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
        if !cartesian_rec(all_vars, per_var, 0, &mut cur, &mut out, deadline) {
            return None;
        }
    } else {
        // Per-variable boundary sweep around the first candidate of every other variable.
        let mut base = BTreeMap::new();
        for (v, cands) in all_vars.iter().zip(per_var.iter()) {
            base.insert(v.name.clone(), cands[0]);
        }
        out.push(base.clone());
        for (v, cands) in all_vars.iter().zip(per_var.iter()) {
            for &val in cands {
                if Instant::now() >= deadline {
                    return None;
                }
                let mut env = base.clone();
                env.insert(v.name.clone(), val);
                out.push(env);
            }
        }
    }

    // Deterministic SplitMix64 random probes (mix of candidate pool and uniform range).
    let mut rng = SplitMix64::new(rng_seed);
    for step in 0..heuristic_probes {
        if step % 64 == 0 && Instant::now() >= deadline {
            return None;
        }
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

    Some(out)
}

fn cartesian_rec(
    vars: &[VarDecl],
    per_var: &[Vec<i128>],
    idx: usize,
    cur: &mut BTreeMap<String, i128>,
    out: &mut Vec<BTreeMap<String, i128>>,
    deadline: Instant,
) -> bool {
    if Instant::now() >= deadline {
        return false;
    }
    if idx == vars.len() {
        out.push(cur.clone());
        return true;
    }
    for &val in &per_var[idx] {
        cur.insert(vars[idx].name.clone(), val);
        if !cartesian_rec(vars, per_var, idx + 1, cur, out, deadline) {
            return false;
        }
    }
    true
}

pub(super) fn enumerate_small_domain(
    vars: &[VarDecl],
    ranges: &[(i128, i128)],
    deadline: Instant,
) -> Option<Vec<BTreeMap<String, i128>>> {
    if Instant::now() >= deadline {
        return None;
    }
    if vars.is_empty() {
        return Some(vec![BTreeMap::new()]);
    }
    let mut out = Vec::new();
    let mut cur = BTreeMap::new();
    if !enumerate_domain_rec(vars, ranges, 0, &mut cur, &mut out, deadline) {
        return None;
    }
    Some(out)
}

fn enumerate_domain_rec(
    vars: &[VarDecl],
    ranges: &[(i128, i128)],
    idx: usize,
    cur: &mut BTreeMap<String, i128>,
    out: &mut Vec<BTreeMap<String, i128>>,
    deadline: Instant,
) -> bool {
    if Instant::now() >= deadline {
        return false;
    }
    if idx == vars.len() {
        out.push(cur.clone());
        return true;
    }
    let (lo, hi) = ranges[idx];
    let mut val = lo;
    loop {
        cur.insert(vars[idx].name.clone(), val);
        if !enumerate_domain_rec(vars, ranges, idx + 1, cur, out, deadline) {
            return false;
        }
        if val == hi {
            break;
        }
        val += 1;
    }
    true
}

pub(super) fn eval_int_concrete(expr: &IntExpr, env: &BTreeMap<String, i128>) -> Option<i128> {
    match expr {
        IntExpr::Var(name) => env.get(name).copied(),
        IntExpr::Const(c) => Some(*c),
        IntExpr::Neg(a) => eval_int_concrete(a, env)?.checked_neg(),
        IntExpr::Add(a, b) => eval_int_concrete(a, env)?.checked_add(eval_int_concrete(b, env)?),
        IntExpr::Sub(a, b) => eval_int_concrete(a, env)?.checked_sub(eval_int_concrete(b, env)?),
        IntExpr::Mul(a, b) => eval_int_concrete(a, env)?.checked_mul(eval_int_concrete(b, env)?),
        IntExpr::Div(a, b) => {
            eval_int_concrete(a, env)?.checked_div_euclid(eval_int_concrete(b, env)?)
        }
        IntExpr::Mod(a, b) => {
            eval_int_concrete(a, env)?.checked_rem_euclid(eval_int_concrete(b, env)?)
        }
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

pub(super) fn eval_bool_concrete(expr: &BoolExpr, env: &BTreeMap<String, i128>) -> Option<bool> {
    match expr {
        BoolExpr::Const(b) => Some(*b),
        BoolExpr::Not(a) => Some(!eval_bool_concrete(a, env)?),
        BoolExpr::And(a, b) => match eval_bool_concrete(a, env) {
            Some(false) => Some(false),
            Some(true) => eval_bool_concrete(b, env),
            None => match eval_bool_concrete(b, env) {
                Some(false) => Some(false),
                _ => None,
            },
        },
        BoolExpr::Or(a, b) => match eval_bool_concrete(a, env) {
            Some(true) => Some(true),
            Some(false) => eval_bool_concrete(b, env),
            None => match eval_bool_concrete(b, env) {
                Some(true) => Some(true),
                _ => None,
            },
        },
        BoolExpr::Implies(a, b) => match eval_bool_concrete(a, env) {
            Some(false) => Some(true),
            Some(true) => eval_bool_concrete(b, env),
            None => match eval_bool_concrete(b, env) {
                Some(true) => Some(true),
                _ => None,
            },
        },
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

pub(super) fn eval_next_concrete(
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
