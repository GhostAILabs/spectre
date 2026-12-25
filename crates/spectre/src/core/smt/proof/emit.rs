//! SMT-LIB2 query emission for the init-satisfiability, base-case, and inductive-step obligations.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use super::super::expr::BoolExpr;
use super::super::smtlib::{
    fmt_smt_bool, fmt_smt_conjunction, fmt_smt_int, fmt_smt_int_expr, fresh_temp_prefix,
    quote_smt_ident,
};
use super::{SmtProof, Transition};

impl SmtProof {
    pub(super) fn emit_init_sat_query(&self) -> String {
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

    pub(super) fn emit_base_body(&self, target_invs: &[&BoolExpr]) -> String {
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

    pub(super) fn emit_base_query(&self, target_invs: &[&BoolExpr]) -> String {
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

    pub(super) fn emit_step_body(&self, tr: &Transition, target_invs: &[&BoolExpr]) -> String {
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

    pub(super) fn emit_step_query(&self, tr: &Transition, target_invs: &[&BoolExpr]) -> String {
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
}
