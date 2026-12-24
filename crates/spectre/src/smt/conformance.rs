use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt::{self, Write as _};

use super::probe::{eval_bool_concrete, eval_int_concrete};
use super::proof::{SmtProof, Transition, VarDecl};

/// Concrete mismatch witnessed by [`SmtProof::check_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConformanceMismatch {
    /// Human-readable description of why the concrete machine diverged from the SMT model.
    pub reason: String,
    /// Name of the SMT transition involved, if the mismatch occurred during a transition step.
    pub transition: Option<String>,
    /// Debug representation of the concrete pre-state (or initial state).
    pub concrete_state: String,
    /// Debug representation of the concrete event, if the mismatch occurred during a transition step.
    pub concrete_event: Option<String>,
    /// Extracted symbolic variable assignments in the pre-state (or initial state).
    pub pre_vars: BTreeMap<String, i64>,
    /// Extracted symbolic variable assignments in the post-state, if a post-state was reached.
    pub post_vars: Option<BTreeMap<String, i64>>,
}

/// Summary report returned by [`SmtProof::check_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConformanceReport {
    /// `true` if the initial state and every mapped transition conformed to the SMT model.
    pub ok: bool,
    /// Number of reachable concrete states explored during BFS.
    pub states_checked: usize,
    /// Number of concrete transitions mapped to an SMT transition and verified.
    pub transitions_checked: usize,
    /// `true` if BFS explored all reachable concrete states without hitting `max_states`.
    pub exhaustive: bool,
    /// First mismatch encountered, if `ok` is `false`.
    pub mismatch: Option<ConformanceMismatch>,
}

impl ConformanceReport {
    /// Assert that conformance succeeded, checked at least one mapped transition, and exhausted
    /// the reachable concrete state space.
    ///
    /// Fails closed against mismatches, vacuous conformance (`transitions_checked == 0`), and
    /// non-exhaustive truncation (`!exhaustive`), matching [`crate::verify::VerifyResultExt::assert_ok`].
    /// Use [`Self::assert_ok_bounded`] when intentionally checking a bounded prefix.
    ///
    /// # Panics
    ///
    /// Panics if `!self.ok`, `self.transitions_checked == 0`, or `!self.exhaustive`.
    #[track_caller]
    pub fn assert_ok(&self) -> &Self {
        if !self.ok || self.transitions_checked == 0 {
            panic!("SMT conformance check failed:\n{}", self.format_pretty());
        }
        if !self.exhaustive {
            panic!(
                "SMT conformance check did not exhaust state space (increase max_states or use assert_ok_bounded):\n{}",
                self.format_pretty()
            );
        }
        self
    }

    /// Assert that bounded conformance succeeded and checked at least one mapped transition,
    /// while permitting `!self.exhaustive` truncation.
    ///
    /// Fails closed against mismatches and vacuous conformance (`transitions_checked == 0`).
    /// For exhaustive refinement checks, prefer [`Self::assert_ok`].
    ///
    /// # Panics
    ///
    /// Panics if `!self.ok` or `self.transitions_checked == 0`.
    #[track_caller]
    pub fn assert_ok_bounded(&self) -> &Self {
        if !self.ok || self.transitions_checked == 0 {
            panic!("SMT conformance check failed:\n{}", self.format_pretty());
        }
        self
    }

    /// Render a `rustc`-style human-readable diagnostic for this conformance report.
    #[must_use]
    pub fn format_pretty(&self) -> String {
        if self.ok {
            if self.transitions_checked == 0 {
                return format!(
                    "error[smt-conformance]: vacuous conformance — 0 transitions checked ({} states explored; ensure map_event maps at least one accepted concrete transition)",
                    self.states_checked
                );
            }
            let scope = if self.exhaustive {
                "exhaustive"
            } else {
                "bounded"
            };
            return format!(
                "ok[smt-conformance]: {} states, {} transitions checked ({scope})",
                self.states_checked, self.transitions_checked
            );
        }

        let mut out = String::new();
        if let Some(m) = &self.mismatch {
            let _ = write!(out, "error[smt-conformance]: {}", m.reason);
            if let Some(tx) = &m.transition {
                let _ = write!(out, "\n  = transition: {tx}");
            }
            let _ = write!(out, "\n  = state: {}", m.concrete_state);
            if let Some(ev) = &m.concrete_event {
                let _ = write!(out, "\n  = event: {ev}");
            }
            if !m.pre_vars.is_empty() {
                out.push_str("\n  = pre_vars: ");
                write_vars_inline(&m.pre_vars, &mut out);
            }
            if let Some(post) = &m.post_vars {
                if !post.is_empty() {
                    out.push_str("\n  = post_vars: ");
                    write_vars_inline(post, &mut out);
                }
            }
        } else {
            out.push_str("error[smt-conformance]: conformance check failed");
        }
        let _ = write!(
            out,
            "\n  = checked: {} states, {} transitions",
            self.states_checked, self.transitions_checked
        );
        out
    }
}

impl fmt::Display for ConformanceReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_pretty())
    }
}

fn write_vars_inline(vars: &BTreeMap<String, i64>, out: &mut String) {
    for (idx, (k, v)) in vars.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{k}={v}");
    }
}

fn check_vars_and_bounds(
    decls: &[VarDecl],
    values: &BTreeMap<String, i64>,
    kind: &str,
) -> Result<BTreeMap<String, i128>, String> {
    let mut env = BTreeMap::new();
    for decl in decls {
        let Some(&val) = values.get(&decl.name) else {
            return Err(format!(
                "missing declared SMT {kind} '{}' in extracted map",
                decl.name
            ));
        };
        let v128 = i128::from(val);
        if let Some((lo, hi)) = decl.bounds {
            if v128 < lo || v128 > hi {
                return Err(format!(
                    "{kind} '{}' = {val} violates declared SMT bounds [{lo}, {hi}]",
                    decl.name
                ));
            }
        }
        env.insert(decl.name.clone(), v128);
    }
    Ok(env)
}

/// Low-level reusable conformance checker shared by Rust, Python, and TypeScript bindings.
#[doc(hidden)]
pub struct ConformanceChecker<'a> {
    proof: &'a SmtProof,
    tx_map: BTreeMap<&'a str, &'a Transition>,
}

type VarMap = BTreeMap<String, i64>;

impl<'a> ConformanceChecker<'a> {
    /// Validate `proof` and build a lookup table over its transitions.
    pub fn new(
        proof: &'a SmtProof,
        init_state_debug: &str,
    ) -> Result<Self, Box<ConformanceMismatch>> {
        if let Err(reason) = proof.validate() {
            return Err(Box::new(ConformanceMismatch {
                reason: format!("invalid SMT proof: {reason}"),
                transition: None,
                concrete_state: init_state_debug.to_string(),
                concrete_event: None,
                pre_vars: BTreeMap::new(),
                post_vars: None,
            }));
        }

        let mut tx_map = BTreeMap::new();
        for tx in &proof.transitions {
            if tx_map.insert(tx.name.as_str(), tx).is_some() {
                return Err(Box::new(ConformanceMismatch {
                    reason: format!(
                        "invalid SMT proof: duplicate transition name '{}' cannot be matched unambiguously",
                        tx.name
                    ),
                    transition: Some(tx.name.clone()),
                    concrete_state: init_state_debug.to_string(),
                    concrete_event: None,
                    pre_vars: BTreeMap::new(),
                    post_vars: None,
                }));
            }
        }

        Ok(Self { proof, tx_map })
    }

    /// Verify that the initial concrete state satisfies declared bounds, `init`, `assumptions`,
    /// and `invariants`.
    pub fn check_init(
        &self,
        state_debug: &str,
        vars: &BTreeMap<String, i64>,
    ) -> Result<(), Box<ConformanceMismatch>> {
        let make_err = |reason: String| {
            Box::new(ConformanceMismatch {
                reason,
                transition: None,
                concrete_state: state_debug.to_string(),
                concrete_event: None,
                pre_vars: vars.clone(),
                post_vars: None,
            })
        };

        let env =
            check_vars_and_bounds(&self.proof.vars, vars, "state variable").map_err(&make_err)?;

        for init_cond in &self.proof.inits {
            match eval_bool_concrete(init_cond, &env) {
                Some(true) => {}
                Some(false) => {
                    return Err(make_err(
                        "initial concrete state does not satisfy SMT init constraint".to_string(),
                    ));
                }
                None => {
                    return Err(make_err(
                        "failed to evaluate SMT init constraint on initial concrete state (division by zero or integer overflow)".to_string(),
                    ));
                }
            }
        }

        for assumption in &self.proof.assumptions {
            match eval_bool_concrete(&assumption.cond, &env) {
                Some(true) => {}
                Some(false) => {
                    return Err(make_err(format!(
                        "initial concrete state does not satisfy SMT assumption '{}'",
                        assumption.name
                    )));
                }
                None => {
                    return Err(make_err(format!(
                        "failed to evaluate SMT assumption '{}' on initial concrete state (division by zero or integer overflow)",
                        assumption.name
                    )));
                }
            }
        }

        for inv in &self.proof.invariants {
            match eval_bool_concrete(&inv.cond, &env) {
                Some(true) => {}
                Some(false) => {
                    return Err(make_err(format!(
                        "initial concrete state violates SMT invariant '{}'",
                        inv.name
                    )));
                }
                None => {
                    return Err(make_err(format!(
                        "failed to evaluate SMT invariant '{}' on initial concrete state (division by zero or integer overflow)",
                        inv.name
                    )));
                }
            }
        }

        Ok(())
    }

    /// Verify that a single accepted concrete transition conforms to the named SMT transition:
    /// parameter bounds, guard satisfaction, symbolic updates, frame condition, and post-state bounds.
    pub fn check_step(
        &self,
        pre_state_debug: &str,
        event_debug: &str,
        tx_name: &str,
        params: &BTreeMap<String, i64>,
        pre_vars: &BTreeMap<String, i64>,
        post_vars: &BTreeMap<String, i64>,
    ) -> Result<(), Box<ConformanceMismatch>> {
        let make_err = |reason: String| {
            Box::new(ConformanceMismatch {
                reason,
                transition: Some(tx_name.to_string()),
                concrete_state: pre_state_debug.to_string(),
                concrete_event: Some(event_debug.to_string()),
                pre_vars: pre_vars.clone(),
                post_vars: Some(post_vars.clone()),
            })
        };

        let Some(tx) = self.tx_map.get(tx_name) else {
            return Err(make_err(format!(
                "unknown SMT transition '{tx_name}' returned by map_event"
            )));
        };

        let mut step_env = check_vars_and_bounds(&self.proof.vars, pre_vars, "state variable")
            .map_err(&make_err)?;

        for assumption in &self.proof.assumptions {
            match eval_bool_concrete(&assumption.cond, &step_env) {
                Some(true) => {}
                Some(false) => {
                    return Err(make_err(format!(
                        "concrete pre-state does not satisfy SMT assumption '{}'",
                        assumption.name
                    )));
                }
                None => {
                    return Err(make_err(format!(
                        "failed to evaluate SMT assumption '{}' on concrete pre-state (division by zero or integer overflow)",
                        assumption.name
                    )));
                }
            }
        }

        let param_env =
            check_vars_and_bounds(&tx.params, params, "transition parameter").map_err(&make_err)?;
        step_env.extend(param_env);

        match eval_bool_concrete(&tx.guard, &step_env) {
            Some(true) => {}
            Some(false) => {
                return Err(make_err(format!(
                    "concrete Machine accepted transition '{tx_name}' whose SMT guard is false"
                )));
            }
            None => {
                return Err(make_err(format!(
                    "failed to evaluate SMT guard for transition '{tx_name}' (division by zero or integer overflow)"
                )));
            }
        }

        let post_env = check_vars_and_bounds(&self.proof.vars, post_vars, "post-state variable")
            .map_err(&make_err)?;

        for (var_name, expr) in &tx.updates {
            let Some(expected) = eval_int_concrete(expr, &step_env) else {
                return Err(make_err(format!(
                    "failed to evaluate SMT update for '{var_name}' in transition '{tx_name}' (division by zero or integer overflow)"
                )));
            };
            let actual = post_env[var_name];
            if actual != expected {
                return Err(make_err(format!(
                    "concrete update for '{var_name}' in transition '{tx_name}' produced {actual}, expected SMT value {expected}"
                )));
            }
        }

        // Frame condition: every declared state variable not mentioned in `tx.updates` must remain unchanged.
        for decl in &self.proof.vars {
            if !tx.updates.contains_key(&decl.name) {
                let before = step_env[&decl.name];
                let after = post_env[&decl.name];
                if after != before {
                    return Err(make_err(format!(
                        "frame condition violated: state variable '{}' changed from {before} to {after} in transition '{tx_name}' without an SMT update",
                        decl.name
                    )));
                }
            }
        }

        Ok(())
    }

    /// Verify that an unmapped accepted transition (`map_event(e) == None`) is a stutter step
    /// that leaves all declared SMT state variables unchanged.
    pub fn check_stutter(
        &self,
        pre_state_debug: &str,
        event_debug: &str,
        pre_vars: &BTreeMap<String, i64>,
        post_vars: &BTreeMap<String, i64>,
    ) -> Result<(), Box<ConformanceMismatch>> {
        let make_err = |reason: String| {
            Box::new(ConformanceMismatch {
                reason,
                transition: None,
                concrete_state: pre_state_debug.to_string(),
                concrete_event: Some(event_debug.to_string()),
                pre_vars: pre_vars.clone(),
                post_vars: Some(post_vars.clone()),
            })
        };

        let pre_env = check_vars_and_bounds(&self.proof.vars, pre_vars, "state variable")
            .map_err(&make_err)?;
        let post_env = check_vars_and_bounds(&self.proof.vars, post_vars, "post-state variable")
            .map_err(&make_err)?;

        for decl in &self.proof.vars {
            let before = pre_env[&decl.name];
            let after = post_env[&decl.name];
            if after != before {
                return Err(make_err(format!(
                    "unmapped accepted transition changed SMT state variable '{}' from {before} to {after} (unmapped transitions must be stutter steps)",
                    decl.name
                )));
            }
        }

        Ok(())
    }
}

impl SmtProof {
    /// Check refinement conformance between a concrete [`crate::Machine`] and this symbolic
    /// [`SmtProof`] over reachable concrete states via BFS up to `max_states`.
    ///
    /// For the initial state `init`, verifies that every declared SMT state variable is present
    /// in `extract(&init)`, within declared `[lo, hi]` bounds, and satisfies all `init`,
    /// `assume`, and `invariant` constraints.
    ///
    /// For every reachable concrete state `s` and every event `e` in `events` accepted by
    /// `M::transition(&s, e, &ctx) -> Some((s_next, _))`:
    /// - Enqueues `s_next` if unseen and within `max_states`.
    /// - When `map_event(e)` returns `Some((tx_name, params))`, verifies that `tx_name` exists,
    ///   all declared transition parameters are present and within bounds, the SMT guard holds
    ///   in `(extract(&s), params)`, every symbolic update matches `extract(&s_next)`, every
    ///   unmentioned state variable obeys the frame condition (`next == pre`), and `extract(&s_next)`
    ///   satisfies all declared variable bounds.
    ///
    /// Call [`ConformanceReport::assert_ok`] on the returned report to fail closed if any mismatch
    /// occurred, zero transitions were checked, or BFS did not exhaust the reachable state space
    /// (or call [`ConformanceReport::assert_ok_bounded`] to permit bounded truncation).
    #[cfg(feature = "verify")]
    pub fn check_conformance<M, FExtract, FEvent>(
        &self,
        init: M::State,
        ctx: M::Ctx,
        events: &[M::Event],
        extract: FExtract,
        map_event: FEvent,
        max_states: usize,
    ) -> ConformanceReport
    where
        M: crate::Machine,
        M::State: Clone + Eq + std::hash::Hash + std::fmt::Debug,
        M::Event: std::fmt::Debug,
        FExtract: Fn(&M::State) -> BTreeMap<String, i64>,
        FEvent: Fn(&M::Event) -> Option<(String, BTreeMap<String, i64>)>,
    {
        let init_debug = format!("{init:?}");
        let checker = match ConformanceChecker::new(self, &init_debug) {
            Ok(c) => c,
            Err(mismatch) => {
                return ConformanceReport {
                    ok: false,
                    states_checked: 0,
                    transitions_checked: 0,
                    exhaustive: false,
                    mismatch: Some(*mismatch),
                };
            }
        };

        let v0 = extract(&init);
        if let Err(mismatch) = checker.check_init(&init_debug, &v0) {
            return ConformanceReport {
                ok: false,
                states_checked: 1,
                transitions_checked: 0,
                exhaustive: false,
                mismatch: Some(*mismatch),
            };
        }

        if max_states == 0 {
            return ConformanceReport {
                ok: true,
                states_checked: 0,
                transitions_checked: 0,
                exhaustive: false,
                mismatch: None,
            };
        }

        let mut visited: HashSet<M::State> = HashSet::new();
        let mut queue: VecDeque<(M::State, Option<VarMap>)> = VecDeque::new();
        visited.insert(init.clone());
        queue.push_back((init, Some(v0)));

        let mut states_checked = 1usize;
        let mut transitions_checked = 0usize;
        let mut hit_limit = false;

        while let Some((s, mut cached_v_s)) = queue.pop_front() {
            for e in events {
                let Some((s_next, _effects)) = M::transition(&s, e, &ctx) else {
                    continue;
                };

                let v_s = cached_v_s.get_or_insert_with(|| extract(&s));
                let v_next = extract(&s_next);

                if let Some((tx_name, params)) = map_event(e) {
                    if let Err(mismatch) = checker.check_step(
                        &format!("{s:?}"),
                        &format!("{e:?}"),
                        &tx_name,
                        &params,
                        v_s,
                        &v_next,
                    ) {
                        return ConformanceReport {
                            ok: false,
                            states_checked,
                            transitions_checked,
                            exhaustive: false,
                            mismatch: Some(*mismatch),
                        };
                    }
                    transitions_checked += 1;
                } else if let Err(mismatch) =
                    checker.check_stutter(&format!("{s:?}"), &format!("{e:?}"), v_s, &v_next)
                {
                    return ConformanceReport {
                        ok: false,
                        states_checked,
                        transitions_checked,
                        exhaustive: false,
                        mismatch: Some(*mismatch),
                    };
                }

                if !visited.contains(&s_next) {
                    if visited.len() < max_states {
                        visited.insert(s_next.clone());
                        states_checked += 1;
                        queue.push_back((s_next, Some(v_next)));
                    } else {
                        hit_limit = true;
                    }
                }
            }
        }

        ConformanceReport {
            ok: true,
            states_checked,
            transitions_checked,
            exhaustive: !hit_limit && queue.is_empty(),
            mismatch: None,
        }
    }
}
