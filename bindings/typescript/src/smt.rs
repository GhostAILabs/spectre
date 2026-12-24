//! N-API bindings for [`spectre::smt`] symbolic inductive safety prover.

use std::collections::{BTreeMap, HashSet, VecDeque};

use napi::{
    Env, Error, JsBoolean, JsFunction, JsObject, JsString, JsUnknown, Result, Status, ValueType,
};
use napi_derive::napi;
use spectre::smt::backend::{BuiltIn, Cvc5, Z3};
use spectre::smt::{
    ConformanceChecker, ConformanceReport, SmtConfig, SmtOutcome, SmtProof, SmtReport, SymBool,
    SymInt,
};

/// Maximum AST depth accepted by `to_smtlib2_*` (matching Rust's `MAX_EXPR_DEPTH`).
const MAX_SMTLIB_AST_DEPTH: usize = 256;

/// Guard native recursion depth while allowing Rust's own `MAX_EXPR_DEPTH` (256)
/// validation to report its canonical `Unknown` diagnostic on moderately deep ASTs.
const MAX_JS_AST_DEPTH: usize = 300;

/// Maximum total AST nodes expanded from a JS proof spec to prevent exponential
/// DAG blowup (e.g. `e = e.add(e)` repeated 30 times).
const MAX_JS_AST_NODES: usize = 65_536;

#[napi(object)]
pub struct JsSmtCounterexampleEntry {
    pub name: String,
    pub value: String,
}

#[napi(object)]
pub struct JsConformanceMismatch {
    pub reason: String,
    pub transition: Option<String>,
    pub concrete_state: String,
    pub concrete_event: Option<String>,
    pub pre_vars: Vec<JsSmtCounterexampleEntry>,
    pub post_vars: Option<Vec<JsSmtCounterexampleEntry>>,
}

#[napi(object)]
pub struct JsConformanceReport {
    pub ok: bool,
    pub states_checked: u32,
    pub transitions_checked: u32,
    pub exhaustive: bool,
    pub mismatch: Option<JsConformanceMismatch>,
    pub pretty: String,
}

#[napi(object)]
pub struct JsSmtReport {
    pub status: String,
    pub is_proved: bool,
    pub is_counterexample: bool,
    pub is_inductive_step: bool,
    pub is_vacuous: bool,
    pub is_unknown: bool,
    pub method: Option<String>,
    pub phase: Option<String>,
    pub invariant: Option<String>,
    pub reason: Option<String>,
    pub counterexample: Option<Vec<JsSmtCounterexampleEntry>>,
    pub obligations_checked: u32,
    pub elapsed_ms: f64,
    pub assumptions: Vec<String>,
    pub pretty: String,
    pub compact: String,
    pub json: String,
}

fn type_err(msg: impl Into<String>) -> Error {
    Error::new(Status::InvalidArg, msg.into())
}

fn get_string_prop(obj: &JsObject, key: &str) -> Result<String> {
    let val: JsString = obj
        .get_named_property(key)
        .map_err(|_| type_err(format!("expected string property '{key}'")))?;
    let utf8 = val.into_utf8()?;
    Ok(utf8.as_str()?.to_owned())
}

fn get_opt_string_prop(obj: &JsObject, key: &str) -> Result<Option<String>> {
    if !obj.has_named_property(key)? {
        return Ok(None);
    }
    let val: JsUnknown = obj.get_named_property(key)?;
    if matches!(val.get_type()?, ValueType::Undefined | ValueType::Null) {
        return Ok(None);
    }
    let s = val.coerce_to_string()?;
    let utf8 = s.into_utf8()?;
    Ok(Some(utf8.as_str()?.to_owned()))
}

fn get_bool_prop(obj: &JsObject, key: &str) -> Result<bool> {
    let val: JsBoolean = obj
        .get_named_property(key)
        .map_err(|_| type_err(format!("expected boolean property '{key}'")))?;
    val.get_value()
}

fn get_opt_bool_prop(obj: &JsObject, key: &str) -> Result<bool> {
    if !obj.has_named_property(key)? {
        return Ok(false);
    }
    let val: JsUnknown = obj.get_named_property(key)?;
    if matches!(val.get_type()?, ValueType::Undefined | ValueType::Null) {
        return Ok(false);
    }
    val.coerce_to_bool()?.get_value()
}

fn get_obj_prop(obj: &JsObject, key: &str) -> Result<JsObject> {
    obj.get_named_property(key)
        .map_err(|_| type_err(format!("expected object property '{key}'")))
}

fn parse_i128_str(s: &str, context: &str) -> Result<i128> {
    s.parse::<i128>()
        .map_err(|_| type_err(format!("{context}: invalid i128 integer '{s}'")))
}

fn parse_int_expr(
    obj: &JsObject,
    depth: usize,
    max_depth: usize,
    remaining_nodes: &mut usize,
) -> Result<SymInt> {
    if depth >= max_depth {
        return Err(type_err(format!(
            "SMT integer expression depth exceeded maximum ({max_depth})"
        )));
    }
    if *remaining_nodes == 0 {
        return Err(type_err(format!(
            "SMT expression node count exceeded maximum ({MAX_JS_AST_NODES})"
        )));
    }
    *remaining_nodes -= 1;
    let op = get_string_prop(obj, "op")?;
    match op.as_str() {
        "var" => Ok(SymInt::var(get_string_prop(obj, "name")?)),
        "const" => {
            let s = get_string_prop(obj, "value")?;
            Ok(SymInt::constant(parse_i128_str(&s, "SymInt.const")?))
        }
        "neg" => {
            let a = parse_int_expr(
                &get_obj_prop(obj, "a")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            Ok(-a)
        }
        "add" => {
            let a = parse_int_expr(
                &get_obj_prop(obj, "a")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            let b = parse_int_expr(
                &get_obj_prop(obj, "b")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            Ok(a + b)
        }
        "sub" => {
            let a = parse_int_expr(
                &get_obj_prop(obj, "a")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            let b = parse_int_expr(
                &get_obj_prop(obj, "b")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            Ok(a - b)
        }
        "mul" => {
            let a = parse_int_expr(
                &get_obj_prop(obj, "a")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            let b = parse_int_expr(
                &get_obj_prop(obj, "b")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            Ok(a * b)
        }
        "div" => {
            let a = parse_int_expr(
                &get_obj_prop(obj, "a")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            let b = parse_int_expr(
                &get_obj_prop(obj, "b")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            Ok(a.div(b))
        }
        "mod" => {
            let a = parse_int_expr(
                &get_obj_prop(obj, "a")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            let b = parse_int_expr(
                &get_obj_prop(obj, "b")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            Ok(a.rem(b))
        }
        "min" => {
            let a = parse_int_expr(
                &get_obj_prop(obj, "a")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            let b = parse_int_expr(
                &get_obj_prop(obj, "b")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            Ok(SymInt::min(a, b))
        }
        "max" => {
            let a = parse_int_expr(
                &get_obj_prop(obj, "a")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            let b = parse_int_expr(
                &get_obj_prop(obj, "b")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            Ok(SymInt::max(a, b))
        }
        "ite" => {
            let c = parse_bool_expr(
                &get_obj_prop(obj, "cond")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            let t = parse_int_expr(
                &get_obj_prop(obj, "thenExpr")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            let e = parse_int_expr(
                &get_obj_prop(obj, "elseExpr")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            Ok(SymInt::ite(c, t, e))
        }
        other => Err(type_err(format!("unknown SymInt op '{other}'"))),
    }
}

fn parse_bool_expr(
    obj: &JsObject,
    depth: usize,
    max_depth: usize,
    remaining_nodes: &mut usize,
) -> Result<SymBool> {
    if depth >= max_depth {
        return Err(type_err(format!(
            "SMT boolean expression depth exceeded maximum ({max_depth})"
        )));
    }
    if *remaining_nodes == 0 {
        return Err(type_err(format!(
            "SMT expression node count exceeded maximum ({MAX_JS_AST_NODES})"
        )));
    }
    *remaining_nodes -= 1;
    let op = get_string_prop(obj, "op")?;
    match op.as_str() {
        "const" => Ok(SymBool::constant(get_bool_prop(obj, "value")?)),
        "not" => {
            let a = parse_bool_expr(
                &get_obj_prop(obj, "a")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            Ok(a.not())
        }
        "and" => {
            let a = parse_bool_expr(
                &get_obj_prop(obj, "a")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            let b = parse_bool_expr(
                &get_obj_prop(obj, "b")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            Ok(a.and(b))
        }
        "or" => {
            let a = parse_bool_expr(
                &get_obj_prop(obj, "a")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            let b = parse_bool_expr(
                &get_obj_prop(obj, "b")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            Ok(a.or(b))
        }
        "implies" => {
            let a = parse_bool_expr(
                &get_obj_prop(obj, "a")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            let b = parse_bool_expr(
                &get_obj_prop(obj, "b")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            Ok(a.implies(b))
        }
        "eq" | "ne" | "lt" | "le" | "gt" | "ge" => {
            let a = parse_int_expr(
                &get_obj_prop(obj, "a")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            let b = parse_int_expr(
                &get_obj_prop(obj, "b")?,
                depth + 1,
                max_depth,
                remaining_nodes,
            )?;
            Ok(match op.as_str() {
                "eq" => a.eq(b),
                "ne" => a.ne(b),
                "lt" => a.lt(b),
                "le" => a.le(b),
                "gt" => a.gt(b),
                "ge" => a.ge(b),
                _ => unreachable!(),
            })
        }
        other => Err(type_err(format!("unknown SymBool op '{other}'"))),
    }
}

fn parse_proof_spec(spec: &JsObject, max_depth: usize) -> Result<(SmtProof, usize)> {
    let mut proof = SmtProof::new();
    let mut remaining_nodes = MAX_JS_AST_NODES;

    let vars: JsObject = get_obj_prop(spec, "vars")?;
    let vars_len = vars.get_array_length()?;
    for i in 0..vars_len {
        let item: JsObject = vars.get_element(i)?;
        let name = get_string_prop(&item, "name")?;
        let is_bool = get_opt_bool_prop(&item, "isBool")?;
        if is_bool {
            proof = proof.bool_var(name);
        } else {
            let min_opt = get_opt_string_prop(&item, "min")?;
            let max_opt = get_opt_string_prop(&item, "max")?;
            match (min_opt, max_opt) {
                (Some(lo_s), Some(hi_s)) => {
                    let lo = parse_i128_str(&lo_s, "var min")?;
                    let hi = parse_i128_str(&hi_s, "var max")?;
                    proof = proof.var(name, lo, hi);
                }
                (None, None) => {
                    proof = proof.unbounded_var(name);
                }
                _ => {
                    return Err(type_err(
                        "variable declaration must specify both min and max, or neither",
                    ));
                }
            }
        }
    }

    let inits: JsObject = get_obj_prop(spec, "inits")?;
    let inits_len = inits.get_array_length()?;
    for i in 0..inits_len {
        let cond_obj: JsObject = inits.get_element(i)?;
        let cond = parse_bool_expr(&cond_obj, 0, max_depth, &mut remaining_nodes)?;
        proof = proof.init(cond);
    }

    if spec.has_named_property("assumptions")? {
        let assumptions_unk: JsUnknown = spec.get_named_property("assumptions")?;
        if !matches!(
            assumptions_unk.get_type()?,
            ValueType::Undefined | ValueType::Null
        ) {
            let assumptions: JsObject = spec.get_named_property("assumptions")?;
            let a_len = assumptions.get_array_length()?;
            for i in 0..a_len {
                let item: JsObject = assumptions.get_element(i)?;
                let name = get_string_prop(&item, "name")?;
                let cond = parse_bool_expr(
                    &get_obj_prop(&item, "cond")?,
                    0,
                    max_depth,
                    &mut remaining_nodes,
                )?;
                proof = proof.assume(name, cond);
            }
        }
    }

    let invariants: JsObject = get_obj_prop(spec, "invariants")?;
    let inv_len = invariants.get_array_length()?;
    for i in 0..inv_len {
        let item: JsObject = invariants.get_element(i)?;
        let name = get_string_prop(&item, "name")?;
        let cond = parse_bool_expr(
            &get_obj_prop(&item, "cond")?,
            0,
            max_depth,
            &mut remaining_nodes,
        )?;
        proof = proof.invariant(name, cond);
    }

    let transitions: JsObject = get_obj_prop(spec, "transitions")?;
    let tr_len = transitions.get_array_length()?;
    for i in 0..tr_len {
        let item: JsObject = transitions.get_element(i)?;
        let name = get_string_prop(&item, "name")?;
        let guard = parse_bool_expr(
            &get_obj_prop(&item, "guard")?,
            0,
            max_depth,
            &mut remaining_nodes,
        )?;
        let updates_arr: JsObject = get_obj_prop(&item, "updates")?;
        let up_len = updates_arr.get_array_length()?;
        let mut updates = Vec::with_capacity(up_len as usize);
        for j in 0..up_len {
            let up: JsObject = updates_arr.get_element(j)?;
            let var_name = get_string_prop(&up, "name")?;
            let expr = parse_int_expr(
                &get_obj_prop(&up, "expr")?,
                0,
                max_depth,
                &mut remaining_nodes,
            )?;
            updates.push((var_name, expr));
        }
        let mut params = Vec::new();
        if item.has_named_property("params")? {
            let params_unk: JsUnknown = item.get_named_property("params")?;
            if !matches!(
                params_unk.get_type()?,
                ValueType::Undefined | ValueType::Null
            ) {
                let params_arr: JsObject = item.get_named_property("params")?;
                let p_len = params_arr.get_array_length()?;
                for j in 0..p_len {
                    let p: JsObject = params_arr.get_element(j)?;
                    let p_name = get_string_prop(&p, "name")?;
                    let min_opt = get_opt_string_prop(&p, "min")?;
                    let max_opt = get_opt_string_prop(&p, "max")?;
                    let bounds = match (min_opt, max_opt) {
                        (Some(lo_s), Some(hi_s)) => {
                            let lo = parse_i128_str(&lo_s, "param min")?;
                            let hi = parse_i128_str(&hi_s, "param max")?;
                            Some((lo, hi))
                        }
                        (None, None) => None,
                        _ => {
                            return Err(type_err(
                                "transition parameter must specify both min and max, or neither",
                            ));
                        }
                    };
                    params.push((p_name, bounds));
                }
            }
        }
        proof = proof.transition_with_params(name, params, guard, updates);
    }

    Ok((proof, tr_len as usize))
}

fn convert_report(report: &SmtReport) -> JsSmtReport {
    let (status, method, phase, invariant, reason, counterexample) = match &report.outcome {
        SmtOutcome::Proved { method } => (
            "proved".to_string(),
            Some((*method).to_string()),
            None,
            None,
            None,
            None,
        ),
        SmtOutcome::Counterexample {
            phase,
            invariant,
            values,
            method,
        } => (
            "counterexample".to_string(),
            Some((*method).to_string()),
            Some(phase.clone()),
            Some(invariant.clone()),
            None,
            Some(
                values
                    .iter()
                    .map(|(k, v)| JsSmtCounterexampleEntry {
                        name: k.clone(),
                        value: v.to_string(),
                    })
                    .collect(),
            ),
        ),
        SmtOutcome::Vacuous { reason } => (
            "vacuous".to_string(),
            None,
            Some("init".to_string()),
            None,
            Some(reason.clone()),
            None,
        ),
        SmtOutcome::Unknown {
            phase,
            invariant,
            reason,
        } => (
            "unknown".to_string(),
            None,
            Some(phase.clone()),
            Some(invariant.clone()),
            Some(reason.clone()),
            None,
        ),
        _ => ("unknown".to_string(), None, None, None, None, None),
    };

    JsSmtReport {
        status,
        is_proved: report.is_proved(),
        is_counterexample: report.is_counterexample(),
        is_inductive_step: report.is_inductive_step(),
        is_vacuous: report.is_vacuous(),
        is_unknown: report.is_unknown(),
        method,
        phase,
        invariant,
        reason,
        counterexample,
        obligations_checked: report.obligations_checked as u32,
        elapsed_ms: report.elapsed_ms as f64,
        assumptions: report.assumptions().to_vec(),
        pretty: report.format_pretty(),
        compact: report.format_compact(),
        json: report.format_json(),
    }
}

#[napi]
pub fn smt_verify_raw(
    spec: JsObject,
    backend_kind: String,
    backend_bin: Option<String>,
    timeout_ms: Option<f64>,
    heuristic_probes: Option<u32>,
    rng_seed: Option<String>,
) -> Result<JsSmtReport> {
    let (proof, _) = parse_proof_spec(&spec, MAX_JS_AST_DEPTH)?;

    let mut config = SmtConfig::default();
    if let Some(t) = timeout_ms {
        if !t.is_finite() || t < 0.0 || t > (u64::MAX as f64) {
            return Err(type_err("timeoutMs must be a non-negative finite integer"));
        }
        config = config.with_timeout_ms(t as u64);
    }
    if let Some(p) = heuristic_probes {
        config = config.with_heuristic_probes(p as usize);
    }
    if let Some(seed_s) = rng_seed {
        let seed = seed_s
            .parse::<u64>()
            .map_err(|_| type_err(format!("rngSeed must be a u64 integer, got '{seed_s}'")))?;
        config = config.with_rng_seed(seed);
    }

    let report = match backend_kind.as_str() {
        "builtin" | "built-in" => proof.verify_with(&BuiltIn, config),
        "z3" => {
            let z3 = match backend_bin {
                Some(bin) => Z3::with_binary(bin),
                None => Z3::default(),
            };
            proof.verify_with(&z3, config)
        }
        "cvc5" => {
            let cvc5 = match backend_bin {
                Some(bin) => Cvc5::with_binary(bin),
                None => Cvc5::default(),
            };
            proof.verify_with(&cvc5, config)
        }
        other => {
            return Err(type_err(format!(
                "unknown SMT backend '{other}'; expected 'builtin', 'z3', or 'cvc5'"
            )));
        }
    };

    Ok(convert_report(&report))
}

#[napi]
pub fn smt_to_smtlib2_base_raw(spec: JsObject) -> Result<String> {
    let (proof, _) = parse_proof_spec(&spec, MAX_SMTLIB_AST_DEPTH)?;
    Ok(proof.to_smtlib2_base())
}

#[napi]
pub fn smt_to_smtlib2_step_raw(spec: JsObject, transition_idx: u32) -> Result<String> {
    let (proof, tr_len) = parse_proof_spec(&spec, MAX_SMTLIB_AST_DEPTH)?;
    let idx = transition_idx as usize;
    if idx >= tr_len {
        return Err(Error::new(
            Status::InvalidArg,
            format!("transitionIdx {idx} out of range (have {tr_len} transitions)"),
        ));
    }
    Ok(proof.to_smtlib2_step(idx))
}

#[napi]
pub fn smt_default_binary_raw(solver: String) -> Result<String> {
    match solver.as_str() {
        "z3" => Ok(Z3::default().binary().to_string()),
        "cvc5" => Ok(Cvc5::default().binary().to_string()),
        other => Err(type_err(format!("unknown external SMT solver '{other}'"))),
    }
}

#[napi]
pub fn smt_cached_binary_path_raw(solver: String) -> Result<Option<String>> {
    match solver.as_str() {
        "z3" => Ok(Z3::cached_binary_path().map(|p| p.to_string_lossy().into_owned())),
        "cvc5" => Ok(Cvc5::cached_binary_path().map(|p| p.to_string_lossy().into_owned())),
        other => Err(type_err(format!("unknown external SMT solver '{other}'"))),
    }
}

#[napi]
pub fn smt_ensure_installed_raw(solver: String) -> Result<String> {
    match solver.as_str() {
        "z3" => Z3::ensure_installed()
            .map(|z| z.binary().to_string())
            .map_err(|e| Error::new(Status::GenericFailure, e)),
        "cvc5" => Cvc5::ensure_installed()
            .map(|c| c.binary().to_string())
            .map_err(|e| Error::new(Status::GenericFailure, e)),
        other => Err(type_err(format!("unknown external SMT solver '{other}'"))),
    }
}

fn convert_var_entries(vars: &BTreeMap<String, i64>) -> Vec<JsSmtCounterexampleEntry> {
    vars.iter()
        .map(|(k, v)| JsSmtCounterexampleEntry {
            name: k.clone(),
            value: v.to_string(),
        })
        .collect()
}

fn convert_conformance_report(report: &ConformanceReport) -> JsConformanceReport {
    let mismatch = report.mismatch.as_ref().map(|m| JsConformanceMismatch {
        reason: m.reason.clone(),
        transition: m.transition.clone(),
        concrete_state: m.concrete_state.clone(),
        concrete_event: m.concrete_event.clone(),
        pre_vars: convert_var_entries(&m.pre_vars),
        post_vars: m.post_vars.as_ref().map(convert_var_entries),
    });
    JsConformanceReport {
        ok: report.ok,
        states_checked: report.states_checked as u32,
        transitions_checked: report.transitions_checked as u32,
        exhaustive: report.exhaustive,
        mismatch,
        pretty: report.format_pretty(),
    }
}

fn parse_var_entries_array(arr: &JsObject, context: &str) -> Result<BTreeMap<String, i64>> {
    let len = arr.get_array_length()?;
    let mut map = BTreeMap::new();
    for i in 0..len {
        let entry: JsObject = arr.get_element(i)?;
        let name = get_string_prop(&entry, "name")?;
        let val_str = get_string_prop(&entry, "value")?;
        let val = val_str.parse::<i64>().map_err(|_| {
            type_err(format!(
                "{context}[{name:?}]: expected integer within i64 range, got '{val_str}'"
            ))
        })?;
        map.insert(name, val);
    }
    Ok(map)
}

fn call_extract_vars(
    env: &Env,
    extract_fn: &JsFunction,
    state_id: u32,
    context: &str,
) -> Result<BTreeMap<String, i64>> {
    let id_js = env.create_uint32(state_id)?.into_unknown();
    let res: JsUnknown = extract_fn.call(None, &[id_js])?;
    let arr: JsObject = res.coerce_to_object()?;
    parse_var_entries_array(&arr, context)
}

fn call_describe_state(env: &Env, describe_fn: &JsFunction, state_id: u32) -> Result<String> {
    let id_js = env.create_uint32(state_id)?.into_unknown();
    let res: JsUnknown = describe_fn.call(None, &[id_js])?;
    let s = res.coerce_to_string()?;
    let utf8 = s.into_utf8()?;
    Ok(utf8.as_str()?.to_owned())
}

#[napi]
#[allow(clippy::too_many_arguments)]
pub fn smt_check_conformance_raw(
    env: Env,
    spec: JsObject,
    max_states: u32,
    init_key: String,
    init_desc: String,
    extract_fn: JsFunction,
    expand_fn: JsFunction,
    describe_fn: JsFunction,
) -> Result<JsConformanceReport> {
    let (proof, _) = parse_proof_spec(&spec, MAX_JS_AST_DEPTH)?;
    let max_states = max_states as usize;

    let checker = match ConformanceChecker::new(&proof, &init_desc) {
        Ok(c) => c,
        Err(mismatch) => {
            return Ok(convert_conformance_report(&ConformanceReport {
                ok: false,
                states_checked: 0,
                transitions_checked: 0,
                exhaustive: false,
                mismatch: Some(*mismatch),
            }));
        }
    };

    if max_states == 0 {
        return Ok(convert_conformance_report(&ConformanceReport {
            ok: true,
            states_checked: 0,
            transitions_checked: 0,
            exhaustive: false,
            mismatch: None,
        }));
    }

    let v0 = call_extract_vars(&env, &extract_fn, 0, "extract(init)")?;
    if let Err(mismatch) = checker.check_init(&init_desc, &v0) {
        return Ok(convert_conformance_report(&ConformanceReport {
            ok: false,
            states_checked: 1,
            transitions_checked: 0,
            exhaustive: false,
            mismatch: Some(*mismatch),
        }));
    }

    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(u32, Option<BTreeMap<String, i64>>)> = VecDeque::new();
    visited.insert(init_key);
    queue.push_back((0, Some(v0)));

    let mut states_checked = 1usize;
    let mut transitions_checked = 0usize;
    let mut hit_limit = false;

    while let Some((state_id, mut cached_v_s)) = queue.pop_front() {
        let id_js = env.create_uint32(state_id)?.into_unknown();
        let steps_unknown: JsUnknown = expand_fn.call(None, &[id_js])?;
        let steps_arr: JsObject = steps_unknown.coerce_to_object()?;
        let step_count = steps_arr.get_array_length()?;

        for idx in 0..step_count {
            let step: JsObject = steps_arr.get_element(idx)?;
            let next_id: u32 = step.get_named_property("nextStateId")?;
            let next_key = get_string_prop(&step, "nextKey")?;
            let tx_name = get_opt_string_prop(&step, "txName")?;

            let mut extracted_next: Option<BTreeMap<String, i64>> = None;

            if let Some(tx_name) = tx_name {
                let v_s = match &mut cached_v_s {
                    Some(v) => v,
                    None => cached_v_s.insert(call_extract_vars(
                        &env,
                        &extract_fn,
                        state_id,
                        "extract(state)",
                    )?),
                };
                let params_arr: JsObject = get_obj_prop(&step, "params")?;
                let params = parse_var_entries_array(&params_arr, "mapEvent params")?;
                let v_next = call_extract_vars(&env, &extract_fn, next_id, "extract(nextState)")?;
                let pre_desc = call_describe_state(&env, &describe_fn, state_id)?;
                let event_desc = get_string_prop(&step, "eventDesc")?;

                if let Err(mismatch) =
                    checker.check_step(&pre_desc, &event_desc, &tx_name, &params, v_s, &v_next)
                {
                    return Ok(convert_conformance_report(&ConformanceReport {
                        ok: false,
                        states_checked,
                        transitions_checked,
                        exhaustive: false,
                        mismatch: Some(*mismatch),
                    }));
                }
                transitions_checked += 1;
                extracted_next = Some(v_next);
            }

            if !visited.contains(&next_key) {
                if visited.len() < max_states {
                    visited.insert(next_key);
                    states_checked += 1;
                    queue.push_back((next_id, extracted_next));
                } else {
                    hit_limit = true;
                }
            }
        }
    }

    Ok(convert_conformance_report(&ConformanceReport {
        ok: true,
        states_checked,
        transitions_checked,
        exhaustive: !hit_limit && queue.is_empty(),
        mismatch: None,
    }))
}
