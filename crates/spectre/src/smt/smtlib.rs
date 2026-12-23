use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use super::expr::{BoolExpr, CmpOp, IntExpr, eval_const_int};
use super::proof::SmtBackend;

pub(super) fn quote_smt_ident(name: &str) -> String {
    format!("|{name}|")
}

pub(super) fn fmt_smt_int(val: i128) -> String {
    if val < 0 {
        format!("(- {})", val.unsigned_abs())
    } else {
        val.to_string()
    }
}

pub(super) fn fresh_temp_prefix<'a>(declared_names: impl IntoIterator<Item = &'a str>) -> String {
    let names: Vec<&str> = declared_names.into_iter().collect();
    let mut prefix = String::from("__spectre_tmp_");
    while names
        .iter()
        .any(|name| *name == prefix || name.starts_with(prefix.as_str()))
    {
        prefix.push('_');
    }
    prefix
}

pub(super) fn fmt_smt_int_expr(
    expr: &IntExpr,
    rename: Option<&BTreeMap<String, String>>,
    temp_prefix: &str,
) -> String {
    let mut next_temp = 0usize;
    fmt_smt_int_expr_inner(expr, rename, temp_prefix, &mut next_temp)
}

fn is_smt_int_leaf(expr: &IntExpr) -> bool {
    matches!(expr, IntExpr::Var(_) | IntExpr::Const(_))
}

fn fmt_smt_min_max(
    cmp: &str,
    a: &IntExpr,
    b: &IntExpr,
    rename: Option<&BTreeMap<String, String>>,
    temp_prefix: &str,
    next_temp: &mut usize,
) -> String {
    let fa = fmt_smt_int_expr_inner(a, rename, temp_prefix, next_temp);
    let fb = fmt_smt_int_expr_inner(b, rename, temp_prefix, next_temp);
    let bind_a = !is_smt_int_leaf(a);
    let bind_b = !is_smt_int_leaf(b);
    match (bind_a, bind_b) {
        (false, false) => format!("(ite ({cmp} {fa} {fb}) {fa} {fb})"),
        (true, false) => {
            let ta = format!("{temp_prefix}{}", *next_temp);
            *next_temp += 1;
            format!("(let (({ta} {fa})) (ite ({cmp} {ta} {fb}) {ta} {fb}))")
        }
        (false, true) => {
            let tb = format!("{temp_prefix}{}", *next_temp);
            *next_temp += 1;
            format!("(let (({tb} {fb})) (ite ({cmp} {fa} {tb}) {fa} {tb}))")
        }
        (true, true) => {
            let ta = format!("{temp_prefix}{}", *next_temp);
            *next_temp += 1;
            let tb = format!("{temp_prefix}{}", *next_temp);
            *next_temp += 1;
            format!("(let (({ta} {fa}) ({tb} {fb})) (ite ({cmp} {ta} {tb}) {ta} {tb}))")
        }
    }
}

fn fmt_smt_int_expr_inner(
    expr: &IntExpr,
    rename: Option<&BTreeMap<String, String>>,
    temp_prefix: &str,
    next_temp: &mut usize,
) -> String {
    if let Some(c) = eval_const_int(expr) {
        return fmt_smt_int(c);
    }
    match expr {
        IntExpr::Var(name) => rename
            .and_then(|m| m.get(name))
            .cloned()
            .unwrap_or_else(|| quote_smt_ident(name)),
        IntExpr::Const(c) => fmt_smt_int(*c),
        IntExpr::Neg(a) => format!(
            "(- {})",
            fmt_smt_int_expr_inner(a, rename, temp_prefix, next_temp)
        ),
        IntExpr::Add(a, b) => format!(
            "(+ {} {})",
            fmt_smt_int_expr_inner(a, rename, temp_prefix, next_temp),
            fmt_smt_int_expr_inner(b, rename, temp_prefix, next_temp)
        ),
        IntExpr::Sub(a, b) => format!(
            "(- {} {})",
            fmt_smt_int_expr_inner(a, rename, temp_prefix, next_temp),
            fmt_smt_int_expr_inner(b, rename, temp_prefix, next_temp)
        ),
        IntExpr::Mul(a, b) => format!(
            "(* {} {})",
            fmt_smt_int_expr_inner(a, rename, temp_prefix, next_temp),
            fmt_smt_int_expr_inner(b, rename, temp_prefix, next_temp)
        ),
        IntExpr::Min(a, b) => fmt_smt_min_max("<=", a, b, rename, temp_prefix, next_temp),
        IntExpr::Max(a, b) => fmt_smt_min_max(">=", a, b, rename, temp_prefix, next_temp),
        IntExpr::Ite(c, t, e) => format!(
            "(ite {} {} {})",
            fmt_smt_bool_inner(c, rename, temp_prefix, next_temp),
            fmt_smt_int_expr_inner(t, rename, temp_prefix, next_temp),
            fmt_smt_int_expr_inner(e, rename, temp_prefix, next_temp)
        ),
    }
}

pub(super) fn fmt_smt_bool(
    expr: &BoolExpr,
    rename: Option<&BTreeMap<String, String>>,
    temp_prefix: &str,
) -> String {
    let mut next_temp = 0usize;
    fmt_smt_bool_inner(expr, rename, temp_prefix, &mut next_temp)
}

fn fmt_smt_bool_inner(
    expr: &BoolExpr,
    rename: Option<&BTreeMap<String, String>>,
    temp_prefix: &str,
    next_temp: &mut usize,
) -> String {
    match expr {
        BoolExpr::Const(true) => "true".to_string(),
        BoolExpr::Const(false) => "false".to_string(),
        BoolExpr::Not(a) => format!(
            "(not {})",
            fmt_smt_bool_inner(a, rename, temp_prefix, next_temp)
        ),
        BoolExpr::And(a, b) => format!(
            "(and {} {})",
            fmt_smt_bool_inner(a, rename, temp_prefix, next_temp),
            fmt_smt_bool_inner(b, rename, temp_prefix, next_temp)
        ),
        BoolExpr::Or(a, b) => format!(
            "(or {} {})",
            fmt_smt_bool_inner(a, rename, temp_prefix, next_temp),
            fmt_smt_bool_inner(b, rename, temp_prefix, next_temp)
        ),
        BoolExpr::Implies(a, b) => format!(
            "(=> {} {})",
            fmt_smt_bool_inner(a, rename, temp_prefix, next_temp),
            fmt_smt_bool_inner(b, rename, temp_prefix, next_temp)
        ),
        BoolExpr::Cmp(op, a, b) => {
            let fa = fmt_smt_int_expr_inner(a, rename, temp_prefix, next_temp);
            let fb = fmt_smt_int_expr_inner(b, rename, temp_prefix, next_temp);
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

pub(super) fn fmt_smt_conjunction(
    exprs: &[&BoolExpr],
    rename: Option<&BTreeMap<String, String>>,
    temp_prefix: &str,
) -> String {
    match exprs.len() {
        0 => "true".to_string(),
        1 => fmt_smt_bool(exprs[0], rename, temp_prefix),
        _ => {
            let mut s = String::from("(and");
            for e in exprs {
                let _ = write!(s, " {}", fmt_smt_bool(e, rename, temp_prefix));
            }
            s.push(')');
            s
        }
    }
}

// ============================================================================
// Stage 3: External SMT-LIB2 Subprocess Execution & Model Parsing
// ============================================================================

pub(super) fn resolve_solver(backend: &SmtBackend) -> Option<(String, Vec<String>, &'static str)> {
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

pub(super) enum ExternalResult {
    Unsat,
    Sat(BTreeMap<String, i128>),
    Unknown(String),
}

pub(super) fn run_external_solver(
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

    // Write SMT-LIB2 script on a dedicated thread so a non-reading solver can
    // never deadlock the main thread before the deadline loop runs.
    if let Some(mut stdin) = child.stdin.take() {
        let script_bytes = script.as_bytes().to_vec();
        thread::spawn(move || {
            let _ = stdin.write_all(&script_bytes);
            let _ = stdin.flush();
            // `stdin` is dropped here, closing the pipe so the solver sees EOF.
        });
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (stdout_tx, stdout_rx) = mpsc::channel();
    let (stderr_tx, stderr_rx) = mpsc::channel();

    thread::spawn(move || {
        let mut buf = String::new();
        if let Some(mut out) = stdout_pipe {
            let _ = out.read_to_string(&mut buf);
        }
        let _ = stdout_tx.send(buf);
    });
    thread::spawn(move || {
        let mut buf = String::new();
        if let Some(mut err) = stderr_pipe {
            let _ = err.read_to_string(&mut buf);
        }
        let _ = stderr_tx.send(buf);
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

    // Even after the child exits, a grandchild process may have inherited the
    // stdout/stderr pipes. Bound waiting on the reader channels by `deadline`
    // instead of blocking indefinitely on `.join()`.
    let stdout = match stdout_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(s) => s,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            return ExternalResult::Unknown(format!(
                "timed out waiting for stdout from external solver '{program}'"
            ));
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => String::new(),
    };
    let stderr = match stderr_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(s) => s,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            return ExternalResult::Unknown(format!(
                "timed out waiting for stderr from external solver '{program}'"
            ));
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => String::new(),
    };

    parse_solver_output(&stdout, &stderr, declared_vars)
}

fn parse_solver_output(
    stdout: &str,
    stderr: &str,
    declared_vars: &BTreeSet<String>,
) -> ExternalResult {
    let mut lines = stdout.lines().peekable();
    let mut first_line = None;
    let mut status_token = None;
    let mut rest = String::new();

    for line in lines.by_ref() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            continue;
        }
        if status_token.is_none() {
            first_line = Some(trimmed.to_string());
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
        Some(_) => {
            let line = first_line.as_deref().unwrap_or("");
            let detail = if stderr.trim().is_empty() {
                format!("unexpected solver output: {line}")
            } else {
                format!(
                    "unexpected solver output: {line} (stderr: {})",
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
            let raw_name = &tokens[i + 1];
            let name = raw_name
                .strip_prefix('|')
                .and_then(|s| s.strip_suffix('|'))
                .unwrap_or(raw_name);
            // Expect: define-fun <name> ( ) Int <val-expr>
            if tokens[i + 2] == "(" && tokens[i + 3] == ")" && tokens[i + 4] == "Int" {
                if let Some((val, consumed)) = parse_int_tokens(&tokens[i + 5..]) {
                    if declared_vars.contains(name) {
                        values.insert(name.to_string(), val);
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
    let mut in_quoted = false;

    for ch in text.chars() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
            }
            continue;
        }
        if in_quoted {
            cur.push(ch);
            if ch == '|' {
                tokens.push(std::mem::take(&mut cur));
                in_quoted = false;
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
            '|' => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
                cur.push('|');
                in_quoted = true;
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
        if tokens.len() >= 4 && tokens[1] == "-" && tokens[3] == ")" {
            if let Ok(v) = tokens[2].parse::<u128>() {
                let neg = if v == (i128::MAX as u128) + 1 {
                    i128::MIN
                } else if v <= i128::MAX as u128 {
                    -(v as i128)
                } else {
                    return None;
                };
                return Some((neg, 4));
            }
        }
        if tokens.len() >= 3 && tokens[2] == ")" {
            if let Ok(v) = tokens[1].parse::<i128>() {
                return Some((v, 3));
            }
        }
    }
    None
}
