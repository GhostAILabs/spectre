use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use super::expr::{BoolExpr, CmpOp, IntExpr, eval_const_int};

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
        IntExpr::Div(a, b) => format!(
            "(div {} {})",
            fmt_smt_int_expr_inner(a, rename, temp_prefix, next_temp),
            fmt_smt_int_expr_inner(b, rename, temp_prefix, next_temp)
        ),
        IntExpr::Mod(a, b) => format!(
            "(mod {} {})",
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

pub(super) enum ExternalResult {
    Unsat,
    Sat(BTreeMap<String, i128>),
    Unknown(String),
}

type StdinWriteReq = (Vec<u8>, Option<mpsc::Sender<std::io::Result<()>>>);

/// Persistent incremental SMT-LIB2 solver subprocess reused across multiple
/// proof obligations via `(push 1) ... (check-sat) (get-value ...) (pop 1)`.
///
/// Uses a dedicated writer thread for stdin so writes never block past the
/// wall-clock deadline (or during `Drop`), drains stderr reliably on early exit,
/// and guarantees clean kill-and-reap teardown with zero zombie processes.
pub(super) struct PersistentSolverSession {
    program: String,
    child: Child,
    stdin_tx: Option<mpsc::Sender<StdinWriteReq>>,
    stdout_rx: mpsc::Receiver<std::io::Result<String>>,
    stderr_buf: Arc<Mutex<String>>,
    stderr_done_rx: mpsc::Receiver<String>,
    alive: bool,
}

impl PersistentSolverSession {
    /// Spawn a persistent SMT-LIB2 solver and initialize its logic and options.
    pub(super) fn spawn(
        program: &str,
        args: &[&str],
        logic: &str,
        deadline: Instant,
    ) -> Result<Self, String> {
        if Instant::now() >= deadline {
            return Err("timed out before launching external solver".to_string());
        }

        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format_spawn_error(program, &e))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| format!("failed to open stdin for solver '{program}'"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| format!("failed to open stdout for solver '{program}'"))?;
        let stderr = child.stderr.take();

        let (stdin_tx, stdin_rx) = mpsc::channel::<StdinWriteReq>();
        thread::spawn(move || {
            let mut stdin = stdin;
            while let Ok((bytes, ack)) = stdin_rx.recv() {
                let res = stdin.write_all(&bytes).and_then(|()| stdin.flush());
                let ok = res.is_ok();
                if let Some(tx) = ack {
                    let _ = tx.send(res);
                }
                if !ok {
                    break;
                }
            }
        });

        let (stdout_tx, stdout_rx) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if stdout_tx.send(Ok(line)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = stdout_tx.send(Err(e));
                        break;
                    }
                }
            }
        });

        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let stderr_buf_clone = Arc::clone(&stderr_buf);
        let (stderr_done_tx, stderr_done_rx) = mpsc::channel();
        thread::spawn(move || {
            const MAX_STDERR_BYTES: usize = 8192;
            if let Some(mut err) = stderr {
                let mut chunk = [0u8; 1024];
                loop {
                    match err.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let mut guard =
                                stderr_buf_clone.lock().unwrap_or_else(|e| e.into_inner());
                            if guard.len() < MAX_STDERR_BYTES {
                                let remaining = MAX_STDERR_BYTES - guard.len();
                                let text = String::from_utf8_lossy(&chunk[..n.min(remaining)]);
                                guard.push_str(&text);
                            }
                        }
                    }
                }
            }
            let final_stderr = stderr_buf_clone
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let _ = stderr_done_tx.send(final_stderr);
        });

        let mut session = Self {
            program: program.to_string(),
            child,
            stdin_tx: Some(stdin_tx),
            stdout_rx,
            stderr_buf,
            stderr_done_rx,
            alive: true,
        };

        let header = format!("(set-option :produce-models true)\n(set-logic {logic})\n");
        if let Err(reason) = session.write_and_flush(&header, deadline) {
            return Err(format!("failed to initialize solver '{program}': {reason}"));
        }

        Ok(session)
    }

    fn stderr_snapshot(&self) -> String {
        self.stderr_buf
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn stderr_drained(&self, deadline: Instant) -> String {
        let wait = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(200));
        match self.stderr_done_rx.recv_timeout(wait) {
            Ok(full) => full,
            Err(_) => self.stderr_snapshot(),
        }
    }

    fn write_and_flush(&mut self, data: &str, deadline: Instant) -> Result<(), String> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            self.alive = false;
            self.stdin_tx = None;
            return Err(format!(
                "timed out waiting for external solver '{}'",
                self.program
            ));
        }
        let Some(stdin_tx) = self.stdin_tx.as_ref() else {
            self.alive = false;
            return Err(format!("solver '{}' stdin closed", self.program));
        };
        let (ack_tx, ack_rx) = mpsc::channel();
        if stdin_tx
            .send((data.as_bytes().to_vec(), Some(ack_tx)))
            .is_err()
        {
            self.alive = false;
            self.stdin_tx = None;
            let stderr = self.stderr_drained(deadline);
            return Err(if stderr.trim().is_empty() {
                format!("solver '{}' stdin writer closed unexpectedly", self.program)
            } else {
                format!("solver '{}' failed: {}", self.program, stderr.trim())
            });
        }
        match ack_rx.recv_timeout(remaining) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                self.alive = false;
                self.stdin_tx = None;
                let stderr = self.stderr_drained(deadline);
                Err(if stderr.trim().is_empty() {
                    format!("failed writing to solver '{}': {e}", self.program)
                } else {
                    format!(
                        "failed writing to solver '{}': {e} (stderr: {})",
                        self.program,
                        stderr.trim()
                    )
                })
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.alive = false;
                self.stdin_tx = None;
                Err(format!(
                    "timed out waiting for external solver '{}'",
                    self.program
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.alive = false;
                self.stdin_tx = None;
                let stderr = self.stderr_drained(deadline);
                Err(if stderr.trim().is_empty() {
                    format!("solver '{}' closed stdin unexpectedly", self.program)
                } else {
                    format!("solver '{}' failed: {}", self.program, stderr.trim())
                })
            }
        }
    }

    fn recv_line_until(&mut self, deadline: Instant) -> Result<Option<String>, String> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            self.alive = false;
            return Err(format!(
                "timed out waiting for external solver '{}'",
                self.program
            ));
        }
        match self.stdout_rx.recv_timeout(remaining) {
            Ok(Ok(line)) => Ok(Some(line)),
            Ok(Err(e)) => {
                self.alive = false;
                Err(format!(
                    "error reading stdout from solver '{}': {e}",
                    self.program
                ))
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.alive = false;
                Err(format!(
                    "timed out waiting for external solver '{}'",
                    self.program
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.alive = false;
                Ok(None)
            }
        }
    }

    /// Execute a single proof obligation inside `(push 1) ... (check-sat)` /
    /// `(get-value (...))` / `(pop 1)`.
    ///
    /// `body` must contain only `(declare-const ...)` and `(assert ...)`
    /// commands (no `(set-logic ...)`, `(check-sat)`, or `(get-model)`).
    pub(super) fn check_obligation(
        &mut self,
        body: &str,
        declared_vars: &BTreeSet<String>,
        deadline: Instant,
    ) -> ExternalResult {
        if !self.alive {
            return ExternalResult::Unknown(format!(
                "persistent solver session '{}' is no longer active",
                self.program
            ));
        }
        if Instant::now() >= deadline {
            self.alive = false;
            return ExternalResult::Unknown(format!(
                "timed out waiting for external solver '{}'",
                self.program
            ));
        }

        let mut payload = String::with_capacity(body.len() + 32);
        payload.push_str("(push 1)\n");
        payload.push_str(body);
        if !payload.ends_with('\n') {
            payload.push('\n');
        }
        payload.push_str("(check-sat)\n");

        if let Err(reason) = self.write_and_flush(&payload, deadline) {
            return ExternalResult::Unknown(reason);
        }

        // Read until we get the first non-empty, non-comment status line.
        let status_line = loop {
            match self.recv_line_until(deadline) {
                Ok(Some(line)) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with(';') {
                        continue;
                    }
                    break trimmed.to_string();
                }
                Ok(None) => {
                    let stderr = self.stderr_drained(deadline);
                    let detail = if stderr.trim().is_empty() {
                        "solver produced empty output".to_string()
                    } else {
                        format!("solver failed: {}", stderr.trim())
                    };
                    return ExternalResult::Unknown(detail);
                }
                Err(reason) => return ExternalResult::Unknown(reason),
            }
        };

        let status_token = status_line.split_whitespace().next().unwrap_or("");
        match status_token {
            "unsat" => {
                if let Err(reason) = self.write_and_flush("(pop 1)\n", deadline) {
                    return ExternalResult::Unknown(reason);
                }
                ExternalResult::Unsat
            }
            "unknown" => {
                let _ = self.write_and_flush("(pop 1)\n", deadline);
                ExternalResult::Unknown("solver returned unknown".to_string())
            }
            "sat" => {
                let values = if declared_vars.is_empty() {
                    BTreeMap::new()
                } else {
                    let mut get_val = String::from("(get-value (");
                    for (idx, var) in declared_vars.iter().enumerate() {
                        if idx > 0 {
                            get_val.push(' ');
                        }
                        get_val.push_str(&quote_smt_ident(var));
                    }
                    get_val.push_str("))\n");
                    if let Err(reason) = self.write_and_flush(&get_val, deadline) {
                        return ExternalResult::Unknown(reason);
                    }
                    match self.read_balanced_sexp(deadline) {
                        Ok(sexp) => parse_smtlib2_get_value(&sexp, declared_vars),
                        Err(reason) => return ExternalResult::Unknown(reason),
                    }
                };
                let _ = self.write_and_flush("(pop 1)\n", deadline);
                ExternalResult::Sat(values)
            }
            _ => {
                self.alive = false;
                let stderr = self.stderr_drained(deadline);
                let detail = if stderr.trim().is_empty() {
                    format!("unexpected solver output: {status_line}")
                } else {
                    format!(
                        "unexpected solver output: {status_line} (stderr: {})",
                        stderr.trim()
                    )
                };
                ExternalResult::Unknown(detail)
            }
        }
    }

    fn read_balanced_sexp(&mut self, deadline: Instant) -> Result<String, String> {
        let mut buf = String::new();
        let mut depth: i32 = 0;
        let mut seen_open = false;
        let mut in_quoted = false;
        let mut in_string = false;

        loop {
            let Some(line) = self.recv_line_until(deadline)? else {
                if seen_open && depth == 0 {
                    return Ok(buf);
                }
                return Err(format!(
                    "solver '{}' closed stdout while reading model",
                    self.program
                ));
            };

            let mut chars = line.chars().peekable();
            while let Some(ch) = chars.next() {
                if in_quoted {
                    if ch == '|' {
                        in_quoted = false;
                    }
                    continue;
                }
                if in_string {
                    if ch == '"' {
                        if chars.peek() == Some(&'"') {
                            let _ = chars.next();
                        } else {
                            in_string = false;
                        }
                    }
                    continue;
                }
                match ch {
                    ';' => break,
                    '|' => in_quoted = true,
                    '"' => in_string = true,
                    '(' => {
                        seen_open = true;
                        depth += 1;
                    }
                    ')' => {
                        depth -= 1;
                    }
                    _ => {}
                }
            }

            buf.push_str(&line);
            if seen_open && depth <= 0 {
                return Ok(buf);
            }
        }
    }
}

impl Drop for PersistentSolverSession {
    fn drop(&mut self) {
        if self.alive {
            if let Some(stdin_tx) = self.stdin_tx.take() {
                // Non-blocking send to the writer thread so Drop can never stall
                // on a full stdin pipe; dropping `stdin_tx` closes the channel.
                let _ = stdin_tx.send((b"(exit)\n".to_vec(), None));
            }
            // Give a healthy solver a brief grace window to exit cleanly on `(exit)` / EOF,
            // then forcibly kill & reap so zero zombie processes remain.
            let grace_deadline = Instant::now() + Duration::from_millis(50);
            loop {
                match self.child.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) => {
                        if Instant::now() >= grace_deadline {
                            let _ = self.child.kill();
                            let _ = self.child.wait();
                            return;
                        }
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => {
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        return;
                    }
                }
            }
        } else {
            // Session already timed out or errored: immediately drop stdin channel
            // and kill & reap the child (which also unblocks any stalled writer thread).
            self.stdin_tx = None;
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn format_spawn_error(program: &str, e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::NotFound && program == "z3" {
        return "z3 not found on PATH; call `Z3::ensure_installed()`, install z3 (e.g. `brew install z3` or `apt install z3`), or fall back to VerifyConfig::fuzz(...)"
            .to_string();
    }
    if e.kind() == std::io::ErrorKind::NotFound && program == "cvc5" {
        return "cvc5 not found on PATH; call `Cvc5::ensure_installed()`, install cvc5 (e.g. `brew install cvc5`), or fall back to VerifyConfig::fuzz(...)"
            .to_string();
    }
    format!("failed to spawn solver '{program}': {e}")
}

pub(super) fn run_external_solver(
    program: &str,
    args: &[&str],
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
            return ExternalResult::Unknown(format_spawn_error(program, &e));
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

/// Parse `((<name> <val>) ...)` pairs from SMT-LIB2 `(get-value (...))` output.
pub(super) fn parse_smtlib2_get_value(
    text: &str,
    declared_vars: &BTreeSet<String>,
) -> BTreeMap<String, i128> {
    let tokens = tokenize_sexp(text);
    let mut values = BTreeMap::new();
    let mut i = 0;
    // Expect outer `(`
    if tokens.first().map(String::as_str) == Some("(") {
        i = 1;
    }
    while i < tokens.len() {
        if tokens[i] == "(" && i + 2 < tokens.len() {
            let raw_name = &tokens[i + 1];
            let name = raw_name
                .strip_prefix('|')
                .and_then(|s| s.strip_suffix('|'))
                .unwrap_or(raw_name);
            if let Some((val, consumed)) = parse_int_tokens(&tokens[i + 2..]) {
                let close_idx = i + 2 + consumed;
                if close_idx < tokens.len() && tokens[close_idx] == ")" {
                    if declared_vars.contains(name) {
                        values.insert(name.to_string(), val);
                    }
                    i = close_idx + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    values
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
