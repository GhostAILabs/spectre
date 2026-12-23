//! In-process Python bindings for [`spectre::verify`].

#![forbid(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ffi::CStr;
use std::fmt::Write as _;
use std::hash::{BuildHasherDefault, Hasher};

use pyo3::exceptions::{PyAssertionError, PyKeyError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{
    PyBool, PyByteArray, PyBytes, PyDict, PyFloat, PyFrozenSet, PyInt, PyList, PyModule, PySet,
    PyString, PyTuple,
};
use spectre::concurrency::check_lock_order as spectre_check_lock_order;
use spectre::graph::PhaseGraph as SpectrePhaseGraph;
use spectre::verify::engine::{
    shrink_trace, verify as spectre_verify_from_seeds,
    verify_with_key as spectre_verify_from_seeds_with_key,
};
use spectre::verify::{
    DEFAULT_FUZZ_ITERATIONS, DEFAULT_FUZZ_MAX_STEPS, DEFAULT_FUZZ_SEED,
    LintWarning as SpectreLintWarning, RuleSet, TraceStep as SpectreTraceStep, VerifyConfig,
    VerifyReport as SpectreVerifyReport, Violation as SpectreViolation, ViolationKind,
};
use spectre::{HasPhase, Machine};

const BFS_BATCH_SIZE: usize = 256;

/// Fast non-cryptographic hasher for canonical state keys (same multiply-xor as FxHash).
#[derive(Default)]
struct FxHasher {
    hash: u64,
}

impl FxHasher {
    const K: u64 = 0x517c_c1b7_2722_0a95;

    #[inline]
    fn add_word(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(Self::K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let word = u64::from_ne_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            self.add_word(word);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let word = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            self.add_word(u64::from(word));
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let word = u16::from_ne_bytes([bytes[0], bytes[1]]);
            self.add_word(u64::from(word));
            bytes = &bytes[2..];
        }
        if let Some(&b) = bytes.first() {
            self.add_word(u64::from(b));
        }
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_word(i as u64);
    }
}

type FxHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;

/// Compact bitset for dense sequential `usize` interned IDs.
struct DenseSet {
    bits: Vec<u64>,
    len: usize,
}

impl DenseSet {
    fn with_capacity(cap: usize) -> Self {
        Self {
            bits: vec![0; cap.div_ceil(64)],
            len: 0,
        }
    }

    #[inline]
    fn contains(&self, id: usize) -> bool {
        let word = id >> 6;
        word < self.bits.len() && (self.bits[word] & (1u64 << (id & 63))) != 0
    }

    #[inline]
    fn insert(&mut self, id: usize) -> bool {
        let word = id >> 6;
        if word >= self.bits.len() {
            self.bits.resize(word + 1, 0);
        }
        let mask = 1u64 << (id & 63);
        if (self.bits[word] & mask) != 0 {
            return false;
        }
        self.bits[word] |= mask;
        self.len += 1;
        true
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }
}

struct PyBatchHelpers {
    expand_fast: Py<PyAny>,
    expand_rules: Py<PyAny>,
    eval_phases: Py<PyAny>,
    json_dumps: Py<PyAny>,
}

static BATCH_HELPERS: PyOnceLock<PyBatchHelpers> = PyOnceLock::new();

const BATCH_HELPERS_CODE: &CStr = cr#"
import functools
import json

json_dumps = functools.partial(json.dumps, sort_keys=True, separators=(",", ":"))

def _check_rule(rule_name, res):
    if res is True:
        return None
    if res is False:
        return f"Rule `{rule_name}` returned False"
    if type(res) is str or isinstance(res, str):
        return res if res else f"Rule `{rule_name}` failed"
    raise TypeError(
        f"Rule `{rule_name}` must return bool or str, got {type(res).__name__}"
    )

def expand_fast(batch_states, events_fn, transition_fn):
    counts = []
    evs = []
    nxts = []
    c_app = counts.append
    e_app = evs.append
    n_app = nxts.append
    for state in batch_states:
        ev_iter = events_fn(state)
        n = 0
        for ev in ev_iter:
            res = transition_fn(state, ev)
            if (type(res) is not tuple and not isinstance(res, tuple)) or len(res) != 2:
                raise TypeError(
                    "transition(state, event) must return a (next_state, effects) 2-tuple"
                )
            nxt, fx = res
            if type(fx) is not list and type(fx) is not tuple:
                iter(fx)
            e_app(ev)
            n_app(nxt)
            n += 1
        c_app(n)
    return counts, evs, nxts

def expand_rules(batch_states, events_fn, transition_fn, pre_rules, post_rules, inv_rules):
    counts = []
    evs = []
    nxts = []
    c_app = counts.append
    e_app = evs.append
    n_app = nxts.append
    for idx, state in enumerate(batch_states):
        n = 0
        for ev in events_fn(state):
            for name, cb in pre_rules:
                msg = _check_rule(name, cb(state, ev))
                if msg is not None:
                    return (False, idx, ev, "pre", name, msg, len(nxts))
            res = transition_fn(state, ev)
            if (type(res) is not tuple and not isinstance(res, tuple)) or len(res) != 2:
                raise TypeError(
                    "transition(state, event) must return a (next_state, effects) 2-tuple"
                )
            nxt, fx = res
            fx_list = fx if type(fx) is list else list(fx)
            for name, cb in post_rules:
                msg = _check_rule(name, cb(state, ev, nxt, fx_list))
                if msg is not None:
                    return (False, idx, ev, "post", name, msg, len(nxts))
            for name, cb in inv_rules:
                msg = _check_rule(name, cb(nxt))
                if msg is not None:
                    return (False, idx, ev, "invariant", name, msg, len(nxts))
            e_app(ev)
            n_app(nxt)
            n += 1
        c_app(n)
    return (True, counts, evs, nxts)

def eval_phases(states, phase_fn):
    return [phase_fn(s) for s in states]
"#;

fn get_batch_helpers(py: Python<'_>) -> PyResult<&'static PyBatchHelpers> {
    BATCH_HELPERS.get_or_try_init(py, || {
        let module = PyModule::from_code(
            py,
            BATCH_HELPERS_CODE,
            c"spectre_batch.py",
            c"spectre_batch",
        )?;
        Ok(PyBatchHelpers {
            expand_fast: module.getattr("expand_fast")?.unbind(),
            expand_rules: module.getattr("expand_rules")?.unbind(),
            eval_phases: module.getattr("eval_phases")?.unbind(),
            json_dumps: module.getattr("json_dumps")?.unbind(),
        })
    })
}

#[inline]
fn push_i64(v: i64, out: &mut String) {
    if v == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 20];
    let neg = v < 0;
    let mut n: u64 = if neg {
        v.wrapping_neg() as u64
    } else {
        v as u64
    };
    let mut pos = buf.len();
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    if neg {
        pos -= 1;
        buf[pos] = b'-';
    }
    if let Ok(s) = std::str::from_utf8(&buf[pos..]) {
        out.push_str(s);
    }
}

/// Interned identifier for a canonicalized Python value.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct InternedVal(usize);

impl std::fmt::Debug for InternedVal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let formatted = Python::attach(|py| {
            ACTIVE_CTX.with(|slot| {
                let borrow = slot.try_borrow().ok()?;
                let ctx = borrow.as_ref()?;
                let obj = ctx.id_to_py.get(self.0)?;
                obj.bind(py).repr().ok()?.extract::<String>().ok()
            })
        });
        match formatted {
            Some(s) => f.write_str(&s),
            None => write!(f, "#{}", self.0),
        }
    }
}

fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    if !s.bytes().any(|b| b == b'"' || b == b'\\' || b < 0x20) {
        out.push_str(s);
        out.push('"');
        return;
    }
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_hex_bytes(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.reserve(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
}

fn canonicalize_dict(
    py: Python<'_>,
    dict: &Bound<'_, PyDict>,
    out: &mut String,
    json_dumps: &Py<PyAny>,
) -> PyResult<()> {
    let mut str_entries = Vec::with_capacity(dict.len());
    let mut all_str_keys = true;
    for (k, v) in dict.iter() {
        if let Ok(ks) = k.cast_exact::<PyString>() {
            str_entries.push((ks.to_cow()?.into_owned(), v));
        } else {
            all_str_keys = false;
            break;
        }
    }
    if all_str_keys {
        str_entries.sort_by(|(a, _), (b, _)| a.cmp(b));
        out.push('{');
        for (idx, (k, v)) in str_entries.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("s:");
            write_json_str(k, out);
            out.push(':');
            canonicalize_py(py, v, out, json_dumps)?;
        }
        out.push('}');
        return Ok(());
    }

    let mut entries = Vec::with_capacity(dict.len());
    for (k, v) in dict.iter() {
        let mut k_buf = String::new();
        canonicalize_py(py, &k, &mut k_buf, json_dumps)?;
        let mut v_buf = String::new();
        canonicalize_py(py, &v, &mut v_buf, json_dumps)?;
        entries.push((k_buf, v_buf));
    }
    entries.sort();
    out.push('{');
    for (idx, (k, v)) in entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(k);
        out.push(':');
        out.push_str(v);
    }
    out.push('}');
    Ok(())
}

/// Write a deterministic, type-tagged canonical representation of `obj` directly into `out`,
/// ensuring distinct Python types (e.g. `list` vs `tuple`, `bool` vs `int`, `set` vs `frozenset`,
/// `bytes` vs `str`, `-0.0` vs `0.0`) never collide.
fn canonicalize_py(
    py: Python<'_>,
    obj: &Bound<'_, PyAny>,
    out: &mut String,
    json_dumps: &Py<PyAny>,
) -> PyResult<()> {
    if obj.is_exact_instance_of::<PyInt>() {
        out.push_str("i:");
        if let Ok(v) = obj.extract::<i64>() {
            push_i64(v, out);
        } else {
            let s = obj.str()?;
            out.push_str(&s.to_cow()?);
        }
        return Ok(());
    }
    if let Ok(s) = obj.cast_exact::<PyString>() {
        out.push_str("s:");
        write_json_str(&s.to_cow()?, out);
        return Ok(());
    }
    if let Ok(list) = obj.cast_exact::<PyList>() {
        out.push('[');
        for (idx, item) in list.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            canonicalize_py(py, &item, out, json_dumps)?;
        }
        out.push(']');
        return Ok(());
    }
    if let Ok(dict) = obj.cast_exact::<PyDict>() {
        return canonicalize_dict(py, dict, out, json_dumps);
    }
    if let Ok(tuple) = obj.cast_exact::<PyTuple>() {
        out.push('(');
        for (idx, item) in tuple.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            canonicalize_py(py, &item, out, json_dumps)?;
        }
        out.push(')');
        return Ok(());
    }
    if obj.is_none() {
        out.push('N');
        return Ok(());
    }
    if let Ok(b) = obj.cast::<PyBool>() {
        out.push_str(if b.is_true() { "b:1" } else { "b:0" });
        return Ok(());
    }
    if obj.is_instance_of::<PyInt>() {
        out.push_str("i:");
        if let Ok(v) = obj.extract::<i64>() {
            push_i64(v, out);
        } else {
            let s = obj.str()?;
            out.push_str(&s.to_cow()?);
        }
        return Ok(());
    }
    if let Ok(f) = obj.cast::<PyFloat>() {
        let v = f.value();
        out.push_str("f:");
        if v == 0.0 {
            out.push_str(if v.is_sign_negative() { "-0.0" } else { "0.0" });
        } else if v.is_finite() {
            let _ = write!(out, "{v:?}");
        } else if v.is_nan() {
            out.push_str("NaN");
        } else if v.is_sign_positive() {
            out.push_str("Inf");
        } else {
            out.push_str("-Inf");
        }
        return Ok(());
    }
    if let Ok(s) = obj.cast::<PyString>() {
        out.push_str("s:");
        write_json_str(&s.to_cow()?, out);
        return Ok(());
    }
    if let Ok(bytes) = obj.cast::<PyBytes>() {
        out.push_str("B:");
        write_hex_bytes(bytes.as_bytes(), out);
        return Ok(());
    }
    if let Ok(ba) = obj.cast::<PyByteArray>() {
        out.push_str("A:");
        let bytes = ba.to_vec();
        write_hex_bytes(&bytes, out);
        return Ok(());
    }
    if let Ok(set) = obj.cast::<PySet>() {
        let mut items = Vec::with_capacity(set.len());
        for item in set.iter() {
            let mut buf = String::new();
            canonicalize_py(py, &item, &mut buf, json_dumps)?;
            items.push(buf);
        }
        items.sort();
        out.push_str("S{");
        for (idx, item) in items.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(item);
        }
        out.push('}');
        return Ok(());
    }
    if let Ok(fset) = obj.cast::<PyFrozenSet>() {
        let mut items = Vec::with_capacity(fset.len());
        for item in fset.iter() {
            let mut buf = String::new();
            canonicalize_py(py, &item, &mut buf, json_dumps)?;
            items.push(buf);
        }
        items.sort();
        out.push_str("F{");
        for (idx, item) in items.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(item);
        }
        out.push('}');
        return Ok(());
    }
    if let Ok(list) = obj.cast::<PyList>() {
        out.push('[');
        for (idx, item) in list.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            canonicalize_py(py, &item, out, json_dumps)?;
        }
        out.push(']');
        return Ok(());
    }
    if let Ok(tuple) = obj.cast::<PyTuple>() {
        out.push('(');
        for (idx, item) in tuple.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            canonicalize_py(py, &item, out, json_dumps)?;
        }
        out.push(')');
        return Ok(());
    }
    if let Ok(dict) = obj.cast::<PyDict>() {
        return canonicalize_dict(py, dict, out, json_dumps);
    }
    if obj.hasattr("__dataclass_fields__")?
        && let Ok(fields) = obj.getattr("__dataclass_fields__")
        && let Ok(fields_dict) = fields.cast::<PyDict>()
    {
        let ty = obj.get_type();
        let qualname: String = ty.getattr("__qualname__")?.extract()?;
        out.push_str("DC:");
        write_json_str(&qualname, out);
        out.push('{');
        let mut names: Vec<String> = fields_dict
            .keys()
            .iter()
            .filter_map(|k| k.extract::<String>().ok())
            .collect();
        names.sort_unstable();
        for (idx, name) in names.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_json_str(name, out);
            out.push(':');
            let val = obj.getattr(name.as_str())?;
            canonicalize_py(py, &val, out, json_dumps)?;
        }
        out.push('}');
        return Ok(());
    }

    let dumped: String = json_dumps.bind(py).call1((obj,))?.extract()?;
    out.push_str("J:");
    out.push_str(&dumped);
    Ok(())
}

struct NamedRule {
    name: String,
    callback: Py<PyAny>,
}

struct PhaseRule {
    phase: Py<PyAny>,
    name: String,
    callback: Py<PyAny>,
}

struct TransitionRule {
    from_phase: Py<PyAny>,
    to_phase: Py<PyAny>,
    name: String,
    callback: Py<PyAny>,
}

struct InternedPhaseRule {
    phase: InternedVal,
    name: String,
    callback: Py<PyAny>,
}

struct InternedTransitionRule {
    from_phase: InternedVal,
    to_phase: InternedVal,
    name: String,
    callback: Py<PyAny>,
}

struct EffectRequiresRule {
    name: String,
    is_effect: Py<PyAny>,
    allowed_when: Py<PyAny>,
}

struct PyVerifyContext {
    json_dumps: Py<PyAny>,
    transition: Py<PyAny>,
    phase: Py<PyAny>,
    is_terminal: Option<Py<PyAny>>,
    key_to_id: FxHashMap<String, usize>,
    small_int_ids: [Option<usize>; 256],
    id_to_py: Vec<Py<PyAny>>,
    observed_phases: DenseSet,
    observed_phase_order: Vec<InternedVal>,
    observed_events: DenseSet,
    scratch: String,
    py_err: Option<PyErr>,
}

impl PyVerifyContext {
    fn new(
        py: Python<'_>,
        transition: Bound<'_, PyAny>,
        phase: Bound<'_, PyAny>,
        is_terminal: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        ensure_callable(&transition, "transition")?;
        ensure_callable(&phase, "phase")?;
        if let Some(ref f) = is_terminal {
            ensure_callable(f, "terminal")?;
        }

        let helpers = get_batch_helpers(py)?;

        Ok(Self {
            json_dumps: helpers.json_dumps.clone_ref(py),
            transition: transition.unbind(),
            phase: phase.unbind(),
            is_terminal: is_terminal.map(Bound::unbind),
            key_to_id: FxHashMap::with_capacity_and_hasher(1024, Default::default()),
            small_int_ids: [None; 256],
            id_to_py: Vec::with_capacity(1024),
            observed_phases: DenseSet::with_capacity(64),
            observed_phase_order: Vec::with_capacity(64),
            observed_events: DenseSet::with_capacity(64),
            scratch: String::with_capacity(128),
            py_err: None,
        })
    }

    #[inline]
    fn record_phase(&mut self, phase_id: InternedVal) {
        if self.observed_phases.insert(phase_id.0) {
            self.observed_phase_order.push(phase_id);
        }
    }

    fn intern_py(&mut self, py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<InternedVal> {
        if obj.is_exact_instance_of::<PyInt>()
            && let Ok(v) = obj.extract::<i64>()
            && (0..256).contains(&v)
        {
            let idx = v as usize;
            if let Some(id) = self.small_int_ids[idx] {
                return Ok(InternedVal(id));
            }
            self.scratch.clear();
            self.scratch.push_str("i:");
            push_i64(v, &mut self.scratch);
            if let Some(&id) = self.key_to_id.get(&self.scratch) {
                self.small_int_ids[idx] = Some(id);
                return Ok(InternedVal(id));
            }
            let id = self.id_to_py.len();
            self.key_to_id.insert(self.scratch.clone(), id);
            self.small_int_ids[idx] = Some(id);
            self.id_to_py.push(obj.clone().unbind());
            return Ok(InternedVal(id));
        }

        self.scratch.clear();
        canonicalize_py(py, obj, &mut self.scratch, &self.json_dumps)?;
        if let Some(&id) = self.key_to_id.get(&self.scratch) {
            return Ok(InternedVal(id));
        }
        let id = self.id_to_py.len();
        self.key_to_id.insert(self.scratch.clone(), id);
        self.id_to_py.push(obj.clone().unbind());
        Ok(InternedVal(id))
    }

    fn get_py(&self, py: Python<'_>, val: InternedVal) -> Py<PyAny> {
        self.id_to_py[val.0].clone_ref(py)
    }
}

thread_local! {
    static ACTIVE_CTX: RefCell<Option<PyVerifyContext>> = const { RefCell::new(None) };
}

/// RAII guard that installs a [`PyVerifyContext`] for the duration of one verification call
/// and guarantees cleanup on normal return or panic.
struct ContextGuard;

impl ContextGuard {
    fn install(ctx: PyVerifyContext) -> PyResult<Self> {
        ACTIVE_CTX.with(|slot| {
            let mut borrow = slot.try_borrow_mut().map_err(|_| {
                PyRuntimeError::new_err("Nested spectre verification calls are not supported")
            })?;
            if borrow.is_some() {
                return Err(PyRuntimeError::new_err(
                    "Nested spectre verification calls are not supported",
                ));
            }
            *borrow = Some(ctx);
            Ok(Self)
        })
    }

    fn take_ctx(&self) -> Option<PyVerifyContext> {
        ACTIVE_CTX.with(|slot| slot.borrow_mut().take())
    }
}

impl Drop for ContextGuard {
    fn drop(&mut self) {
        ACTIVE_CTX.with(|slot| {
            if let Ok(mut borrow) = slot.try_borrow_mut() {
                *borrow = None;
            }
        });
    }
}

fn has_py_err() -> bool {
    ACTIVE_CTX.with(|slot| {
        slot.borrow()
            .as_ref()
            .is_some_and(|ctx| ctx.py_err.is_some())
    })
}

fn record_py_err(err: PyErr) {
    ACTIVE_CTX.with(|slot| {
        if let Some(ctx) = slot.borrow_mut().as_mut()
            && ctx.py_err.is_none()
        {
            ctx.py_err = Some(err);
        }
    });
}

fn lookup_py(py: Python<'_>, val: InternedVal) -> Option<Py<PyAny>> {
    ACTIVE_CTX.with(|slot| {
        let borrow = slot.borrow();
        let ctx = borrow.as_ref()?;
        if ctx.py_err.is_some() {
            return None;
        }
        Some(ctx.get_py(py, val))
    })
}

fn intern_in_active_ctx(py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<InternedVal> {
    ACTIVE_CTX.with(|slot| {
        let mut borrow = slot.borrow_mut();
        let ctx = borrow
            .as_mut()
            .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
        ctx.intern_py(py, obj)
    })
}

impl HasPhase for InternedVal {
    type Phase = Self;

    fn phase(&self) -> Self::Phase {
        Python::attach(|py| {
            let Some((phase_fn, py_state)) = ACTIVE_CTX.with(|slot| {
                let borrow = slot.borrow();
                let ctx = borrow.as_ref()?;
                if ctx.py_err.is_some() {
                    return None;
                }
                Some((ctx.phase.clone_ref(py), ctx.get_py(py, *self)))
            }) else {
                return InternedVal(0);
            };

            let result = (|| -> PyResult<InternedVal> {
                let py_phase = phase_fn.bind(py).call1((py_state,))?;
                let phase_id = intern_in_active_ctx(py, &py_phase)?;
                ACTIVE_CTX.with(|slot| {
                    if let Some(ctx) = slot.borrow_mut().as_mut() {
                        ctx.record_phase(phase_id);
                    }
                });
                Ok(phase_id)
            })();

            match result {
                Ok(p) => p,
                Err(err) => {
                    record_py_err(err);
                    InternedVal(0)
                }
            }
        })
    }

    fn is_terminal(&self) -> bool {
        Python::attach(|py| {
            let Some((is_terminal_fn, py_state)) = ACTIVE_CTX.with(|slot| {
                let borrow = slot.borrow();
                let ctx = borrow.as_ref()?;
                if ctx.py_err.is_some() {
                    return None;
                }
                let cb = ctx.is_terminal.as_ref()?;
                Some((cb.clone_ref(py), ctx.get_py(py, *self)))
            }) else {
                return false;
            };

            let result =
                (|| -> PyResult<bool> { is_terminal_fn.bind(py).call1((py_state,))?.is_truthy() })(
                );

            match result {
                Ok(flag) => flag,
                Err(err) => {
                    record_py_err(err);
                    false
                }
            }
        })
    }
}

/// Spectre [`Machine`] adapter backed by the active thread-local Python callbacks.
struct PyMachine;

impl Machine for PyMachine {
    type State = InternedVal;
    type Event = InternedVal;
    type Effect = InternedVal;
    type Ctx = ();

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        _ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        Python::attach(|py| {
            let Some((transition_fn, py_state, py_event)) = ACTIVE_CTX.with(|slot| {
                let borrow = slot.borrow();
                let ctx = borrow.as_ref()?;
                if ctx.py_err.is_some() {
                    return None;
                }
                Some((
                    ctx.transition.clone_ref(py),
                    ctx.get_py(py, *state),
                    ctx.get_py(py, *event),
                ))
            }) else {
                return (*state, Vec::new());
            };

            let result = (|| -> PyResult<(InternedVal, Vec<InternedVal>)> {
                let out = transition_fn.bind(py).call1((py_state, py_event))?;
                let tuple = out.cast::<PyTuple>().map_err(|_| {
                    PyTypeError::new_err(
                        "transition(state, event) must return a (next_state, effects) 2-tuple",
                    )
                })?;
                if tuple.len() != 2 {
                    return Err(PyTypeError::new_err(
                        "transition(state, event) must return a (next_state, effects) 2-tuple",
                    ));
                }
                let next_py = tuple.get_item(0)?;
                let effects_py = tuple.get_item(1)?;
                ACTIVE_CTX.with(|slot| {
                    let mut borrow = slot.borrow_mut();
                    let ctx = borrow.as_mut().ok_or_else(|| {
                        PyRuntimeError::new_err("Internal spectre context missing")
                    })?;
                    let next = ctx.intern_py(py, &next_py)?;
                    let mut effects = Vec::new();
                    for item in effects_py.try_iter()? {
                        effects.push(ctx.intern_py(py, &item?)?);
                    }
                    Ok((next, effects))
                })
            })();

            match result {
                Ok(pair) => pair,
                Err(err) => {
                    record_py_err(err);
                    (*state, Vec::new())
                }
            }
        })
    }
}

fn ensure_callable(obj: &Bound<'_, PyAny>, name: &str) -> PyResult<()> {
    if !obj.is_callable() {
        return Err(PyTypeError::new_err(format!("{name} must be callable")));
    }
    Ok(())
}

fn interpret_rule_result(
    rule_name: &str,
    result: &Bound<'_, PyAny>,
) -> PyResult<Result<(), String>> {
    if let Ok(b) = result.cast::<PyBool>() {
        return if b.is_true() {
            Ok(Ok(()))
        } else {
            Ok(Err(format!("Rule `{rule_name}` returned False")))
        };
    }
    if let Ok(s) = result.cast::<PyString>() {
        let msg: String = s.extract()?;
        return if msg.is_empty() {
            Ok(Err(format!("Rule `{rule_name}` failed")))
        } else {
            Ok(Err(msg))
        };
    }
    Err(PyTypeError::new_err(format!(
        "Rule `{rule_name}` must return bool or str, got {}",
        result.get_type().name()?
    )))
}

fn parse_allowed_phases(phases: Option<Bound<'_, PyAny>>) -> PyResult<Option<Vec<Py<PyAny>>>> {
    let Some(obj) = phases else {
        return Ok(None);
    };
    if obj.is_none() {
        return Ok(None);
    }
    if obj.is_instance_of::<PyString>() || obj.is_instance_of::<pyo3::types::PyBytes>() {
        return Err(PyTypeError::new_err(
            "phases must be an iterable of phases, not str or bytes",
        ));
    }
    let mut out = Vec::new();
    for item in obj.try_iter()? {
        out.push(item?.unbind());
    }
    Ok(Some(out))
}

fn validate_phase(
    py: Python<'_>,
    allowed: Option<&[Py<PyAny>]>,
    phase: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let Some(allowed) = allowed else {
        return Ok(());
    };
    for candidate in allowed {
        if candidate.bind(py).eq(phase)? {
            return Ok(());
        }
    }
    let label = phase.str()?.to_string_lossy().into_owned();
    Err(PyValueError::new_err(format!("unknown phase '{label}'")))
}

fn make_py_inv_closure(
    rule_name: String,
    cb: Py<PyAny>,
) -> impl Fn(&InternedVal) -> Result<(), String> + Send + Sync + 'static {
    move |state: &InternedVal| {
        if has_py_err() {
            return Err("__py_exception__".to_owned());
        }
        Python::attach(|py| {
            let Some(py_state) = lookup_py(py, *state) else {
                return Ok(());
            };
            let res = (|| -> PyResult<Result<(), String>> {
                let out = cb.bind(py).call1((py_state,))?;
                interpret_rule_result(&rule_name, &out)
            })();
            match res {
                Ok(rule_res) => rule_res,
                Err(err) => {
                    record_py_err(err);
                    Err("__py_exception__".to_owned())
                }
            }
        })
    }
}

fn make_py_post_closure(
    rule_name: String,
    cb: Py<PyAny>,
) -> impl Fn(&InternedVal, &InternedVal, &InternedVal, &[InternedVal]) -> Result<(), String>
+ Send
+ Sync
+ 'static {
    move |prev: &InternedVal, event: &InternedVal, next: &InternedVal, effects: &[InternedVal]| {
        if has_py_err() {
            return Err("__py_exception__".to_owned());
        }
        Python::attach(|py| {
            let Some((py_prev, py_event, py_next, py_effects_vec)) = ACTIVE_CTX.with(|slot| {
                let borrow = slot.borrow();
                let ctx = borrow.as_ref()?;
                if ctx.py_err.is_some() {
                    return None;
                }
                let fx: Vec<Py<PyAny>> = effects.iter().map(|eff| ctx.get_py(py, *eff)).collect();
                Some((
                    ctx.get_py(py, *prev),
                    ctx.get_py(py, *event),
                    ctx.get_py(py, *next),
                    fx,
                ))
            }) else {
                return Ok(());
            };
            let res = (|| -> PyResult<Result<(), String>> {
                let py_effects = PyList::new(py, py_effects_vec)?;
                let out = cb
                    .bind(py)
                    .call1((py_prev, py_event, py_next, py_effects))?;
                interpret_rule_result(&rule_name, &out)
            })();
            match res {
                Ok(rule_res) => rule_res,
                Err(err) => {
                    record_py_err(err);
                    Err("__py_exception__".to_owned())
                }
            }
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn build_ruleset(
    inv_rules: Vec<NamedRule>,
    pre_rules: Vec<NamedRule>,
    post_rules: Vec<NamedRule>,
    in_phase_rules: Vec<InternedPhaseRule>,
    on_enter_rules: Vec<InternedPhaseRule>,
    on_exit_rules: Vec<InternedPhaseRule>,
    on_transition_rules: Vec<InternedTransitionRule>,
    forbid_transition_rules: Vec<(InternedVal, InternedVal)>,
    no_effects_in_rules: Vec<InternedVal>,
    forbid_effect_in_rules: Vec<InternedPhaseRule>,
    effect_requires_rules: Vec<EffectRequiresRule>,
    terminal_immutable: bool,
    can_always_reach_terminal: bool,
    can_always_reach_rules: Vec<NamedRule>,
    count_transitions_rules: Vec<NamedRule>,
    track_max_rules: Vec<NamedRule>,
    warn_vacuous_rules: bool,
    warn_high_branching: Option<usize>,
    warn_dead_events: bool,
) -> RuleSet<PyMachine> {
    let mut rules = RuleSet::new();

    for rule in inv_rules {
        let rule_name = rule.name.clone();
        rules = rules.invariant(rule.name, make_py_inv_closure(rule_name, rule.callback));
    }

    for rule in pre_rules {
        let rule_name = rule.name.clone();
        let cb = rule.callback;
        rules = rules.pre(
            rule.name,
            move |state: &InternedVal, event: &InternedVal| {
                if has_py_err() {
                    return Err("__py_exception__".to_owned());
                }
                Python::attach(|py| {
                    let Some((py_state, py_event)) = ACTIVE_CTX.with(|slot| {
                        let borrow = slot.borrow();
                        let ctx = borrow.as_ref()?;
                        if ctx.py_err.is_some() {
                            return None;
                        }
                        Some((ctx.get_py(py, *state), ctx.get_py(py, *event)))
                    }) else {
                        return Ok(());
                    };
                    let res = (|| -> PyResult<Result<(), String>> {
                        let out = cb.bind(py).call1((py_state, py_event))?;
                        interpret_rule_result(&rule_name, &out)
                    })();
                    match res {
                        Ok(rule_res) => rule_res,
                        Err(err) => {
                            record_py_err(err);
                            Err("__py_exception__".to_owned())
                        }
                    }
                })
            },
        );
    }

    for rule in post_rules {
        let rule_name = rule.name.clone();
        rules = rules.post(rule.name, make_py_post_closure(rule_name, rule.callback));
    }

    for rule in in_phase_rules {
        let rule_name = rule.name.clone();
        rules = rules.in_phase(
            rule.phase,
            rule.name,
            make_py_inv_closure(rule_name, rule.callback),
        );
    }

    for rule in on_enter_rules {
        let rule_name = rule.name.clone();
        rules = rules.on_enter(
            rule.phase,
            rule.name,
            make_py_post_closure(rule_name, rule.callback),
        );
    }

    for rule in on_exit_rules {
        let rule_name = rule.name.clone();
        rules = rules.on_exit(
            rule.phase,
            rule.name,
            make_py_post_closure(rule_name, rule.callback),
        );
    }

    for rule in on_transition_rules {
        let rule_name = rule.name.clone();
        rules = rules.on_transition(
            rule.from_phase,
            rule.to_phase,
            rule.name,
            make_py_post_closure(rule_name, rule.callback),
        );
    }

    for (from_phase, to_phase) in forbid_transition_rules {
        rules = rules.forbid_transition(from_phase, to_phase);
    }

    for phase in no_effects_in_rules {
        rules = rules.no_effects_in(phase);
    }

    for rule in forbid_effect_in_rules {
        let cb = rule.callback;
        rules = rules.forbid_effect_in(rule.phase, rule.name, move |fx: &InternedVal| {
            if has_py_err() {
                return false;
            }
            Python::attach(|py| {
                let Some(py_fx) = lookup_py(py, *fx) else {
                    return false;
                };
                let res = (|| -> PyResult<bool> { cb.bind(py).call1((py_fx,))?.is_truthy() })();
                match res {
                    Ok(v) => v,
                    Err(err) => {
                        record_py_err(err);
                        false
                    }
                }
            })
        });
    }

    for rule in effect_requires_rules {
        let is_effect_cb = rule.is_effect;
        let allowed_when_cb = rule.allowed_when;
        let rule_name = rule.name.clone();
        rules = rules.effect_requires(
            rule.name,
            move |fx: &InternedVal| {
                if has_py_err() {
                    return false;
                }
                Python::attach(|py| {
                    let Some(py_fx) = lookup_py(py, *fx) else {
                        return false;
                    };
                    let res = (|| -> PyResult<bool> {
                        is_effect_cb.bind(py).call1((py_fx,))?.is_truthy()
                    })();
                    match res {
                        Ok(v) => v,
                        Err(err) => {
                            record_py_err(err);
                            false
                        }
                    }
                })
            },
            move |prev: &InternedVal, event: &InternedVal, next: &InternedVal| {
                if has_py_err() {
                    return Err("__py_exception__".to_owned());
                }
                Python::attach(|py| {
                    let Some((py_prev, py_event, py_next)) = ACTIVE_CTX.with(|slot| {
                        let borrow = slot.borrow();
                        let ctx = borrow.as_ref()?;
                        if ctx.py_err.is_some() {
                            return None;
                        }
                        Some((
                            ctx.get_py(py, *prev),
                            ctx.get_py(py, *event),
                            ctx.get_py(py, *next),
                        ))
                    }) else {
                        return Ok(());
                    };
                    let res = (|| -> PyResult<Result<(), String>> {
                        let out = allowed_when_cb
                            .bind(py)
                            .call1((py_prev, py_event, py_next))?;
                        interpret_rule_result(&rule_name, &out)
                    })();
                    match res {
                        Ok(rule_res) => rule_res,
                        Err(err) => {
                            record_py_err(err);
                            Err("__py_exception__".to_owned())
                        }
                    }
                })
            },
        );
    }

    if terminal_immutable {
        rules = rules.terminal_immutable();
    }

    if can_always_reach_terminal {
        rules = rules.can_always_reach_terminal();
    }

    for rule in can_always_reach_rules {
        let cb = rule.callback;
        rules = rules.can_always_reach(rule.name, move |state: &InternedVal| {
            if has_py_err() {
                return true;
            }
            Python::attach(|py| {
                let Some(py_state) = lookup_py(py, *state) else {
                    return true;
                };
                let res = (|| -> PyResult<bool> { cb.bind(py).call1((py_state,))?.is_truthy() })();
                match res {
                    Ok(v) => v,
                    Err(err) => {
                        record_py_err(err);
                        true
                    }
                }
            })
        });
    }

    for rule in count_transitions_rules {
        let cb = rule.callback;
        rules = rules.count_transitions(
            rule.name,
            move |prev: &InternedVal,
                  event: &InternedVal,
                  next: &InternedVal,
                  effects: &[InternedVal]| {
                if has_py_err() {
                    return false;
                }
                Python::attach(|py| {
                    let Some((py_prev, py_event, py_next, py_effects)) = ACTIVE_CTX.with(|slot| {
                        let borrow = slot.borrow();
                        let ctx = borrow.as_ref()?;
                        if ctx.py_err.is_some() {
                            return None;
                        }
                        let fx: Vec<Py<PyAny>> =
                            effects.iter().map(|id| ctx.get_py(py, *id)).collect();
                        Some((
                            ctx.get_py(py, *prev),
                            ctx.get_py(py, *event),
                            ctx.get_py(py, *next),
                            fx,
                        ))
                    }) else {
                        return false;
                    };
                    let res = (|| -> PyResult<bool> {
                        let fx_list = PyList::new(py, py_effects)?;
                        cb.bind(py)
                            .call1((py_prev, py_event, py_next, fx_list))?
                            .is_truthy()
                    })();
                    match res {
                        Ok(v) => v,
                        Err(err) => {
                            record_py_err(err);
                            false
                        }
                    }
                })
            },
        );
    }

    for rule in track_max_rules {
        let rule_name = rule.name.clone();
        let cb = rule.callback;
        rules = rules.track_max(rule.name, move |state: &InternedVal| {
            if has_py_err() {
                return 0;
            }
            Python::attach(|py| {
                let Some(py_state) = lookup_py(py, *state) else {
                    return 0;
                };
                let res = (|| -> PyResult<u64> {
                    let out = cb.bind(py).call1((py_state,))?;
                    if out.is_instance_of::<PyBool>() || !out.is_instance_of::<PyInt>() {
                        return Err(PyValueError::new_err(format!(
                            "track_max `{rule_name}` must return a non-negative int, got {}",
                            out.get_type().name()?
                        )));
                    }
                    out.extract::<u64>().map_err(|_| {
                        PyValueError::new_err(format!(
                            "track_max `{rule_name}` must return a non-negative int within u64 range"
                        ))
                    })
                })();
                match res {
                    Ok(v) => v,
                    Err(err) => {
                        record_py_err(err);
                        0
                    }
                }
            })
        });
    }

    if warn_vacuous_rules {
        rules = rules.warn_vacuous_rules();
    }

    if let Some(limit) = warn_high_branching {
        rules = rules.warn_high_branching(limit);
    }

    if warn_dead_events {
        rules = rules.warn_dead_events();
    }

    rules
}

fn make_events_callback(events_fn: Py<PyAny>) -> impl Fn(&InternedVal) -> Vec<InternedVal> {
    move |state: &InternedVal| {
        Python::attach(|py| {
            let Some(py_state) = lookup_py(py, *state) else {
                return Vec::new();
            };
            let res = (|| -> PyResult<Vec<InternedVal>> {
                let iterable = events_fn.bind(py).call1((py_state,))?;
                ACTIVE_CTX.with(|slot| {
                    let mut borrow = slot.borrow_mut();
                    let ctx = borrow.as_mut().ok_or_else(|| {
                        PyRuntimeError::new_err("Internal spectre context missing")
                    })?;
                    let mut out = Vec::new();
                    for item in iterable.try_iter()? {
                        let ev_id = ctx.intern_py(py, &item?)?;
                        ctx.observed_events.insert(ev_id.0);
                        out.push(ev_id);
                    }
                    Ok(out)
                })
            })();
            match res {
                Ok(evs) => evs,
                Err(err) => {
                    record_py_err(err);
                    Vec::new()
                }
            }
        })
    }
}

fn make_state_key_callback(state_key_fn: Py<PyAny>) -> impl Fn(&InternedVal) -> InternedVal {
    move |state: &InternedVal| {
        Python::attach(|py| {
            let Some(py_state) = lookup_py(py, *state) else {
                return *state;
            };
            let res = (|| -> PyResult<InternedVal> {
                let key_obj = state_key_fn.bind(py).call1((py_state,))?;
                ACTIVE_CTX.with(|slot| {
                    let mut borrow = slot.borrow_mut();
                    let ctx = borrow.as_mut().ok_or_else(|| {
                        PyRuntimeError::new_err("Internal spectre context missing")
                    })?;
                    ctx.intern_py(py, &key_obj)
                })
            })();
            match res {
                Ok(id) => id,
                Err(err) => {
                    record_py_err(err);
                    *state
                }
            }
        })
    }
}

fn violation_kind_str(kind: ViolationKind) -> &'static str {
    match kind {
        ViolationKind::Invariant => "invariant",
        ViolationKind::PreCondition => "pre",
        ViolationKind::PostCondition => "post",
        ViolationKind::Liveness => "liveness",
    }
}

/// Pre-formatted string wrapper whose `Debug` impl prints Python `repr()` verbatim,
/// enabling direct delegation to `spectre::verify::VerifyReport` formatters in Rust.
#[derive(Clone, PartialEq, Eq, Hash)]
struct ReprVal(String);

impl std::fmt::Debug for ReprVal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Pre-formatted Python state paired with its formatted phase for `PyFormattedMachine`.
#[derive(Clone, PartialEq, Eq, Hash)]
struct ReprState {
    repr: String,
    phase_repr: String,
}

impl std::fmt::Debug for ReprState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.repr)
    }
}

impl HasPhase for ReprState {
    type Phase = ReprVal;

    fn phase(&self) -> Self::Phase {
        ReprVal(self.phase_repr.clone())
    }
}

/// Zero-overhead formatting adapter allowing `PyVerifyReport` and `PyViolation` to
/// delegate `format_pretty`, `format_compact`, and `format_json` directly to `crates/spectre`.
struct PyFormattedMachine;

impl Machine for PyFormattedMachine {
    type State = ReprState;
    type Event = ReprVal;
    type Effect = ReprVal;
    type Ctx = ();

    fn transition(
        state: &Self::State,
        _event: &Self::Event,
        _ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        (state.clone(), Vec::new())
    }
}

fn repr_val(py: Python<'_>, ctx: &PyVerifyContext, val: InternedVal) -> PyResult<ReprVal> {
    let py_obj = ctx.get_py(py, val);
    let repr: String = py_obj.bind(py).repr()?.extract()?;
    Ok(ReprVal(repr))
}

fn repr_state(py: Python<'_>, ctx: &PyVerifyContext, val: InternedVal) -> PyResult<ReprState> {
    let py_obj = ctx.get_py(py, val);
    let bound = py_obj.bind(py);
    let repr: String = bound.repr()?.extract()?;
    let py_phase = ctx.phase.bind(py).call1((bound,))?;
    let phase_repr: String = py_phase.repr()?.extract()?;
    Ok(ReprState { repr, phase_repr })
}

fn build_py_trace_steps(
    seed: &InternedVal,
    trace: &[InternedVal],
    kind: ViolationKind,
) -> Vec<SpectreTraceStep<PyMachine>> {
    let mut steps = Vec::with_capacity(trace.len());
    let mut current = *seed;
    let last_idx = trace.len().saturating_sub(1);
    for (idx, event) in trace.iter().enumerate() {
        let is_blocked_pre = idx == last_idx && kind == ViolationKind::PreCondition;
        if is_blocked_pre {
            steps.push(SpectreTraceStep {
                step: idx + 1,
                event: *event,
                prev_state: current,
                next_state: current,
                effects: Vec::new(),
            });
        } else {
            let (next, effects) = PyMachine::transition(&current, event, &());
            steps.push(SpectreTraceStep {
                step: idx + 1,
                event: *event,
                prev_state: current,
                next_state: next,
                effects,
            });
            current = next;
        }
    }
    steps
}

/// A single replayed transition step in a counterexample trajectory.
#[pyclass(name = "TraceStep")]
pub struct PyTraceStep {
    #[pyo3(get)]
    pub step: usize,
    #[pyo3(get)]
    pub event: Py<PyAny>,
    #[pyo3(get)]
    pub prev_state: Py<PyAny>,
    #[pyo3(get)]
    pub next_state: Py<PyAny>,
    #[pyo3(get)]
    pub effects: Py<PyList>,
}

#[pymethods]
impl PyTraceStep {
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let ev: String = self.event.bind(py).repr()?.extract()?;
        let prev: String = self.prev_state.bind(py).repr()?.extract()?;
        let next: String = self.next_state.bind(py).repr()?.extract()?;
        let fx: String = self.effects.bind(py).repr()?.extract()?;
        Ok(format!(
            "TraceStep(step={}, event={}, prev_state={}, next_state={}, effects={})",
            self.step, ev, prev, next, fx
        ))
    }
}

/// Advisory warning emitted by a post-verification lint hook.
#[pyclass(name = "LintWarning")]
pub struct PyLintWarning {
    #[pyo3(get)]
    pub rule: String,
    #[pyo3(get)]
    pub message: String,
}

#[pymethods]
impl PyLintWarning {
    fn __str__(&self) -> String {
        format!("warning [lint] {}: {}", self.rule, self.message)
    }

    fn __repr__(&self) -> String {
        format!(
            "LintWarning(rule={:?}, message={:?})",
            self.rule, self.message
        )
    }

    fn __eq__(&self, other: &Bound<'_, PyAny>) -> bool {
        other
            .extract::<PyRef<'_, PyLintWarning>>()
            .is_ok_and(|o| self.rule == o.rule && self.message == o.message)
    }
}

/// Counterexample produced when a verification rule fails.
#[pyclass(name = "Violation")]
pub struct PyViolation {
    #[pyo3(get)]
    pub kind: String,
    #[pyo3(get)]
    pub rule: String,
    #[pyo3(get)]
    pub message: String,
    #[pyo3(get)]
    pub trace: Py<PyList>,
    #[pyo3(get)]
    pub seed_index: usize,
    #[pyo3(get)]
    pub steps: Py<PyList>,
    #[pyo3(get)]
    pub shrunk_from: Option<usize>,
    #[pyo3(get)]
    pub fuzz_repro: Option<(usize, usize, u64)>,
    inner: SpectreViolation<PyFormattedMachine>,
}

#[pymethods]
impl PyViolation {
    fn format_pretty(&self) -> String {
        self.inner.format_pretty()
    }

    fn format_compact(&self) -> String {
        self.inner.format_compact()
    }

    fn format_json(&self) -> String {
        self.inner.format_json()
    }

    fn __str__(&self) -> String {
        self.inner.format_pretty()
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let trace_repr: String = self.trace.bind(py).repr()?.extract()?;
        Ok(format!(
            "Violation(kind={:?}, rule={:?}, message={:?}, trace={}, seed_index={}, shrunk_from={:?}, fuzz_repro={:?})",
            self.kind,
            self.rule,
            self.message,
            trace_repr,
            self.seed_index,
            self.shrunk_from,
            self.fuzz_repro
        ))
    }
}

/// Configuration for deterministic random-walk fuzzing passed to [`verify`].
#[pyclass(name = "FuzzOptions")]
#[derive(Clone, Copy)]
pub struct PyFuzzOptions {
    #[pyo3(get, set)]
    pub iterations: usize,
    #[pyo3(get, set)]
    pub max_steps: usize,
    #[pyo3(get, set)]
    pub rng_seed: u64,
}

#[pymethods]
impl PyFuzzOptions {
    #[new]
    #[pyo3(signature = (*, iterations=500, max_steps=64, rng_seed=0x5EED_C0DE))]
    fn new(iterations: usize, max_steps: usize, rng_seed: u64) -> PyResult<Self> {
        if iterations == 0 {
            return Err(PyValueError::new_err("iterations must be >= 1"));
        }
        if max_steps == 0 {
            return Err(PyValueError::new_err("max_steps must be >= 1"));
        }
        Ok(Self {
            iterations,
            max_steps,
            rng_seed,
        })
    }

    fn __repr__(&self) -> String {
        format!(
            "FuzzOptions(iterations={}, max_steps={}, rng_seed={})",
            self.iterations, self.max_steps, self.rng_seed
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FuzzParams {
    iterations: usize,
    max_steps: usize,
    rng_seed: u64,
}

impl Default for FuzzParams {
    fn default() -> Self {
        Self {
            iterations: DEFAULT_FUZZ_ITERATIONS,
            max_steps: DEFAULT_FUZZ_MAX_STEPS,
            rng_seed: DEFAULT_FUZZ_SEED,
        }
    }
}

fn parse_fuzz_option(fuzz: Option<Bound<'_, PyAny>>) -> PyResult<Option<FuzzParams>> {
    let Some(obj) = fuzz else {
        return Ok(None);
    };
    if obj.is_none() {
        return Ok(None);
    }
    if let Ok(b) = obj.cast::<PyBool>() {
        return if b.is_true() {
            Ok(Some(FuzzParams::default()))
        } else {
            Ok(None)
        };
    }
    if let Ok(opts) = obj.extract::<PyRef<'_, PyFuzzOptions>>() {
        return Ok(Some(FuzzParams {
            iterations: opts.iterations,
            max_steps: opts.max_steps,
            rng_seed: opts.rng_seed,
        }));
    }
    Err(PyTypeError::new_err(
        "fuzz must be False, True, None, or FuzzOptions",
    ))
}

/// Summary returned by [`verify`].
#[pyclass(name = "VerifyReport")]
pub struct PyVerifyReport {
    #[pyo3(get)]
    pub ok: bool,
    #[pyo3(get)]
    pub states_explored: usize,
    #[pyo3(get)]
    pub transitions_explored: usize,
    #[pyo3(get)]
    pub phases_reached: usize,
    #[pyo3(get)]
    pub exhaustive: bool,
    #[pyo3(get)]
    pub violation: Option<Py<PyViolation>>,
    #[pyo3(get)]
    pub lints: Py<PyList>,
    #[pyo3(get)]
    pub reached_phases: Py<PyList>,
    #[pyo3(get)]
    pub dead_end_states: usize,
    #[pyo3(get)]
    pub max_branching: usize,
    #[pyo3(get)]
    pub counters: Py<PyDict>,
    #[pyo3(get)]
    pub maxima: Py<PyDict>,
    inner: SpectreVerifyReport<PyFormattedMachine>,
}

fn compute_missing_phases<'py>(
    py: Python<'py>,
    reached: &Bound<'py, PyList>,
    expected: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyList>> {
    let missing = PyList::empty(py);
    for item in expected.try_iter()? {
        let item = item?;
        let mut is_reached = false;
        for r in reached.iter() {
            if item.eq(&r)? {
                is_reached = true;
                break;
            }
        }
        if !is_reached {
            let mut already_missing = false;
            for m in missing.iter() {
                if item.eq(&m)? {
                    already_missing = true;
                    break;
                }
            }
            if !already_missing {
                missing.append(item)?;
            }
        }
    }
    Ok(missing)
}

#[pymethods]
impl PyVerifyReport {
    #[getter]
    fn transitions_checked(&self) -> usize {
        self.transitions_explored
    }

    fn has_lints(&self) -> bool {
        self.inner.has_lints()
    }

    fn missing_phases<'py>(
        &self,
        py: Python<'py>,
        expected: Bound<'py, PyAny>,
    ) -> PyResult<Py<PyList>> {
        let reached = self.reached_phases.bind(py);
        Ok(compute_missing_phases(py, reached, &expected)?.unbind())
    }

    fn format_pretty(&self) -> String {
        self.inner.format_pretty()
    }

    fn format_compact(&self) -> String {
        self.inner.format_compact()
    }

    fn format_json(&self) -> String {
        self.inner.format_json()
    }

    #[pyo3(signature = (*, exhaustive = true, allow_lints = false))]
    fn assert_ok<'py>(
        slf: Bound<'py, Self>,
        exhaustive: bool,
        allow_lints: bool,
    ) -> PyResult<Bound<'py, Self>> {
        {
            let py = slf.py();
            let report = slf.borrow();
            if !report.ok {
                return Err(PyAssertionError::new_err(report.format_pretty()));
            }
            if exhaustive && !report.exhaustive {
                return Err(PyAssertionError::new_err(format!(
                    "Spectre: exhaustive verification required (no violation found, but exploration did not saturate):\n{}",
                    report.format_pretty()
                )));
            }
            let lint_count = report.lints.bind(py).len();
            if !allow_lints && lint_count > 0 {
                return Err(PyAssertionError::new_err(format!(
                    "Spectre: verification produced {lint_count} lint warning(s):\n{}",
                    report.format_pretty()
                )));
            }
        }
        Ok(slf)
    }

    fn __str__(&self) -> String {
        self.format_pretty()
    }

    fn __repr__(&self) -> String {
        format!(
            "VerifyReport(ok={}, states_explored={}, transitions_explored={}, phases_reached={}, exhaustive={}, dead_end_states={}, max_branching={}, lints={}, violation={})",
            self.ok,
            self.states_explored,
            self.transitions_explored,
            self.phases_reached,
            self.exhaustive,
            self.dead_end_states,
            self.max_branching,
            self.inner.lints.len(),
            if self.violation.is_some() {
                "Violation(...)"
            } else {
                "None"
            }
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_verify_result(
    py: Python<'_>,
    mut ctx: PyVerifyContext,
    result: Result<spectre::verify::VerifyReport<PyMachine>, SpectreViolation<PyMachine>>,
    partial_stats: Option<(usize, usize, usize)>,
    require_phases: Option<Py<PyList>>,
    warn_dead_ends: bool,
    expected_dead_events: Option<Vec<Py<PyAny>>>,
    lint_rules: Vec<NamedRule>,
) -> PyResult<Py<PyVerifyReport>> {
    if let Some(err) = ctx.py_err.take() {
        return Err(err);
    }

    let py_reached_phases = PyList::new(
        py,
        ctx.observed_phase_order.iter().map(|p| ctx.get_py(py, *p)),
    )?;

    match result {
        Ok(report) => {
            let py_counters = PyDict::new(py);
            for (k, v) in &report.counters {
                py_counters.set_item(k, *v)?;
            }
            let py_maxima = PyDict::new(py);
            for (k, v) in &report.maxima {
                py_maxima.set_item(k, *v)?;
            }
            let inner = SpectreVerifyReport::<PyFormattedMachine> {
                states_explored: report.states_explored,
                transitions_checked: report.transitions_checked,
                phases_covered: report.phases_covered,
                exhaustive: report.exhaustive,
                used_state_key: report.used_state_key,
                reached_phases: Vec::new(),
                dead_end_states: report.dead_end_states,
                max_branching: report.max_branching,
                counters: report.counters,
                maxima: report.maxima,
                lints: Vec::new(),
                violation: None,
            };
            let py_report = Py::new(
                py,
                PyVerifyReport {
                    ok: true,
                    states_explored: report.states_explored,
                    transitions_explored: report.transitions_checked,
                    phases_reached: report.phases_covered,
                    exhaustive: report.exhaustive,
                    violation: None,
                    lints: PyList::empty(py).unbind(),
                    reached_phases: py_reached_phases.unbind(),
                    dead_end_states: report.dead_end_states,
                    max_branching: report.max_branching,
                    counters: py_counters.unbind(),
                    maxima: py_maxima.unbind(),
                    inner,
                },
            )?;

            // Run post-verification lints on passing runs, preserving any lints
            // already emitted by Rust's `RuleSet::run_lints` (e.g. skipped liveness).
            let mut warnings: Vec<SpectreLintWarning> = report.lints;
            if let Some(expected) = require_phases {
                let missing = {
                    let borrowed = py_report.borrow(py);
                    compute_missing_phases(
                        py,
                        borrowed.reached_phases.bind(py),
                        expected.bind(py).as_any(),
                    )?
                };
                if !missing.is_empty() {
                    let missing_repr: String = missing.repr()?.extract()?;
                    warnings.push(SpectreLintWarning {
                        rule: "require_phases".to_owned(),
                        message: format!("phase(s) not reached: {missing_repr}"),
                    });
                }
            }
            if warn_dead_ends && report.dead_end_states > 0 {
                warnings.push(SpectreLintWarning {
                    rule: "warn_dead_ends".to_owned(),
                    message: format!(
                        "{} non-terminal dead-end state(s) with no progress transitions",
                        report.dead_end_states
                    ),
                });
            }
            if let Some(expected_events) = expected_dead_events {
                let mut never_generated = Vec::new();
                for ev in expected_events {
                    let ev_bound = ev.bind(py);
                    let id = ctx.intern_py(py, ev_bound)?;
                    if !ctx.observed_events.contains(id.0) {
                        let ev_repr: String = ev_bound.repr()?.extract()?;
                        never_generated.push(ev_repr);
                    }
                }
                if !never_generated.is_empty() {
                    warnings.push(SpectreLintWarning {
                        rule: "dead_events".to_owned(),
                        message: format!(
                            "{} expected event(s) were never generated: {}",
                            never_generated.len(),
                            never_generated.join(", ")
                        ),
                    });
                }
            }
            for rule in &lint_rules {
                let out = rule.callback.bind(py).call1((py_report.bind(py),))?;
                if let Err(message) = interpret_rule_result(&rule.name, &out)? {
                    warnings.push(SpectreLintWarning {
                        rule: rule.name.clone(),
                        message,
                    });
                }
            }

            if !warnings.is_empty() {
                let py_lints = PyList::empty(py);
                for w in &warnings {
                    py_lints.append(Py::new(
                        py,
                        PyLintWarning {
                            rule: w.rule.clone(),
                            message: w.message.clone(),
                        },
                    )?)?;
                }
                let mut report_mut = py_report.borrow_mut(py);
                report_mut.inner.lints = warnings;
                report_mut.lints = py_lints.unbind();
            }

            Ok(py_report)
        }
        Err(violation) => {
            let py_trace = PyList::empty(py);
            let mut fmt_trace = Vec::with_capacity(violation.trace.len());
            for ev in &violation.trace {
                py_trace.append(ctx.get_py(py, *ev))?;
                fmt_trace.push(repr_val(py, &ctx, *ev)?);
            }

            let py_steps = PyList::empty(py);
            let mut fmt_steps = Vec::with_capacity(violation.steps.len());
            for s in &violation.steps {
                let py_effects = PyList::empty(py);
                let mut fmt_effects = Vec::with_capacity(s.effects.len());
                for fx in &s.effects {
                    py_effects.append(ctx.get_py(py, *fx))?;
                    fmt_effects.push(repr_val(py, &ctx, *fx)?);
                }
                py_steps.append(Py::new(
                    py,
                    PyTraceStep {
                        step: s.step,
                        event: ctx.get_py(py, s.event),
                        prev_state: ctx.get_py(py, s.prev_state),
                        next_state: ctx.get_py(py, s.next_state),
                        effects: py_effects.unbind(),
                    },
                )?)?;
                fmt_steps.push(SpectreTraceStep {
                    step: s.step,
                    event: repr_val(py, &ctx, s.event)?,
                    prev_state: repr_state(py, &ctx, s.prev_state)?,
                    next_state: repr_state(py, &ctx, s.next_state)?,
                    effects: fmt_effects,
                });
            }

            let fmt_state = repr_state(py, &ctx, *violation.state)?;
            let fmt_violation = SpectreViolation::<PyFormattedMachine> {
                kind: violation.kind,
                rule: violation.rule.clone(),
                message: violation.message.clone(),
                trace: fmt_trace,
                state: Box::new(fmt_state),
                seed_index: violation.seed_index,
                steps: fmt_steps,
                shrunk_from: violation.shrunk_from,
                fuzz_repro: violation.fuzz_repro,
            };

            let py_violation = Py::new(
                py,
                PyViolation {
                    kind: violation_kind_str(violation.kind).to_owned(),
                    rule: violation.rule,
                    message: violation.message,
                    trace: py_trace.unbind(),
                    seed_index: violation.seed_index,
                    steps: py_steps.unbind(),
                    shrunk_from: violation.shrunk_from,
                    fuzz_repro: violation.fuzz_repro,
                    inner: fmt_violation.clone(),
                },
            )?;
            let (states_explored, transitions_explored, phases_reached) =
                partial_stats.unwrap_or((0, 0, 0));
            let inner = SpectreVerifyReport::<PyFormattedMachine> {
                states_explored,
                transitions_checked: transitions_explored,
                phases_covered: phases_reached,
                exhaustive: false,
                used_state_key: false,
                reached_phases: Vec::new(),
                dead_end_states: 0,
                max_branching: 0,
                counters: BTreeMap::new(),
                maxima: BTreeMap::new(),
                lints: Vec::new(),
                violation: Some(fmt_violation),
            };
            Py::new(
                py,
                PyVerifyReport {
                    ok: false,
                    states_explored,
                    transitions_explored,
                    phases_reached,
                    exhaustive: false,
                    violation: Some(py_violation),
                    lints: PyList::empty(py).unbind(),
                    reached_phases: py_reached_phases.unbind(),
                    dead_end_states: 0,
                    max_branching: 0,
                    counters: PyDict::new(py).unbind(),
                    maxima: PyDict::new(py).unbind(),
                    inner,
                },
            )
        }
    }
}

struct BfsFailure {
    seed_idx: usize,
    violation: SpectreViolation<PyMachine>,
    states_explored: usize,
    transitions_explored: usize,
    phases_reached: usize,
}

struct BfsNode {
    seed_idx: usize,
    depth: usize,
    parent: Option<(usize, InternedVal)>,
}

fn reconstruct_trace(
    nodes: &[BfsNode],
    mut idx: usize,
    last_event: InternedVal,
) -> Vec<InternedVal> {
    let mut trace = Vec::with_capacity(nodes[idx].depth + 1);
    trace.push(last_event);
    while let Some((parent_idx, event)) = nodes[idx].parent {
        trace.push(event);
        idx = parent_idx;
    }
    trace.reverse();
    trace
}

fn parse_violation_kind_py(kind: &str) -> ViolationKind {
    match kind {
        "pre" | "pre_condition" => ViolationKind::PreCondition,
        "post" | "post_condition" => ViolationKind::PostCondition,
        "liveness" => ViolationKind::Liveness,
        _ => ViolationKind::Invariant,
    }
}

fn make_py_rule_list<'py>(py: Python<'py>, rules: &[NamedRule]) -> PyResult<Bound<'py, PyList>> {
    let list = PyList::empty(py);
    for r in rules {
        let pair = PyTuple::new(
            py,
            [
                PyString::new(py, &r.name).into_any(),
                r.callback.bind(py).clone(),
            ],
        )?;
        list.append(pair)?;
    }
    Ok(list)
}

#[allow(clippy::too_many_arguments)]
fn run_batched_bfs_py(
    py: Python<'_>,
    ctx: &mut PyVerifyContext,
    seeds: &[InternedVal],
    events_fn: &Bound<'_, PyAny>,
    transition_fn: &Bound<'_, PyAny>,
    phase_fn: &Bound<'_, PyAny>,
    inv_rules: &[NamedRule],
    pre_rules: &[NamedRule],
    post_rules: &[NamedRule],
    max_states: usize,
    max_depth: Option<usize>,
) -> PyResult<Result<SpectreVerifyReport<PyMachine>, BfsFailure>> {
    if seeds.is_empty() {
        return Ok(Ok(SpectreVerifyReport {
            exhaustive: true,
            ..SpectreVerifyReport::default()
        }));
    }

    // Check invariants on all seeds first (matching crates/spectre/src/verify/bfs.rs).
    for (seed_idx, &seed) in seeds.iter().enumerate() {
        let py_seed = ctx.id_to_py[seed.0].bind(py);
        for rule in inv_rules {
            let out = rule.callback.bind(py).call1((py_seed,))?;
            if let Err(message) = interpret_rule_result(&rule.name, &out)? {
                return Ok(Err(BfsFailure {
                    seed_idx,
                    violation: SpectreViolation {
                        kind: ViolationKind::Invariant,
                        rule: rule.name.clone(),
                        message,
                        trace: Vec::new(),
                        state: Box::new(seed),
                        seed_index: seed_idx,
                        steps: Vec::new(),
                        shrunk_from: None,
                        fuzz_repro: None,
                    },
                    states_explored: 0,
                    transitions_explored: 0,
                    phases_reached: 0,
                }));
            }
        }
    }

    if max_states == 0 {
        return Ok(Ok(SpectreVerifyReport::default()));
    }

    let helpers = get_batch_helpers(py)?;
    let has_rules = !inv_rules.is_empty() || !pre_rules.is_empty() || !post_rules.is_empty();
    let py_pre = if has_rules {
        Some(make_py_rule_list(py, pre_rules)?)
    } else {
        None
    };
    let py_post = if has_rules {
        Some(make_py_rule_list(py, post_rules)?)
    } else {
        None
    };
    let py_inv = if has_rules {
        Some(make_py_rule_list(py, inv_rules)?)
    } else {
        None
    };

    let initial_cap = max_states.min(4096);
    let mut visited = DenseSet::with_capacity(initial_cap);
    let mut nodes: Vec<BfsNode> = Vec::with_capacity(initial_cap);
    let mut queue: VecDeque<(usize, InternedVal)> = VecDeque::with_capacity(initial_cap.min(1024));
    let mut exhaustive = true;

    let mut seed_phase_ids: Vec<InternedVal> = Vec::with_capacity(seeds.len());
    for (seed_idx, &seed) in seeds.iter().enumerate() {
        if visited.len() < max_states {
            if visited.insert(seed.0) {
                seed_phase_ids.push(seed);
                let node_idx = nodes.len();
                nodes.push(BfsNode {
                    seed_idx,
                    depth: 0,
                    parent: None,
                });
                queue.push_back((node_idx, seed));
            }
        } else if !visited.contains(seed.0) {
            exhaustive = false;
        }
    }

    if !seed_phase_ids.is_empty() {
        let py_states = PyList::new(
            py,
            seed_phase_ids.iter().map(|s| ctx.id_to_py[s.0].bind(py)),
        )?;
        let py_phases = helpers.eval_phases.bind(py).call1((py_states, phase_fn))?;
        let phase_list = py_phases.cast::<PyList>()?;
        for (&sid, py_phase) in seed_phase_ids.iter().zip(phase_list.iter()) {
            let phase_id = if py_phase.is(ctx.id_to_py[sid.0].bind(py)) {
                sid
            } else {
                ctx.intern_py(py, &py_phase)?
            };
            ctx.record_phase(phase_id);
        }
    }

    let mut states_explored = 0usize;
    let mut transitions_checked = 0usize;
    let mut dead_end_states = 0usize;
    let mut max_branching = 0usize;
    let mut batch_nodes: Vec<usize> = Vec::with_capacity(BFS_BATCH_SIZE);
    let mut batch_state_ids: Vec<InternedVal> = Vec::with_capacity(BFS_BATCH_SIZE);
    let mut new_phase_ids: Vec<InternedVal> = Vec::with_capacity(BFS_BATCH_SIZE * 2);

    while !queue.is_empty() {
        if let Some(limit) = max_depth {
            let mut handled_at_limit = false;
            while let Some(&(node_idx, state)) = queue.front() {
                if nodes[node_idx].depth < limit {
                    break;
                }
                queue.pop_front();
                handled_at_limit = true;
                states_explored += 1;
                let py_state = ctx.id_to_py[state.0].bind(py);
                let iterable = events_fn.call1((py_state,))?;
                let mut ev_count = 0usize;
                for item in iterable.try_iter()? {
                    item?;
                    ev_count += 1;
                }
                if ev_count > max_branching {
                    max_branching = ev_count;
                }
                if ev_count > 0 {
                    exhaustive = false;
                }
            }
            if handled_at_limit {
                continue;
            }
        }

        batch_nodes.clear();
        batch_state_ids.clear();
        while batch_nodes.len() < BFS_BATCH_SIZE {
            let Some(&(node_idx, state)) = queue.front() else {
                break;
            };
            if max_depth.is_some_and(|limit| nodes[node_idx].depth >= limit) {
                break;
            }
            queue.pop_front();
            batch_nodes.push(node_idx);
            batch_state_ids.push(state);
        }

        if batch_nodes.is_empty() {
            continue;
        }

        let py_batch = PyList::new(
            py,
            batch_state_ids.iter().map(|s| ctx.id_to_py[s.0].bind(py)),
        )?;

        let (idxs_obj, evs_obj, nxts_obj) = if !has_rules {
            let res = helpers
                .expand_fast
                .bind(py)
                .call1((py_batch, events_fn, transition_fn))?;
            let tuple = res.cast::<PyTuple>()?;
            (tuple.get_item(0)?, tuple.get_item(1)?, tuple.get_item(2)?)
        } else {
            let res = helpers.expand_rules.bind(py).call1((
                py_batch,
                events_fn,
                transition_fn,
                py_pre.as_ref().unwrap(),
                py_post.as_ref().unwrap(),
                py_inv.as_ref().unwrap(),
            ))?;
            let tuple = res.cast::<PyTuple>()?;
            let ok: bool = tuple.get_item(0)?.extract()?;
            if !ok {
                let batch_idx: usize = tuple.get_item(1)?.extract()?;
                let ev_py = tuple.get_item(2)?;
                let kind_str: String = tuple.get_item(3)?.extract()?;
                let rule_name: String = tuple.get_item(4)?.extract()?;
                let message: String = tuple.get_item(5)?.extract()?;
                let batch_transitions: usize = tuple.get_item(6)?.extract()?;
                let event_id = ctx.intern_py(py, &ev_py)?;
                let parent_node_idx = batch_nodes[batch_idx];
                let seed_idx = nodes[parent_node_idx].seed_idx;
                let trace = reconstruct_trace(&nodes, parent_node_idx, event_id);
                return Ok(Err(BfsFailure {
                    seed_idx,
                    violation: SpectreViolation {
                        kind: parse_violation_kind_py(&kind_str),
                        rule: rule_name,
                        message,
                        trace,
                        state: Box::new(batch_state_ids[batch_idx]),
                        seed_index: seed_idx,
                        steps: Vec::new(),
                        shrunk_from: None,
                        fuzz_repro: None,
                    },
                    states_explored: states_explored + batch_idx + 1,
                    transitions_explored: transitions_checked + batch_transitions,
                    phases_reached: ctx.observed_phases.len(),
                }));
            }
            (tuple.get_item(1)?, tuple.get_item(2)?, tuple.get_item(3)?)
        };

        states_explored += batch_nodes.len();
        let counts_list = idxs_obj.cast::<PyList>()?;
        let evs_list = evs_obj.cast::<PyList>()?;
        let nxts_list = nxts_obj.cast::<PyList>()?;
        let n_trans = nxts_list.len();
        transitions_checked += n_trans;
        new_phase_ids.clear();

        let mut offset = 0usize;
        for (batch_idx, count_obj) in counts_list.iter().enumerate() {
            let count: usize = count_obj.extract()?;
            if count > max_branching {
                max_branching = count;
            }
            let parent_node_idx = batch_nodes[batch_idx];
            let state_id = batch_state_ids[batch_idx];
            let parent_seed_idx = nodes[parent_node_idx].seed_idx;
            let parent_depth = nodes[parent_node_idx].depth;
            let mut has_progress = false;

            for i in offset..(offset + count) {
                let nxt_py = nxts_list.get_item(i)?;
                let next_id = ctx.intern_py(py, &nxt_py)?;
                if next_id != state_id {
                    has_progress = true;
                }

                if visited.len() < max_states {
                    if visited.insert(next_id.0) {
                        let ev_py = evs_list.get_item(i)?;
                        let event_id = ctx.intern_py(py, &ev_py)?;
                        new_phase_ids.push(next_id);
                        let next_idx = nodes.len();
                        nodes.push(BfsNode {
                            seed_idx: parent_seed_idx,
                            depth: parent_depth + 1,
                            parent: Some((parent_node_idx, event_id)),
                        });
                        queue.push_back((next_idx, next_id));
                    }
                } else if !visited.contains(next_id.0) {
                    new_phase_ids.push(next_id);
                    exhaustive = false;
                }
            }

            if !has_progress {
                let is_term = match ctx.is_terminal {
                    Some(ref cb) => cb
                        .bind(py)
                        .call1((ctx.id_to_py[state_id.0].bind(py),))?
                        .is_truthy()?,
                    None => false,
                };
                if !is_term {
                    dead_end_states += 1;
                }
            }
            offset += count;
        }

        if !new_phase_ids.is_empty() {
            let py_new_states =
                PyList::new(py, new_phase_ids.iter().map(|s| ctx.id_to_py[s.0].bind(py)))?;
            let py_phases = helpers
                .eval_phases
                .bind(py)
                .call1((py_new_states, phase_fn))?;
            let phase_list = py_phases.cast::<PyList>()?;
            for (&sid, py_phase) in new_phase_ids.iter().zip(phase_list.iter()) {
                let phase_id = if py_phase.is(ctx.id_to_py[sid.0].bind(py)) {
                    sid
                } else {
                    ctx.intern_py(py, &py_phase)?
                };
                ctx.record_phase(phase_id);
            }
        }
    }

    Ok(Ok(SpectreVerifyReport {
        states_explored,
        transitions_checked,
        phases_covered: ctx.observed_phases.len(),
        exhaustive,
        dead_end_states,
        max_branching,
        ..SpectreVerifyReport::default()
    }))
}

fn clone_named_rules(py: Python<'_>, rules: &[NamedRule]) -> Vec<NamedRule> {
    rules
        .iter()
        .map(|r| NamedRule {
            name: r.name.clone(),
            callback: r.callback.clone_ref(py),
        })
        .collect()
}

fn clone_phase_rules(py: Python<'_>, rules: &[PhaseRule]) -> Vec<PhaseRule> {
    rules
        .iter()
        .map(|r| PhaseRule {
            phase: r.phase.clone_ref(py),
            name: r.name.clone(),
            callback: r.callback.clone_ref(py),
        })
        .collect()
}

fn clone_transition_rules(py: Python<'_>, rules: &[TransitionRule]) -> Vec<TransitionRule> {
    rules
        .iter()
        .map(|r| TransitionRule {
            from_phase: r.from_phase.clone_ref(py),
            to_phase: r.to_phase.clone_ref(py),
            name: r.name.clone(),
            callback: r.callback.clone_ref(py),
        })
        .collect()
}

fn clone_effect_requires_rules(
    py: Python<'_>,
    rules: &[EffectRequiresRule],
) -> Vec<EffectRequiresRule> {
    rules
        .iter()
        .map(|r| EffectRequiresRule {
            name: r.name.clone(),
            is_effect: r.is_effect.clone_ref(py),
            allowed_when: r.allowed_when.clone_ref(py),
        })
        .collect()
}

fn intern_phase_rules(
    py: Python<'_>,
    ctx: &mut PyVerifyContext,
    rules: Vec<PhaseRule>,
) -> PyResult<Vec<InternedPhaseRule>> {
    rules
        .into_iter()
        .map(|r| {
            let phase_id = ctx.intern_py(py, r.phase.bind(py))?;
            Ok(InternedPhaseRule {
                phase: phase_id,
                name: r.name,
                callback: r.callback,
            })
        })
        .collect()
}

fn intern_transition_rules(
    py: Python<'_>,
    ctx: &mut PyVerifyContext,
    rules: Vec<TransitionRule>,
) -> PyResult<Vec<InternedTransitionRule>> {
    rules
        .into_iter()
        .map(|r| {
            let from_phase = ctx.intern_py(py, r.from_phase.bind(py))?;
            let to_phase = ctx.intern_py(py, r.to_phase.bind(py))?;
            Ok(InternedTransitionRule {
                from_phase,
                to_phase,
                name: r.name,
                callback: r.callback,
            })
        })
        .collect()
}

/// Verify a state machine from `init` and/or `seeds` using bounded BFS followed
/// automatically by deterministic random-walk fuzzing (when `fuzz` is enabled
/// and BFS hits its state/depth bound) and counterexample shrinking.
#[allow(clippy::too_many_arguments)]
fn verify_impl(
    py: Python<'_>,
    init: Option<Bound<'_, PyAny>>,
    seeds: Option<Bound<'_, PyAny>>,
    transition: Bound<'_, PyAny>,
    events: Bound<'_, PyAny>,
    phase: Bound<'_, PyAny>,
    is_terminal: Option<Bound<'_, PyAny>>,
    inv_rules: Vec<NamedRule>,
    pre_rules: Vec<NamedRule>,
    post_rules: Vec<NamedRule>,
    in_phase_rules: Vec<PhaseRule>,
    on_enter_rules: Vec<PhaseRule>,
    on_exit_rules: Vec<PhaseRule>,
    on_transition_rules: Vec<TransitionRule>,
    forbid_transition_rules: Vec<(Py<PyAny>, Py<PyAny>)>,
    no_effects_in_rules: Vec<Py<PyAny>>,
    forbid_effect_in_rules: Vec<PhaseRule>,
    effect_requires_rules: Vec<EffectRequiresRule>,
    terminal_immutable: bool,
    can_always_reach_terminal: bool,
    can_always_reach_rules: Vec<NamedRule>,
    count_transitions_rules: Vec<NamedRule>,
    track_max_rules: Vec<NamedRule>,
    max_states: usize,
    max_depth: Option<usize>,
    fuzz: Option<Bound<'_, PyAny>>,
    require_phases: Option<Py<PyList>>,
    warn_dead_ends: bool,
    warn_vacuous_rules: bool,
    warn_high_branching: Option<usize>,
    warn_dead_events: bool,
    expected_dead_events: Option<Vec<Py<PyAny>>>,
    lint_rules: Vec<NamedRule>,
    state_key: Option<Py<PyAny>>,
) -> PyResult<Py<PyVerifyReport>> {
    ensure_callable(&events, "events")?;
    let fuzz_opts = parse_fuzz_option(fuzz)?;
    if let Some(f) = fuzz_opts {
        if f.iterations == 0 {
            return Err(PyValueError::new_err("fuzz iterations must be >= 1"));
        }
        if f.max_steps == 0 {
            return Err(PyValueError::new_err("fuzz max_steps must be >= 1"));
        }
    }

    let mut ctx = PyVerifyContext::new(py, transition.clone(), phase.clone(), is_terminal)?;

    let mut seed_states = Vec::new();
    if let Some(init_obj) = init
        && !init_obj.is_none()
    {
        seed_states.push(ctx.intern_py(py, &init_obj)?);
    }
    if let Some(seeds_obj) = seeds
        && !seeds_obj.is_none()
    {
        for item in seeds_obj.try_iter()? {
            seed_states.push(ctx.intern_py(py, &item?)?);
        }
    }
    if seed_states.is_empty() {
        return Err(PyValueError::new_err(
            "verify() requires `init`, non-empty `seeds`, or both",
        ));
    }

    let in_phase_interned = intern_phase_rules(py, &mut ctx, in_phase_rules)?;
    let on_enter_interned = intern_phase_rules(py, &mut ctx, on_enter_rules)?;
    let on_exit_interned = intern_phase_rules(py, &mut ctx, on_exit_rules)?;
    let on_transition_interned = intern_transition_rules(py, &mut ctx, on_transition_rules)?;
    let forbid_transition_interned: Vec<(InternedVal, InternedVal)> = forbid_transition_rules
        .into_iter()
        .map(|(from_p, to_p)| {
            Ok((
                ctx.intern_py(py, from_p.bind(py))?,
                ctx.intern_py(py, to_p.bind(py))?,
            ))
        })
        .collect::<PyResult<_>>()?;
    let no_effects_in_interned: Vec<InternedVal> = no_effects_in_rules
        .into_iter()
        .map(|p| ctx.intern_py(py, p.bind(py)))
        .collect::<PyResult<_>>()?;
    let forbid_effect_in_interned = intern_phase_rules(py, &mut ctx, forbid_effect_in_rules)?;
    let use_rust_bfs = can_always_reach_terminal
        || terminal_immutable
        || !can_always_reach_rules.is_empty()
        || !count_transitions_rules.is_empty()
        || !track_max_rules.is_empty()
        || !in_phase_interned.is_empty()
        || !on_enter_interned.is_empty()
        || !on_exit_interned.is_empty()
        || !on_transition_interned.is_empty()
        || !forbid_transition_interned.is_empty()
        || !no_effects_in_interned.is_empty()
        || !forbid_effect_in_interned.is_empty()
        || !effect_requires_rules.is_empty()
        || warn_vacuous_rules
        || warn_high_branching.is_some()
        || warn_dead_events
        || state_key.is_some();

    // Pure fuzz mode (max_states == 0 with fuzz enabled) skips BFS entirely.
    if let Some(f) = fuzz_opts
        && max_states == 0
    {
        let guard = ContextGuard::install(ctx)?;
        let rules = build_ruleset(
            inv_rules,
            pre_rules,
            post_rules,
            in_phase_interned,
            on_enter_interned,
            on_exit_interned,
            on_transition_interned,
            forbid_transition_interned,
            no_effects_in_interned,
            forbid_effect_in_interned,
            effect_requires_rules,
            terminal_immutable,
            can_always_reach_terminal,
            can_always_reach_rules,
            count_transitions_rules,
            track_max_rules,
            warn_vacuous_rules,
            warn_high_branching,
            warn_dead_events,
        );
        let events_cb = make_events_callback(events.unbind());
        let result = spectre_verify_from_seeds(
            &seed_states,
            &(),
            &rules,
            &events_cb,
            VerifyConfig::fuzz(f.iterations, f.max_steps, f.rng_seed),
        );
        let ctx = guard
            .take_ctx()
            .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
        return finalize_verify_result(
            py,
            ctx,
            result,
            None,
            require_phases,
            warn_dead_ends,
            expected_dead_events,
            lint_rules,
        );
    }

    // Delegate phase-scoped rules, liveness, and stat trackers directly into Rust's `RuleSet` + `verify_from_seeds`.
    if use_rust_bfs {
        if max_states == 0 {
            let mut report = SpectreVerifyReport::default();
            if can_always_reach_terminal {
                report.lints.push(SpectreLintWarning {
                    rule: "can_always_reach_terminal".to_owned(),
                    message: "skipped because exploration was not exhaustive".to_owned(),
                });
            }
            for rule in &can_always_reach_rules {
                report.lints.push(SpectreLintWarning {
                    rule: rule.name.clone(),
                    message: "skipped because exploration was not exhaustive".to_owned(),
                });
            }
            return finalize_verify_result(
                py,
                ctx,
                Ok(report),
                None,
                require_phases,
                warn_dead_ends,
                expected_dead_events,
                lint_rules,
            );
        }

        let guard = ContextGuard::install(ctx)?;
        let rules = build_ruleset(
            inv_rules,
            pre_rules,
            post_rules,
            in_phase_interned,
            on_enter_interned,
            on_exit_interned,
            on_transition_interned,
            forbid_transition_interned,
            no_effects_in_interned,
            forbid_effect_in_interned,
            effect_requires_rules,
            terminal_immutable,
            can_always_reach_terminal,
            can_always_reach_rules,
            count_transitions_rules,
            track_max_rules,
            warn_vacuous_rules,
            warn_high_branching,
            warn_dead_events,
        );
        let mut bfs_cfg = VerifyConfig::exhaustive(max_states);
        if let Some(limit) = max_depth {
            bfs_cfg = bfs_cfg.with_max_depth(limit);
        }
        let events_cb = make_events_callback(events.unbind());
        let bfs_res = if let Some(sk_fn) = state_key {
            let sk_cb = make_state_key_callback(sk_fn);
            spectre_verify_from_seeds_with_key(
                &seed_states,
                &(),
                &rules,
                &events_cb,
                bfs_cfg,
                sk_cb,
            )
        } else {
            spectre_verify_from_seeds(&seed_states, &(), &rules, &events_cb, bfs_cfg)
        };
        let result = match bfs_res {
            Ok(bfs_report) if bfs_report.exhaustive || fuzz_opts.is_none() => Ok(bfs_report),
            Ok(bfs_report) => {
                let f = fuzz_opts.unwrap();
                spectre_verify_from_seeds(
                    &seed_states,
                    &(),
                    &rules,
                    &events_cb,
                    VerifyConfig::fuzz(f.iterations, f.max_steps, f.rng_seed),
                )
                .map(|mut fuzz_report| {
                    let union_phases = ACTIVE_CTX.with(|slot| {
                        slot.borrow()
                            .as_ref()
                            .map_or(bfs_report.phases_covered, |c| c.observed_phases.len())
                    });
                    let max_branching = bfs_report.max_branching.max(fuzz_report.max_branching);
                    if bfs_report.max_branching > fuzz_report.max_branching
                        && let Some(bfs_hb) = bfs_report
                            .lints
                            .into_iter()
                            .find(|w| w.rule == "high_branching")
                    {
                        if let Some(existing) = fuzz_report
                            .lints
                            .iter_mut()
                            .find(|w| w.rule == "high_branching")
                        {
                            *existing = bfs_hb;
                        } else {
                            fuzz_report.lints.push(bfs_hb);
                        }
                    }
                    let mut counters = bfs_report.counters;
                    for (k, v) in fuzz_report.counters {
                        *counters.entry(k).or_insert(0) += v;
                    }
                    let mut maxima = bfs_report.maxima;
                    for (k, v) in fuzz_report.maxima {
                        maxima
                            .entry(k)
                            .and_modify(|cur| *cur = (*cur).max(v))
                            .or_insert(v);
                    }
                    SpectreVerifyReport {
                        states_explored: bfs_report.states_explored + fuzz_report.states_explored,
                        transitions_checked: bfs_report.transitions_checked
                            + fuzz_report.transitions_checked,
                        phases_covered: union_phases,
                        exhaustive: false,
                        dead_end_states: bfs_report.dead_end_states,
                        max_branching,
                        counters,
                        maxima,
                        lints: fuzz_report.lints,
                        ..SpectreVerifyReport::default()
                    }
                })
            }
            Err(violation) => Err(violation),
        };
        let ctx = guard
            .take_ctx()
            .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
        return finalize_verify_result(
            py,
            ctx,
            result,
            None,
            require_phases,
            warn_dead_ends,
            expected_dead_events,
            lint_rules,
        );
    }

    let bfs_res = run_batched_bfs_py(
        py,
        &mut ctx,
        &seed_states,
        &events,
        &transition,
        &phase,
        &inv_rules,
        &pre_rules,
        &post_rules,
        max_states,
        max_depth,
    )?;

    match bfs_res {
        Ok(bfs_report) if bfs_report.exhaustive || fuzz_opts.is_none() => finalize_verify_result(
            py,
            ctx,
            Ok(bfs_report),
            None,
            require_phases,
            warn_dead_ends,
            expected_dead_events,
            lint_rules,
        ),
        Ok(bfs_report) => {
            let f = fuzz_opts.unwrap();
            let rules = build_ruleset(
                inv_rules,
                pre_rules,
                post_rules,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                false,
                false,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                false,
                None,
                false,
            );
            let guard = ContextGuard::install(ctx)?;
            let events_cb = make_events_callback(events.unbind());
            let fuzz_res = spectre_verify_from_seeds(
                &seed_states,
                &(),
                &rules,
                &events_cb,
                VerifyConfig::fuzz(f.iterations, f.max_steps, f.rng_seed),
            );
            let ctx = guard
                .take_ctx()
                .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
            let union_phases = ctx.observed_phases.len();
            let result = fuzz_res.map(|fuzz_report| SpectreVerifyReport {
                states_explored: bfs_report.states_explored + fuzz_report.states_explored,
                transitions_checked: bfs_report.transitions_checked
                    + fuzz_report.transitions_checked,
                phases_covered: union_phases,
                exhaustive: false,
                dead_end_states: bfs_report.dead_end_states,
                max_branching: bfs_report.max_branching.max(fuzz_report.max_branching),
                lints: fuzz_report.lints,
                ..SpectreVerifyReport::default()
            });
            finalize_verify_result(
                py,
                ctx,
                result,
                None,
                require_phases,
                warn_dead_ends,
                expected_dead_events,
                lint_rules,
            )
        }
        Err(failure) => {
            let partial_stats = Some((
                failure.states_explored,
                failure.transitions_explored,
                failure.phases_reached,
            ));
            let seed_idx = failure.seed_idx;
            let raw_violation = failure.violation;
            let shrunk_res = if raw_violation.trace.is_empty() {
                Err(raw_violation)
            } else {
                let orig_len = raw_violation.trace.len();
                let rules = build_ruleset(
                    clone_named_rules(py, &inv_rules),
                    clone_named_rules(py, &pre_rules),
                    clone_named_rules(py, &post_rules),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    false,
                    false,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    false,
                    None,
                    false,
                );
                let guard = ContextGuard::install(ctx)?;
                let mut shrunk =
                    shrink_trace(&rules, &seed_states[seed_idx], &raw_violation.trace, &())
                        .unwrap_or(raw_violation);
                shrunk.seed_index = seed_idx;
                if shrunk.trace.len() < orig_len {
                    shrunk.shrunk_from = Some(orig_len);
                }
                shrunk.steps =
                    build_py_trace_steps(&seed_states[seed_idx], &shrunk.trace, shrunk.kind);
                ctx = guard
                    .take_ctx()
                    .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
                Err(shrunk)
            };
            finalize_verify_result(
                py,
                ctx,
                shrunk_res,
                partial_stats,
                require_phases,
                warn_dead_ends,
                expected_dead_events,
                lint_rules,
            )
        }
    }
}

#[pyclass]
struct PyDefaultPhase;

#[pymethods]
impl PyDefaultPhase {
    #[pyo3(signature = (_state))]
    fn __call__(&self, _state: &Bound<'_, PyAny>) -> &'static str {
        "default"
    }
}

#[pyclass]
struct PyTerminalSet {
    phase_fn: Py<PyAny>,
    terminals: Vec<Py<PyAny>>,
}

#[pymethods]
impl PyTerminalSet {
    #[pyo3(signature = (state))]
    fn __call__(&self, py: Python<'_>, state: &Bound<'_, PyAny>) -> PyResult<bool> {
        let p = self.phase_fn.bind(py).call1((state,))?;
        for term in &self.terminals {
            if p.eq(term.bind(py))? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[pyclass]
struct PyCtxTransition {
    transition: Py<PyAny>,
    ctx: Py<PyAny>,
}

#[pymethods]
impl PyCtxTransition {
    #[pyo3(signature = (state, event))]
    fn __call__(
        &self,
        py: Python<'_>,
        state: &Bound<'_, PyAny>,
        event: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        self.transition
            .bind(py)
            .call1((state, event, self.ctx.bind(py)))
            .map(Bound::unbind)
    }
}

#[pyclass]
struct PyPhaseDispatcher {
    handlers: Py<PyDict>,
    phase: Py<PyAny>,
    is_terminal: Option<Py<PyAny>>,
    ctx: Option<Py<PyAny>>,
}

#[pymethods]
impl PyPhaseDispatcher {
    #[pyo3(signature = (state, event))]
    fn __call__(
        &self,
        py: Python<'_>,
        state: &Bound<'_, PyAny>,
        event: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let p = self.phase.bind(py).call1((state,))?;
        if let Some(handler) = self.handlers.bind(py).get_item(&p)? {
            return match self.ctx {
                Some(ref ctx) => handler
                    .call1((state, event, ctx.bind(py)))
                    .map(Bound::unbind),
                None => handler.call1((state, event)).map(Bound::unbind),
            };
        }
        if let Some(ref is_term) = self.is_terminal
            && is_term.bind(py).call1((state,))?.is_truthy()?
        {
            let empty = PyList::empty(py).into_any().unbind();
            let tuple = PyTuple::new(py, [state.clone().unbind(), empty])?;
            return Ok(tuple.into_any().unbind());
        }
        let p_repr: String = p.repr()?.extract()?;
        Err(PyKeyError::new_err(format!(
            "no transition handler registered for non-terminal phase {p_repr}"
        )))
    }
}

fn resolve_transition_arg<'py>(
    py: Python<'py>,
    transition: Option<Bound<'py, PyAny>>,
    transitions: Option<Bound<'py, PyAny>>,
    phase: &Bound<'py, PyAny>,
    is_terminal: Option<&Bound<'py, PyAny>>,
    ctx: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyAny>> {
    let transition = transition.filter(|t| !t.is_none());
    let transitions = transitions.filter(|t| !t.is_none());
    let ctx_py = ctx.filter(|c| !c.is_none()).map(|c| c.clone().unbind());
    match (transition, transitions) {
        (Some(_), Some(_)) => Err(PyValueError::new_err(
            "pass either `transition` or `transitions`, not both",
        )),
        (None, None) => Err(PyValueError::new_err(
            "pass either `transition` or `transitions`",
        )),
        (Some(t), None) => {
            ensure_callable(&t, "transition")?;
            if let Some(ctx_obj) = ctx_py {
                let wrapped = Py::new(
                    py,
                    PyCtxTransition {
                        transition: t.unbind(),
                        ctx: ctx_obj,
                    },
                )?;
                Ok(wrapped.into_bound(py).into_any())
            } else {
                Ok(t)
            }
        }
        (None, Some(map)) => {
            ensure_callable(phase, "phase")?;
            let is_term_py = match is_terminal {
                Some(cb) if !cb.is_none() => {
                    ensure_callable(cb, "terminal")?;
                    Some(cb.clone().unbind())
                }
                _ => None,
            };
            let handlers = PyDict::new(py);
            if let Ok(dict) = map.cast::<PyDict>() {
                for (k, v) in dict.iter() {
                    if !v.is_callable() {
                        let k_repr: String = k.repr()?.extract()?;
                        return Err(PyTypeError::new_err(format!(
                            "transitions[{k_repr}] must be callable"
                        )));
                    }
                    handlers.set_item(k, v)?;
                }
            } else {
                let map_abc = py.import("collections.abc")?.getattr("Mapping")?;
                if !map.is_instance(&map_abc)? {
                    return Err(PyTypeError::new_err(
                        "transitions must be a mapping of phase -> callable",
                    ));
                }
                for item in map.call_method0("items")?.try_iter()? {
                    let pair = item?;
                    let k = pair.get_item(0)?;
                    let v = pair.get_item(1)?;
                    if !v.is_callable() {
                        let k_repr: String = k.repr()?.extract()?;
                        return Err(PyTypeError::new_err(format!(
                            "transitions[{k_repr}] must be callable"
                        )));
                    }
                    handlers.set_item(k, v)?;
                }
            }
            let dispatcher = Py::new(
                py,
                PyPhaseDispatcher {
                    handlers: handlers.unbind(),
                    phase: phase.clone().unbind(),
                    is_terminal: is_term_py,
                    ctx: ctx_py,
                },
            )?;
            Ok(dispatcher.into_bound(py).into_any())
        }
    }
}

#[pyclass]
struct PyStaticEvents {
    events: Py<PyList>,
}

#[pymethods]
impl PyStaticEvents {
    #[pyo3(signature = (_state))]
    fn __call__(&self, py: Python<'_>, _state: &Bound<'_, PyAny>) -> Py<PyList> {
        self.events.clone_ref(py)
    }
}

fn normalize_events_arg(py: Python<'_>, events: Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    if events.is_callable() {
        return Ok(events.unbind());
    }
    if events.is_instance_of::<PyString>()
        || events.is_instance_of::<PyBytes>()
        || events.is_instance_of::<PyByteArray>()
    {
        return Err(PyTypeError::new_err(
            "events must be a callable or a sequence of events",
        ));
    }
    let is_seq = events.is_instance_of::<PyList>() || events.is_instance_of::<PyTuple>() || {
        let seq_abc = py.import("collections.abc")?.getattr("Sequence")?;
        events.is_instance(&seq_abc)?
    };
    if !is_seq {
        return Err(PyTypeError::new_err(
            "events must be a callable or a sequence of events",
        ));
    }
    let mut items = Vec::new();
    for item in events.try_iter()? {
        items.push(item?.unbind());
    }
    let list = PyList::new(py, items)?.unbind();
    Ok(Py::new(py, PyStaticEvents { events: list })?.into_any())
}

fn format_runner_violation(
    py: Python<'_>,
    kind: &str,
    rule: &str,
    message: &str,
    trace: &[Py<PyAny>],
    failing_event: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    let total = trace.len() + usize::from(failing_event.is_some());
    let mut out = format!("FAIL [{kind}] {rule}: {message}");
    if total == 0 {
        out.push_str("\n  trace: (initial state, 0 steps)");
    } else {
        let step_word = if total == 1 { "step" } else { "steps" };
        let _ = write!(out, "\n  trace ({total} {step_word}):");
        for (idx, item) in trace.iter().enumerate() {
            let item_repr: String = item.bind(py).repr()?.extract()?;
            let _ = write!(out, "\n    {}. {item_repr}", idx + 1);
        }
        if let Some(ev) = failing_event {
            let ev_repr: String = ev.repr()?.extract()?;
            let _ = write!(out, "\n    {total}. {ev_repr}");
        }
    }
    Ok(out)
}

fn check_py_invariants(
    py: Python<'_>,
    invariants: &[NamedRule],
    in_phase: &[PhaseRule],
    phase_fn: &Py<PyAny>,
    state: &Bound<'_, PyAny>,
    trace: &[Py<PyAny>],
    failing_event: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    for rule in invariants {
        let res = rule.callback.bind(py).call1((state,))?;
        if let Err(msg) = interpret_rule_result(&rule.name, &res)? {
            let formatted =
                format_runner_violation(py, "invariant", &rule.name, &msg, trace, failing_event)?;
            return Err(PyAssertionError::new_err(formatted));
        }
    }
    if !in_phase.is_empty() {
        let state_phase = phase_fn.bind(py).call1((state,))?;
        for rule in in_phase {
            if state_phase.eq(rule.phase.bind(py))? {
                let res = rule.callback.bind(py).call1((state,))?;
                if let Err(msg) = interpret_rule_result(&rule.name, &res)? {
                    let formatted = format_runner_violation(
                        py,
                        "invariant",
                        &rule.name,
                        &msg,
                        trace,
                        failing_event,
                    )?;
                    return Err(PyAssertionError::new_err(formatted));
                }
            }
        }
    }
    Ok(())
}

/// Stateful, rule-checked runner created via `Model.runner(init)`.
#[pyclass(name = "Runner")]
pub struct PyRunner {
    state: Py<PyAny>,
    trace: Vec<Py<PyAny>>,
    transition: Py<PyAny>,
    phase: Py<PyAny>,
    is_terminal: Option<Py<PyAny>>,
    invariants: Vec<NamedRule>,
    pre: Vec<NamedRule>,
    post: Vec<NamedRule>,
    in_phase: Vec<PhaseRule>,
    on_enter: Vec<PhaseRule>,
    on_exit: Vec<PhaseRule>,
    on_transition: Vec<TransitionRule>,
    forbid_transition: Vec<(Py<PyAny>, Py<PyAny>)>,
    no_effects_in: Vec<Py<PyAny>>,
    forbid_effect_in: Vec<PhaseRule>,
    effect_requires: Vec<EffectRequiresRule>,
    terminal_immutable: bool,
}

impl PyRunner {
    fn step_inner(
        &mut self,
        py: Python<'_>,
        event: &Bound<'_, PyAny>,
    ) -> PyResult<(Py<PyAny>, Vec<Py<PyAny>>)> {
        let cur_state = self.state.bind(py);
        for rule in &self.pre {
            let res = rule.callback.bind(py).call1((cur_state, event))?;
            if let Err(msg) = interpret_rule_result(&rule.name, &res)? {
                let formatted =
                    format_runner_violation(py, "pre", &rule.name, &msg, &self.trace, Some(event))?;
                return Err(PyAssertionError::new_err(formatted));
            }
        }

        let res = self.transition.bind(py).call1((cur_state, event))?;
        let tuple = res.cast::<PyTuple>().map_err(|_| {
            PyTypeError::new_err(
                "transition(state, event) must return a (next_state, effects) 2-tuple",
            )
        })?;
        if tuple.len() != 2 {
            return Err(PyTypeError::new_err(
                "transition(state, event) must return a (next_state, effects) 2-tuple",
            ));
        }
        let next_state = tuple.get_item(0)?;
        let effects_obj = tuple.get_item(1)?;
        let mut effects_vec = Vec::new();
        for item in effects_obj.try_iter()? {
            effects_vec.push(item?.unbind());
        }
        let effects_list = PyList::new(py, effects_vec.iter().map(|e| e.clone_ref(py)))?;

        for rule in &self.post {
            let res =
                rule.callback
                    .bind(py)
                    .call1((cur_state, event, &next_state, &effects_list))?;
            if let Err(msg) = interpret_rule_result(&rule.name, &res)? {
                let formatted = format_runner_violation(
                    py,
                    "post",
                    &rule.name,
                    &msg,
                    &self.trace,
                    Some(event),
                )?;
                return Err(PyAssertionError::new_err(formatted));
            }
        }

        if !self.on_enter.is_empty()
            || !self.on_exit.is_empty()
            || !self.on_transition.is_empty()
            || !self.forbid_transition.is_empty()
            || !self.no_effects_in.is_empty()
            || !self.forbid_effect_in.is_empty()
        {
            let prev_phase = self.phase.bind(py).call1((cur_state,))?;
            let next_phase = self.phase.bind(py).call1((&next_state,))?;
            for rule in &self.on_enter {
                let target = rule.phase.bind(py);
                if !prev_phase.eq(target)? && next_phase.eq(target)? {
                    let res = rule.callback.bind(py).call1((
                        cur_state,
                        event,
                        &next_state,
                        &effects_list,
                    ))?;
                    if let Err(msg) = interpret_rule_result(&rule.name, &res)? {
                        let formatted = format_runner_violation(
                            py,
                            "post",
                            &rule.name,
                            &msg,
                            &self.trace,
                            Some(event),
                        )?;
                        return Err(PyAssertionError::new_err(formatted));
                    }
                }
            }
            for rule in &self.on_exit {
                let target = rule.phase.bind(py);
                if prev_phase.eq(target)? && !next_phase.eq(target)? {
                    let res = rule.callback.bind(py).call1((
                        cur_state,
                        event,
                        &next_state,
                        &effects_list,
                    ))?;
                    if let Err(msg) = interpret_rule_result(&rule.name, &res)? {
                        let formatted = format_runner_violation(
                            py,
                            "post",
                            &rule.name,
                            &msg,
                            &self.trace,
                            Some(event),
                        )?;
                        return Err(PyAssertionError::new_err(formatted));
                    }
                }
            }
            for rule in &self.on_transition {
                if prev_phase.eq(rule.from_phase.bind(py))?
                    && next_phase.eq(rule.to_phase.bind(py))?
                {
                    let res = rule.callback.bind(py).call1((
                        cur_state,
                        event,
                        &next_state,
                        &effects_list,
                    ))?;
                    if let Err(msg) = interpret_rule_result(&rule.name, &res)? {
                        let formatted = format_runner_violation(
                            py,
                            "post",
                            &rule.name,
                            &msg,
                            &self.trace,
                            Some(event),
                        )?;
                        return Err(PyAssertionError::new_err(formatted));
                    }
                }
            }
            for (from_p, to_p) in &self.forbid_transition {
                if prev_phase.eq(from_p.bind(py))? && next_phase.eq(to_p.bind(py))? {
                    let from_repr = from_p.bind(py).repr()?.to_string_lossy().into_owned();
                    let to_repr = to_p.bind(py).repr()?.to_string_lossy().into_owned();
                    let name = format!("forbid_transition({from_repr} -> {to_repr})");
                    let msg = format!("forbidden transition {from_repr} -> {to_repr}");
                    let formatted =
                        format_runner_violation(py, "post", &name, &msg, &self.trace, Some(event))?;
                    return Err(PyAssertionError::new_err(formatted));
                }
            }
            for target_p in &self.no_effects_in {
                if prev_phase.eq(target_p.bind(py))? && !effects_vec.is_empty() {
                    let repr = target_p.bind(py).repr()?.to_string_lossy().into_owned();
                    let name = format!("no_effects_in({repr})");
                    let msg = format!("emitted effect(s) while in phase {repr}");
                    let formatted =
                        format_runner_violation(py, "post", &name, &msg, &self.trace, Some(event))?;
                    return Err(PyAssertionError::new_err(formatted));
                }
            }
            for rule in &self.forbid_effect_in {
                if prev_phase.eq(rule.phase.bind(py))? {
                    let pred = rule.callback.bind(py);
                    for fx in &effects_vec {
                        if pred.call1((fx.bind(py),))?.is_truthy()? {
                            let formatted = format_runner_violation(
                                py,
                                "post",
                                &rule.name,
                                &format!("Rule `{}` returned False", rule.name),
                                &self.trace,
                                Some(event),
                            )?;
                            return Err(PyAssertionError::new_err(formatted));
                        }
                    }
                }
            }
        }

        for rule in &self.effect_requires {
            let is_effect = rule.is_effect.bind(py);
            let mut matched = false;
            for fx in &effects_vec {
                if is_effect.call1((fx.bind(py),))?.is_truthy()? {
                    matched = true;
                    break;
                }
            }
            if matched {
                let res = rule
                    .allowed_when
                    .bind(py)
                    .call1((cur_state, event, &next_state))?;
                if let Err(msg) = interpret_rule_result(&rule.name, &res)? {
                    let formatted = format_runner_violation(
                        py,
                        "post",
                        &rule.name,
                        &msg,
                        &self.trace,
                        Some(event),
                    )?;
                    return Err(PyAssertionError::new_err(formatted));
                }
            }
        }

        if self.terminal_immutable
            && let Some(ref is_term) = self.is_terminal
            && is_term.bind(py).call1((cur_state,))?.is_truthy()?
            && (!next_state.eq(cur_state)? || !effects_vec.is_empty())
        {
            let formatted = format_runner_violation(
                py,
                "post",
                "terminal_immutable",
                "terminal state mutated or emitted effects",
                &self.trace,
                Some(event),
            )?;
            return Err(PyAssertionError::new_err(formatted));
        }

        check_py_invariants(
            py,
            &self.invariants,
            &self.in_phase,
            &self.phase,
            &next_state,
            &self.trace,
            Some(event),
        )?;

        let next_py = next_state.unbind();
        self.state = next_py.clone_ref(py);
        self.trace.push(event.clone().unbind());
        Ok((next_py, effects_vec))
    }
}

#[pymethods]
impl PyRunner {
    #[getter]
    fn state(&self, py: Python<'_>) -> Py<PyAny> {
        self.state.clone_ref(py)
    }

    #[getter]
    fn phase(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        Ok(self.phase.bind(py).call1((self.state.bind(py),))?.unbind())
    }

    #[getter]
    fn trace(&self, py: Python<'_>) -> PyResult<Py<PyList>> {
        Ok(PyList::new(py, self.trace.iter().map(|e| e.clone_ref(py)))?.unbind())
    }

    fn step(
        &mut self,
        py: Python<'_>,
        event: Bound<'_, PyAny>,
    ) -> PyResult<(Py<PyAny>, Py<PyList>)> {
        let (next_state, effects) = self.step_inner(py, &event)?;
        let effects_list = PyList::new(py, effects)?.unbind();
        Ok((next_state, effects_list))
    }
}

#[pyclass]
struct PyNeverRule {
    pred: Py<PyAny>,
}

#[pymethods]
impl PyNeverRule {
    #[pyo3(signature = (state))]
    fn __call__(&self, py: Python<'_>, state: &Bound<'_, PyAny>) -> PyResult<bool> {
        Ok(!self.pred.bind(py).call1((state,))?.is_truthy()?)
    }
}

#[pyclass]
struct PyForbidPhaseRule {
    phase_fn: Py<PyAny>,
    forbidden: Py<PyAny>,
    message: String,
}

#[pymethods]
impl PyForbidPhaseRule {
    #[pyo3(signature = (state))]
    fn __call__(&self, py: Python<'_>, state: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let p = self.phase_fn.bind(py).call1((state,))?;
        if p.eq(self.forbidden.bind(py))? {
            Ok(PyString::new(py, &self.message).into_any().unbind())
        } else {
            Ok(PyBool::new(py, true).to_owned().into_any().unbind())
        }
    }
}

#[pyclass]
struct PyAllowPhaseTransitionsRule {
    phase_fn: Py<PyAny>,
    allowed_cb: Option<Py<PyAny>>,
    allowed_pairs: Vec<(Py<PyAny>, Py<PyAny>)>,
}

#[pymethods]
impl PyAllowPhaseTransitionsRule {
    #[pyo3(signature = (prev, _event, next, _effects))]
    fn __call__(
        &self,
        py: Python<'_>,
        prev: &Bound<'_, PyAny>,
        _event: &Bound<'_, PyAny>,
        next: &Bound<'_, PyAny>,
        _effects: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let p_old = self.phase_fn.bind(py).call1((prev,))?;
        let p_new = self.phase_fn.bind(py).call1((next,))?;
        let ok = if let Some(ref cb) = self.allowed_cb {
            cb.bind(py).call1((&p_old, &p_new))?.is_truthy()?
        } else {
            let mut found = false;
            for (from_p, to_p) in &self.allowed_pairs {
                if p_old.eq(from_p.bind(py))? && p_new.eq(to_p.bind(py))? {
                    found = true;
                    break;
                }
            }
            found
        };
        if ok {
            Ok(PyBool::new(py, true).to_owned().into_any().unbind())
        } else {
            let old_repr: String = p_old.repr()?.extract()?;
            let new_repr: String = p_new.repr()?.extract()?;
            let msg = format!("disallowed phase transition {old_repr} -> {new_repr}");
            Ok(PyString::new(py, &msg).into_any().unbind())
        }
    }
}

/// Directed graph of coarse machine phases extracted via bounded BFS.
#[pyclass(name = "PhaseGraph")]
pub struct PyPhaseGraph {
    #[pyo3(get)]
    pub initial: Py<PyAny>,
    #[pyo3(get)]
    pub phases: Py<PyList>,
    #[pyo3(get)]
    pub terminals: Py<PyList>,
    #[pyo3(get)]
    pub edges: Py<PyDict>,
    inner: SpectrePhaseGraph<String>,
}

#[pymethods]
impl PyPhaseGraph {
    fn to_mermaid(&self) -> String {
        self.inner.to_mermaid()
    }

    fn to_dot(&self) -> String {
        self.inner.to_dot()
    }

    fn to_latex(&self) -> String {
        self.inner.to_latex()
    }

    fn __str__(&self) -> String {
        self.inner.to_mermaid()
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let init_repr: String = self.initial.bind(py).repr()?.extract()?;
        Ok(format!(
            "PhaseGraph(initial={init_repr}, phases={}, terminals={}, edges={})",
            self.phases.bind(py).len(),
            self.terminals.bind(py).len(),
            self.edges.bind(py).len(),
        ))
    }
}

/// Reusable state machine model bundling initial state, transition, events, phase, and rules.
#[pyclass(name = "Model")]
pub struct PyModel {
    init: Py<PyAny>,
    ctx: Option<Py<PyAny>>,
    transition: Py<PyAny>,
    events: Py<PyAny>,
    phase: Py<PyAny>,
    allowed_phases: Option<Vec<Py<PyAny>>>,
    terminal: Option<Py<PyAny>>,
    invariants: Vec<NamedRule>,
    pre: Vec<NamedRule>,
    post: Vec<NamedRule>,
    lints: Vec<NamedRule>,
    in_phase: Vec<PhaseRule>,
    on_enter: Vec<PhaseRule>,
    on_exit: Vec<PhaseRule>,
    on_transition: Vec<TransitionRule>,
    forbid_transition: Vec<(Py<PyAny>, Py<PyAny>)>,
    no_effects_in: Vec<Py<PyAny>>,
    forbid_effect_in: Vec<PhaseRule>,
    effect_requires: Vec<EffectRequiresRule>,
    terminal_immutable: bool,
    can_always_reach_terminal: bool,
    can_always_reach: Vec<NamedRule>,
    count_transitions: Vec<NamedRule>,
    track_max: Vec<NamedRule>,
    require_phases: Option<Vec<Py<PyAny>>>,
    warn_vacuous_rules: bool,
    warn_high_branching: Option<usize>,
    warn_dead_events: bool,
    expected_dead_events: Option<Vec<Py<PyAny>>>,
    warn_dead_ends: bool,
    state_key: Option<Py<PyAny>>,
}

#[pymethods]
impl PyModel {
    #[new]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        init,
        transition=None,
        events=None,
        *,
        phase=None,
        phases=None,
        terminal=None,
        ctx=None,
        state_key=None,
        transitions=None,
    ))]
    fn new(
        py: Python<'_>,
        init: Bound<'_, PyAny>,
        transition: Option<Bound<'_, PyAny>>,
        events: Option<Bound<'_, PyAny>>,
        phase: Option<Bound<'_, PyAny>>,
        phases: Option<Bound<'_, PyAny>>,
        terminal: Option<Bound<'_, PyAny>>,
        ctx: Option<Bound<'_, PyAny>>,
        state_key: Option<Bound<'_, PyAny>>,
        transitions: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let events = events
            .filter(|e| !e.is_none())
            .ok_or_else(|| PyTypeError::new_err("Model() missing required argument: 'events'"))?;
        let has_explicit_phase = phase.as_ref().is_some_and(|p| !p.is_none());
        let phase_bound = match phase.filter(|p| !p.is_none()) {
            Some(p) => {
                ensure_callable(&p, "phase")?;
                p
            }
            None => {
                if transitions.as_ref().is_some_and(|t| !t.is_none()) {
                    return Err(PyValueError::new_err(
                        "`phase` callable is required when using `transitions`",
                    ));
                }
                if phases.as_ref().is_some_and(|p| !p.is_none()) {
                    return Err(PyValueError::new_err(
                        "`phase` callable is required when using `phases`",
                    ));
                }
                Py::new(py, PyDefaultPhase)?.into_bound(py).into_any()
            }
        };
        let allowed_phases = parse_allowed_phases(phases)?;
        if let Some(ref tr_obj) = transitions
            && !tr_obj.is_none()
            && let Ok(dict) = tr_obj.cast::<PyDict>()
        {
            for (k, _) in dict.iter() {
                validate_phase(py, allowed_phases.as_deref(), &k)?;
            }
        }
        let terminal_bound = match terminal.filter(|t| !t.is_none()) {
            Some(t) => {
                if t.is_callable() {
                    Some(t)
                } else if t.is_instance_of::<PyString>()
                    || t.is_instance_of::<PyBytes>()
                    || t.is_instance_of::<PyByteArray>()
                {
                    return Err(PyTypeError::new_err(
                        "terminal must be a callable (state) -> bool or an iterable of terminal phases",
                    ));
                } else if let Ok(iter) = t.try_iter() {
                    if !has_explicit_phase {
                        return Err(PyValueError::new_err(
                            "`phase` callable is required when passing a collection of terminal phases",
                        ));
                    }
                    let mut term_phases = Vec::new();
                    for item in iter {
                        let p = item?;
                        validate_phase(py, allowed_phases.as_deref(), &p)?;
                        term_phases.push(p.unbind());
                    }
                    let checker = Py::new(
                        py,
                        PyTerminalSet {
                            phase_fn: phase_bound.clone().unbind(),
                            terminals: term_phases,
                        },
                    )?;
                    Some(checker.into_bound(py).into_any())
                } else {
                    return Err(PyTypeError::new_err(
                        "terminal must be a callable (state) -> bool or an iterable of terminal phases",
                    ));
                }
            }
            None => None,
        };
        let transition_bound = resolve_transition_arg(
            py,
            transition,
            transitions,
            &phase_bound,
            terminal_bound.as_ref(),
            ctx.as_ref(),
        )?;
        let events_cb = normalize_events_arg(py, events)?;
        let resolved_state_key = match state_key.filter(|sk| !sk.is_none()) {
            Some(sk) => {
                ensure_callable(&sk, "state_key")?;
                Some(sk.unbind())
            }
            None => None,
        };
        let ctx_py = ctx.filter(|c| !c.is_none()).map(Bound::unbind);

        Ok(Self {
            init: init.unbind(),
            ctx: ctx_py,
            transition: transition_bound.unbind(),
            events: events_cb,
            phase: phase_bound.unbind(),
            allowed_phases,
            terminal: terminal_bound.map(Bound::unbind),
            invariants: Vec::new(),
            pre: Vec::new(),
            post: Vec::new(),
            lints: Vec::new(),
            in_phase: Vec::new(),
            on_enter: Vec::new(),
            on_exit: Vec::new(),
            on_transition: Vec::new(),
            forbid_transition: Vec::new(),
            no_effects_in: Vec::new(),
            forbid_effect_in: Vec::new(),
            effect_requires: Vec::new(),
            terminal_immutable: false,
            can_always_reach_terminal: false,
            can_always_reach: Vec::new(),
            count_transitions: Vec::new(),
            track_max: Vec::new(),
            require_phases: None,
            warn_vacuous_rules: false,
            warn_high_branching: None,
            warn_dead_events: false,
            expected_dead_events: None,
            warn_dead_ends: false,
            state_key: resolved_state_key,
        })
    }

    // ---- Layer 0 Primitives (7) ----

    fn invariant<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        check: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&check, "invariant")?;
        slf.invariants.push(NamedRule {
            name,
            callback: check.unbind(),
        });
        Ok(slf)
    }

    fn pre<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        check: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&check, "pre")?;
        slf.pre.push(NamedRule {
            name,
            callback: check.unbind(),
        });
        Ok(slf)
    }

    fn post<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        check: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&check, "post")?;
        slf.post.push(NamedRule {
            name,
            callback: check.unbind(),
        });
        Ok(slf)
    }

    fn can_always_reach<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        pred: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&pred, "can_always_reach")?;
        slf.can_always_reach.push(NamedRule {
            name,
            callback: pred.unbind(),
        });
        Ok(slf)
    }

    fn count_transitions<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        pred: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&pred, "count_transitions")?;
        if slf.count_transitions.iter().any(|r| r.name == name) {
            return Err(PyValueError::new_err(format!(
                "duplicate transition counter name: `{name}`"
            )));
        }
        slf.count_transitions.push(NamedRule {
            name,
            callback: pred.unbind(),
        });
        Ok(slf)
    }

    fn track_max<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        value: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&value, "track_max")?;
        if slf.track_max.iter().any(|r| r.name == name) {
            return Err(PyValueError::new_err(format!(
                "duplicate state maximum tracker name: `{name}`"
            )));
        }
        slf.track_max.push(NamedRule {
            name,
            callback: value.unbind(),
        });
        Ok(slf)
    }

    fn lint<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        check: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&check, "lint")?;
        slf.lints.push(NamedRule {
            name,
            callback: check.unbind(),
        });
        Ok(slf)
    }

    // ---- Layer 1 Helpers (18) ----

    fn never<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        pred: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&pred, "never")?;
        let py = slf.py();
        let cb = Py::new(
            py,
            PyNeverRule {
                pred: pred.unbind(),
            },
        )?
        .into_any();
        slf.invariants.push(NamedRule { name, callback: cb });
        Ok(slf)
    }

    fn in_phase<'py>(
        mut slf: PyRefMut<'py, Self>,
        phase: Bound<'py, PyAny>,
        name: String,
        pred: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&pred, "in_phase")?;
        let py = slf.py();
        validate_phase(py, slf.allowed_phases.as_deref(), &phase)?;
        slf.in_phase.push(PhaseRule {
            phase: phase.unbind(),
            name,
            callback: pred.unbind(),
        });
        Ok(slf)
    }

    fn on_enter<'py>(
        mut slf: PyRefMut<'py, Self>,
        phase: Bound<'py, PyAny>,
        name: String,
        pred: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&pred, "on_enter")?;
        let py = slf.py();
        validate_phase(py, slf.allowed_phases.as_deref(), &phase)?;
        slf.on_enter.push(PhaseRule {
            phase: phase.unbind(),
            name,
            callback: pred.unbind(),
        });
        Ok(slf)
    }

    fn on_exit<'py>(
        mut slf: PyRefMut<'py, Self>,
        phase: Bound<'py, PyAny>,
        name: String,
        pred: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&pred, "on_exit")?;
        let py = slf.py();
        validate_phase(py, slf.allowed_phases.as_deref(), &phase)?;
        slf.on_exit.push(PhaseRule {
            phase: phase.unbind(),
            name,
            callback: pred.unbind(),
        });
        Ok(slf)
    }

    fn on_transition<'py>(
        mut slf: PyRefMut<'py, Self>,
        from_phase: Bound<'py, PyAny>,
        to_phase: Bound<'py, PyAny>,
        name: String,
        pred: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&pred, "on_transition")?;
        let py = slf.py();
        validate_phase(py, slf.allowed_phases.as_deref(), &from_phase)?;
        validate_phase(py, slf.allowed_phases.as_deref(), &to_phase)?;
        slf.on_transition.push(TransitionRule {
            from_phase: from_phase.unbind(),
            to_phase: to_phase.unbind(),
            name,
            callback: pred.unbind(),
        });
        Ok(slf)
    }

    fn forbid_phase<'py>(
        mut slf: PyRefMut<'py, Self>,
        phase: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let py = slf.py();
        validate_phase(py, slf.allowed_phases.as_deref(), &phase)?;
        let label = phase.str()?.to_string_lossy().into_owned();
        let name = format!("forbid_phase({label})");
        let message = format!("reached forbidden phase {label}");
        let phase_fn = slf.phase.clone_ref(py);
        let cb = Py::new(
            py,
            PyForbidPhaseRule {
                phase_fn,
                forbidden: phase.unbind(),
                message,
            },
        )?
        .into_any();
        slf.invariants.push(NamedRule { name, callback: cb });
        Ok(slf)
    }

    fn forbid_transition<'py>(
        mut slf: PyRefMut<'py, Self>,
        from_phase: Bound<'py, PyAny>,
        to_phase: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let py = slf.py();
        validate_phase(py, slf.allowed_phases.as_deref(), &from_phase)?;
        validate_phase(py, slf.allowed_phases.as_deref(), &to_phase)?;
        slf.forbid_transition
            .push((from_phase.unbind(), to_phase.unbind()));
        Ok(slf)
    }

    fn no_effects_in<'py>(
        mut slf: PyRefMut<'py, Self>,
        phase: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let py = slf.py();
        validate_phase(py, slf.allowed_phases.as_deref(), &phase)?;
        slf.no_effects_in.push(phase.unbind());
        Ok(slf)
    }

    fn forbid_effect_in<'py>(
        mut slf: PyRefMut<'py, Self>,
        phase: Bound<'py, PyAny>,
        name: String,
        is_effect: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&is_effect, "forbid_effect_in")?;
        let py = slf.py();
        validate_phase(py, slf.allowed_phases.as_deref(), &phase)?;
        slf.forbid_effect_in.push(PhaseRule {
            phase: phase.unbind(),
            name,
            callback: is_effect.unbind(),
        });
        Ok(slf)
    }

    fn effect_requires<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        is_effect: Bound<'py, PyAny>,
        allowed_when: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&is_effect, "effect_requires")?;
        ensure_callable(&allowed_when, "effect_requires")?;
        slf.effect_requires.push(EffectRequiresRule {
            name,
            is_effect: is_effect.unbind(),
            allowed_when: allowed_when.unbind(),
        });
        Ok(slf)
    }

    fn allow_phase_transitions<'py>(
        mut slf: PyRefMut<'py, Self>,
        allowed: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let py = slf.py();
        let phase_fn = slf.phase.clone_ref(py);
        let rule_obj = if allowed.is_callable() {
            Py::new(
                py,
                PyAllowPhaseTransitionsRule {
                    phase_fn,
                    allowed_cb: Some(allowed.unbind()),
                    allowed_pairs: Vec::new(),
                },
            )?
            .into_any()
        } else if let Ok(dict) = allowed.cast::<PyDict>() {
            let mut pairs = Vec::new();
            for (from_p, to_iter) in dict.iter() {
                validate_phase(py, slf.allowed_phases.as_deref(), &from_p)?;
                for to_item in to_iter.try_iter()? {
                    let to_p = to_item?;
                    validate_phase(py, slf.allowed_phases.as_deref(), &to_p)?;
                    pairs.push((from_p.clone().unbind(), to_p.unbind()));
                }
            }
            Py::new(
                py,
                PyAllowPhaseTransitionsRule {
                    phase_fn,
                    allowed_cb: None,
                    allowed_pairs: pairs,
                },
            )?
            .into_any()
        } else {
            let map_abc = py.import("collections.abc")?.getattr("Mapping")?;
            let mut pairs = Vec::new();
            if allowed.is_instance(&map_abc)? {
                for item in allowed.call_method0("items")?.try_iter()? {
                    let pair = item?;
                    let from_p = pair.get_item(0)?;
                    let to_iter = pair.get_item(1)?;
                    validate_phase(py, slf.allowed_phases.as_deref(), &from_p)?;
                    for to_item in to_iter.try_iter()? {
                        let to_p = to_item?;
                        validate_phase(py, slf.allowed_phases.as_deref(), &to_p)?;
                        pairs.push((from_p.clone().unbind(), to_p.unbind()));
                    }
                }
            } else {
                for item in allowed.try_iter()? {
                    let pair = item?;
                    let tuple = pair.cast::<PyTuple>().map_err(|_| {
                        PyTypeError::new_err(
                            "allow_phase_transitions expects a callable, mapping of phase -> iterable[phase], or iterable of (from_phase, to_phase) 2-tuples",
                        )
                    })?;
                    if tuple.len() != 2 {
                        return Err(PyTypeError::new_err(
                            "allow_phase_transitions entries must be (from_phase, to_phase) 2-tuples",
                        ));
                    }
                    let from_p = tuple.get_item(0)?;
                    let to_p = tuple.get_item(1)?;
                    validate_phase(py, slf.allowed_phases.as_deref(), &from_p)?;
                    validate_phase(py, slf.allowed_phases.as_deref(), &to_p)?;
                    pairs.push((from_p.unbind(), to_p.unbind()));
                }
            }
            Py::new(
                py,
                PyAllowPhaseTransitionsRule {
                    phase_fn,
                    allowed_cb: None,
                    allowed_pairs: pairs,
                },
            )?
            .into_any()
        };
        slf.post.push(NamedRule {
            name: "allow_phase_transitions".to_owned(),
            callback: rule_obj,
        });
        Ok(slf)
    }

    fn can_always_reach_terminal<'py>(mut slf: PyRefMut<'py, Self>) -> PyRefMut<'py, Self> {
        slf.can_always_reach_terminal = true;
        slf
    }

    fn terminal_immutable<'py>(mut slf: PyRefMut<'py, Self>) -> PyRefMut<'py, Self> {
        slf.terminal_immutable = true;
        slf
    }

    fn require_phases<'py>(
        mut slf: PyRefMut<'py, Self>,
        phases: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let py = slf.py();
        let mut out = Vec::new();
        for item in phases.try_iter()? {
            let p = item?;
            validate_phase(py, slf.allowed_phases.as_deref(), &p)?;
            out.push(p.unbind());
        }
        slf.require_phases = Some(out);
        Ok(slf)
    }

    fn warn_vacuous_rules<'py>(mut slf: PyRefMut<'py, Self>) -> PyRefMut<'py, Self> {
        slf.warn_vacuous_rules = true;
        slf
    }

    fn warn_high_branching<'py>(
        mut slf: PyRefMut<'py, Self>,
        max_branching: usize,
    ) -> PyRefMut<'py, Self> {
        slf.warn_high_branching = Some(max_branching);
        slf
    }

    #[pyo3(signature = (events=None))]
    fn warn_dead_events<'py>(
        mut slf: PyRefMut<'py, Self>,
        events: Option<Bound<'py, PyAny>>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        slf.warn_dead_events = true;
        if let Some(ev_obj) = events.filter(|e| !e.is_none()) {
            if ev_obj.is_instance_of::<PyString>()
                || ev_obj.is_instance_of::<PyBytes>()
                || ev_obj.is_instance_of::<PyByteArray>()
            {
                return Err(PyTypeError::new_err(
                    "warn_dead_events `events` must be an iterable of events, not str/bytes",
                ));
            }
            let mut expected = Vec::new();
            for item in ev_obj.try_iter()? {
                expected.push(item?.unbind());
            }
            slf.expected_dead_events = Some(expected);
        }
        Ok(slf)
    }

    fn warn_dead_ends<'py>(mut slf: PyRefMut<'py, Self>) -> PyRefMut<'py, Self> {
        slf.warn_dead_ends = true;
        slf
    }

    fn state_key<'py>(
        mut slf: PyRefMut<'py, Self>,
        state_key: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&state_key, "state_key")?;
        slf.state_key = Some(state_key.unbind());
        Ok(slf)
    }

    // ---- Verification & Runtime Methods ----

    #[pyo3(signature = (max_states=10_000, *, max_depth=None, fuzz=None, seeds=None))]
    fn verify(
        &self,
        py: Python<'_>,
        max_states: usize,
        max_depth: Option<usize>,
        fuzz: Option<Bound<'_, PyAny>>,
        seeds: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyVerifyReport>> {
        let req_phases = match self.require_phases {
            Some(ref saved) => {
                let list = PyList::new(py, saved.iter().map(|p| p.clone_ref(py)))?.unbind();
                Some(list)
            }
            None => None,
        };
        let (init_arg, seeds_arg) = match seeds.filter(|s| !s.is_none()) {
            Some(s) => (None, Some(s)),
            None => (Some(self.init.bind(py).clone()), None),
        };
        verify_impl(
            py,
            init_arg,
            seeds_arg,
            self.transition.bind(py).clone(),
            self.events.bind(py).clone(),
            self.phase.bind(py).clone(),
            self.terminal.as_ref().map(|cb| cb.bind(py).clone()),
            clone_named_rules(py, &self.invariants),
            clone_named_rules(py, &self.pre),
            clone_named_rules(py, &self.post),
            clone_phase_rules(py, &self.in_phase),
            clone_phase_rules(py, &self.on_enter),
            clone_phase_rules(py, &self.on_exit),
            clone_transition_rules(py, &self.on_transition),
            self.forbid_transition
                .iter()
                .map(|(f, t)| (f.clone_ref(py), t.clone_ref(py)))
                .collect(),
            self.no_effects_in.iter().map(|p| p.clone_ref(py)).collect(),
            clone_phase_rules(py, &self.forbid_effect_in),
            clone_effect_requires_rules(py, &self.effect_requires),
            self.terminal_immutable,
            self.can_always_reach_terminal,
            clone_named_rules(py, &self.can_always_reach),
            clone_named_rules(py, &self.count_transitions),
            clone_named_rules(py, &self.track_max),
            max_states,
            max_depth,
            fuzz,
            req_phases,
            self.warn_dead_ends,
            self.warn_vacuous_rules,
            self.warn_high_branching,
            self.warn_dead_events,
            self.expected_dead_events
                .as_ref()
                .map(|evs| evs.iter().map(|e| e.clone_ref(py)).collect()),
            clone_named_rules(py, &self.lints),
            self.state_key.as_ref().map(|f| f.clone_ref(py)),
        )
    }

    #[pyo3(signature = (max_states=10_000))]
    fn graph(&self, py: Python<'_>, max_states: usize) -> PyResult<PyPhaseGraph> {
        let mut ctx = PyVerifyContext::new(
            py,
            self.transition.bind(py).clone(),
            self.phase.bind(py).clone(),
            self.terminal.as_ref().map(|cb| cb.bind(py).clone()),
        )?;
        let init_state = ctx.intern_py(py, self.init.bind(py))?;
        let guard = ContextGuard::install(ctx)?;
        let events_cb = make_events_callback(self.events.clone_ref(py));
        let raw_graph = if let Some(ref sk) = self.state_key {
            let key_cb = make_state_key_callback(sk.clone_ref(py));
            SpectrePhaseGraph::from_machine_bounded_with_key::<PyMachine, _, InternedVal, _>(
                &init_state,
                &(),
                &events_cb,
                max_states,
                key_cb,
            )
        } else {
            SpectrePhaseGraph::from_machine_bounded::<PyMachine, _>(
                &init_state,
                &(),
                &events_cb,
                max_states,
            )
        };
        let mut ctx = guard
            .take_ctx()
            .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
        if let Some(err) = ctx.py_err.take() {
            return Err(err);
        }

        let phase_label = |id: InternedVal| -> PyResult<String> {
            Ok(ctx
                .get_py(py, id)
                .bind(py)
                .str()?
                .to_string_lossy()
                .into_owned())
        };

        let init_py = ctx.get_py(py, raw_graph.initial);
        let init_str = phase_label(raw_graph.initial)?;

        let py_phases = PyList::empty(py);
        let mut str_phases = BTreeSet::new();
        for &p in &raw_graph.phases {
            py_phases.append(ctx.get_py(py, p))?;
            str_phases.insert(phase_label(p)?);
        }

        let py_terminals = PyList::empty(py);
        let mut str_terminals = BTreeSet::new();
        for &t in &raw_graph.terminals {
            py_terminals.append(ctx.get_py(py, t))?;
            str_terminals.insert(phase_label(t)?);
        }

        let py_edges = PyDict::new(py);
        let mut str_edges: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
        for ((from_id, to_id), labels) in &raw_graph.edges {
            let from_py = ctx.get_py(py, *from_id);
            let to_py = ctx.get_py(py, *to_id);
            let key_tuple = PyTuple::new(py, [from_py, to_py])?;
            let labels_list = PyList::new(py, labels.iter().cloned())?;
            py_edges.set_item(key_tuple, labels_list)?;
            str_edges
                .entry((phase_label(*from_id)?, phase_label(*to_id)?))
                .or_default()
                .extend(labels.iter().cloned());
        }

        let inner = SpectrePhaseGraph {
            initial: init_str,
            phases: str_phases,
            terminals: str_terminals,
            edges: str_edges,
        };

        Ok(PyPhaseGraph {
            initial: init_py,
            phases: py_phases.unbind(),
            terminals: py_terminals.unbind(),
            edges: py_edges.unbind(),
            inner,
        })
    }

    #[pyo3(signature = (init=None))]
    fn runner(&self, py: Python<'_>, init: Option<Bound<'_, PyAny>>) -> PyResult<PyRunner> {
        let init_state = init
            .filter(|i| !i.is_none())
            .unwrap_or_else(|| self.init.bind(py).clone());
        check_py_invariants(
            py,
            &self.invariants,
            &self.in_phase,
            &self.phase,
            &init_state,
            &[],
            None,
        )?;
        Ok(PyRunner {
            state: init_state.unbind(),
            trace: Vec::new(),
            transition: self.transition.clone_ref(py),
            phase: self.phase.clone_ref(py),
            is_terminal: self.terminal.as_ref().map(|cb| cb.clone_ref(py)),
            invariants: clone_named_rules(py, &self.invariants),
            pre: clone_named_rules(py, &self.pre),
            post: clone_named_rules(py, &self.post),
            in_phase: clone_phase_rules(py, &self.in_phase),
            on_enter: clone_phase_rules(py, &self.on_enter),
            on_exit: clone_phase_rules(py, &self.on_exit),
            on_transition: clone_transition_rules(py, &self.on_transition),
            forbid_transition: self
                .forbid_transition
                .iter()
                .map(|(f, t)| (f.clone_ref(py), t.clone_ref(py)))
                .collect(),
            no_effects_in: self.no_effects_in.iter().map(|p| p.clone_ref(py)).collect(),
            forbid_effect_in: clone_phase_rules(py, &self.forbid_effect_in),
            effect_requires: clone_effect_requires_rules(py, &self.effect_requires),
            terminal_immutable: self.terminal_immutable,
        })
    }

    #[getter]
    fn init(&self, py: Python<'_>) -> Py<PyAny> {
        self.init.clone_ref(py)
    }

    #[getter]
    fn ctx(&self, py: Python<'_>) -> Option<Py<PyAny>> {
        self.ctx.as_ref().map(|c| c.clone_ref(py))
    }

    #[getter]
    fn transition(&self, py: Python<'_>) -> Py<PyAny> {
        self.transition.clone_ref(py)
    }

    #[getter]
    fn phase(&self, py: Python<'_>) -> Py<PyAny> {
        self.phase.clone_ref(py)
    }

    #[getter]
    fn terminal(&self, py: Python<'_>) -> Option<Py<PyAny>> {
        self.terminal.as_ref().map(|f| f.clone_ref(py))
    }

    #[pyo3(signature = (driver=None, *, max_effect_steps = 1000))]
    fn actor(
        &self,
        py: Python<'_>,
        driver: Option<Bound<'_, PyAny>>,
        max_effect_steps: usize,
    ) -> PyResult<Py<PyAny>> {
        let spectre_mod = py.import("spectre")?;
        let actor_cls = spectre_mod.getattr("Actor")?;
        let kwargs = PyDict::new(py);
        kwargs.set_item("transition", self.transition.bind(py))?;
        kwargs.set_item("phase", self.phase.bind(py))?;
        if let Some(ref is_term) = self.terminal {
            kwargs.set_item("terminal", is_term.bind(py))?;
        }
        kwargs.set_item("max_effect_steps", max_effect_steps)?;
        let init_obj = self.init.bind(py);
        let driver_arg: Py<PyAny> = match driver {
            Some(d) => d.unbind(),
            None => py.None(),
        };
        Ok(actor_cls
            .call((init_obj, driver_arg), Some(&kwargs))?
            .unbind())
    }

    #[pyo3(signature = (trace, *, init=None))]
    fn replay(
        &self,
        py: Python<'_>,
        trace: Bound<'_, PyAny>,
        init: Option<Bound<'_, PyAny>>,
    ) -> PyResult<(Py<PyAny>, Py<PyList>)> {
        let mut runner = self.runner(py, init)?;
        let mut all_effects = Vec::new();
        for item in trace.try_iter()? {
            let event = item?;
            let (_next, step_effects) = runner.step_inner(py, &event)?;
            all_effects.extend(step_effects);
        }
        let effects_list = PyList::new(py, all_effects)?.unbind();
        Ok((runner.state, effects_list))
    }
}

/// Result returned by [`check_lock_order`].
#[pyclass(name = "LockOrderReport")]
struct PyLockOrderReport {
    #[pyo3(get)]
    ok: bool,
    #[pyo3(get)]
    cycle: Option<Vec<String>>,
    #[pyo3(get)]
    states_explored: usize,
    #[pyo3(get)]
    is_exhaustive: bool,
}

#[pymethods]
impl PyLockOrderReport {
    fn __repr__(&self) -> String {
        format!(
            "LockOrderReport(ok={}, cycle={:?}, states_explored={}, is_exhaustive={})",
            if self.ok { "True" } else { "False" },
            self.cycle,
            self.states_explored,
            if self.is_exhaustive { "True" } else { "False" },
        )
    }

    fn __str__(&self) -> String {
        let mode = if self.is_exhaustive {
            "exhaustive"
        } else {
            "truncated"
        };
        if self.ok {
            format!(
                "PASS ({mode}): {} states explored, acyclic",
                self.states_explored
            )
        } else if let Some(ref cycle) = self.cycle {
            format!(
                "FAIL ({mode}): lock cycle {} ({} states explored)",
                cycle.join(" -> "),
                self.states_explored
            )
        } else {
            format!(
                "FAIL ({mode}): lock cycle detected ({} states explored)",
                self.states_explored
            )
        }
    }
}

/// Check lock acquisition ordering by walking reachable transitions via bounded BFS,
/// building the directed resource lock-order graph (`held -> requested`), and checking
/// for cycles. Returns a [`LockOrderReport`] indicating whether the graph is acyclic,
/// any detected cycle path, the number of states explored, and whether BFS was exhaustive.
#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (
    init,
    transition=None,
    events=None,
    phase=None,
    held=None,
    requested=None,
    *,
    transitions=None,
    is_terminal=None,
    max_states=10_000,
))]
fn check_lock_order(
    py: Python<'_>,
    init: Bound<'_, PyAny>,
    transition: Option<Bound<'_, PyAny>>,
    events: Option<Bound<'_, PyAny>>,
    phase: Option<Bound<'_, PyAny>>,
    held: Option<Bound<'_, PyAny>>,
    requested: Option<Bound<'_, PyAny>>,
    transitions: Option<Bound<'_, PyAny>>,
    is_terminal: Option<Bound<'_, PyAny>>,
    max_states: usize,
) -> PyResult<PyLockOrderReport> {
    let events = events.filter(|e| !e.is_none()).ok_or_else(|| {
        PyTypeError::new_err("check_lock_order() missing required argument: 'events'")
    })?;
    let phase = phase.filter(|p| !p.is_none()).ok_or_else(|| {
        PyTypeError::new_err("check_lock_order() missing required argument: 'phase'")
    })?;
    let held = held.filter(|h| !h.is_none()).ok_or_else(|| {
        PyTypeError::new_err("check_lock_order() missing required argument: 'held'")
    })?;
    let requested = requested.filter(|r| !r.is_none()).ok_or_else(|| {
        PyTypeError::new_err("check_lock_order() missing required argument: 'requested'")
    })?;
    let transition = resolve_transition_arg(
        py,
        transition,
        transitions,
        &phase,
        is_terminal.as_ref(),
        None,
    )?;
    ensure_callable(&events, "events")?;
    ensure_callable(&held, "held")?;
    ensure_callable(&requested, "requested")?;

    let mut ctx = PyVerifyContext::new(py, transition, phase, None)?;
    let init_state = ctx.intern_py(py, &init)?;
    let guard = ContextGuard::install(ctx)?;

    let events_cb = make_events_callback(events.unbind());
    let held_fn = held.unbind();
    let req_fn = requested.unbind();

    let make_resource_cb = |cb: Py<PyAny>| {
        move |state: &InternedVal, event: &InternedVal| -> Vec<String> {
            Python::attach(|py| {
                let Some((py_state, py_event)) = ACTIVE_CTX.with(|slot| {
                    let borrow = slot.borrow();
                    let ctx = borrow.as_ref()?;
                    if ctx.py_err.is_some() {
                        return None;
                    }
                    Some((ctx.get_py(py, *state), ctx.get_py(py, *event)))
                }) else {
                    return Vec::new();
                };
                let res = (|| -> PyResult<Vec<String>> {
                    let iterable = cb.bind(py).call1((py_state, py_event))?;
                    let mut out = Vec::new();
                    for item in iterable.try_iter()? {
                        out.push(item?.extract::<String>()?);
                    }
                    Ok(out)
                })();
                match res {
                    Ok(list) => list,
                    Err(err) => {
                        record_py_err(err);
                        Vec::new()
                    }
                }
            })
        }
    };

    let explored = Cell::new(0usize);
    let report = spectre_check_lock_order::<PyMachine, String, _, _, _>(
        &init_state,
        &(),
        |state| {
            explored.set(explored.get() + 1);
            events_cb(state)
        },
        make_resource_cb(held_fn),
        make_resource_cb(req_fn),
        max_states,
    );

    let mut ctx = guard
        .take_ctx()
        .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
    if let Some(err) = ctx.py_err.take() {
        return Err(err);
    }

    match report.cycle {
        None => Ok(PyLockOrderReport {
            ok: true,
            cycle: None,
            states_explored: report.states_explored(),
            is_exhaustive: report.is_exhaustive(),
        }),
        Some(cycle) => Ok(PyLockOrderReport {
            ok: false,
            cycle: Some(cycle.path),
            states_explored: explored.get(),
            is_exhaustive: false,
        }),
    }
}

/// Native Python extension module exposing `spectre::verify` in-process.
#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyFuzzOptions>()?;
    m.add_class::<PyLintWarning>()?;
    m.add_class::<PyLockOrderReport>()?;
    m.add_class::<PyModel>()?;
    m.add_class::<PyPhaseGraph>()?;
    m.add_class::<PyRunner>()?;
    m.add_class::<PyTraceStep>()?;
    m.add_class::<PyVerifyReport>()?;
    m.add_class::<PyViolation>()?;
    m.add_function(wrap_pyfunction!(check_lock_order, m)?)?;
    Ok(())
}
