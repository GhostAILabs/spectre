use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::CStr;
use std::fmt::Write as _;
use std::hash::{BuildHasherDefault, Hasher};

use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{
    PyBool, PyByteArray, PyBytes, PyDict, PyFloat, PyFrozenSet, PyInt, PyList, PyModule, PySet,
    PyString, PyTuple,
};
use spectre::__private::select_weighted_event;
use spectre::system::{Network as SpectreNetwork, SystemEventKind};
use spectre::{HasPhase, Machine};

/// Fast non-cryptographic hasher for canonical state keys (same multiply-xor as FxHash).
#[derive(Default)]
pub(crate) struct FxHasher {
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

pub(crate) type FxHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;

/// Compact bitset for dense sequential `usize` interned IDs.
pub(crate) struct DenseSet {
    bits: Vec<u64>,
    len: usize,
}

impl DenseSet {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            bits: vec![0; cap.div_ceil(64)],
            len: 0,
        }
    }

    #[inline]
    pub(crate) fn contains(&self, id: usize) -> bool {
        let word = id >> 6;
        word < self.bits.len() && (self.bits[word] & (1u64 << (id & 63))) != 0
    }

    #[inline]
    pub(crate) fn insert(&mut self, id: usize) -> bool {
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
    pub(crate) fn len(&self) -> usize {
        self.len
    }
}

pub(crate) struct PyBatchHelpers {
    pub(crate) expand_fast: Py<PyAny>,
    pub(crate) expand_rules: Py<PyAny>,
    pub(crate) eval_phases: Py<PyAny>,
    pub(crate) json_dumps: Py<PyAny>,
    pub(crate) enum_type: Py<PyAny>,
    pub(crate) check_unmutated: Py<PyAny>,
}

static BATCH_HELPERS: PyOnceLock<PyBatchHelpers> = PyOnceLock::new();

#[pyfunction]
fn _check_unmutated(py: Python<'_>, state: &Bound<'_, PyAny>, expected_key: &str) -> PyResult<()> {
    let helpers = get_batch_helpers(py)?;
    let mut buf = String::with_capacity(expected_key.len());
    canonicalize_py(py, state, &mut buf, &helpers.json_dumps, &helpers.enum_type)?;
    if buf != expected_key {
        return Err(PyValueError::new_err(
            "transition mutated input state in place; return a new state instead",
        ));
    }
    Ok(())
}

/// Capture a canonical snapshot key of `state` before calling `transition(state, event)`
/// so `Actor.step` / `Actor.preview` can detect in-place mutation.
/// Returns `Ok(None)` for immutable Python scalars or non-canonicalizable custom objects.
pub(crate) fn snapshot_state_key(
    py: Python<'_>,
    state: &Bound<'_, PyAny>,
) -> PyResult<Option<String>> {
    if is_immutable_py_scalar(state) {
        return Ok(None);
    }
    let helpers = get_batch_helpers(py)?;
    let mut buf = String::new();
    match canonicalize_py(py, state, &mut buf, &helpers.json_dumps, &helpers.enum_type) {
        Ok(()) => Ok(Some(buf)),
        Err(_) => Ok(None),
    }
}

/// Verify that `state` still matches the `before_key` captured by [`snapshot_state_key`].
pub(crate) fn verify_state_unmutated(
    py: Python<'_>,
    state: &Bound<'_, PyAny>,
    before_key: Option<&str>,
) -> PyResult<()> {
    let Some(expected_key) = before_key else {
        return Ok(());
    };
    let helpers = get_batch_helpers(py)?;
    let mut buf = String::with_capacity(expected_key.len());
    canonicalize_py(py, state, &mut buf, &helpers.json_dumps, &helpers.enum_type)?;
    if buf != expected_key {
        return Err(PyValueError::new_err(
            "transition mutated input state in place; return a new state instead",
        ));
    }
    Ok(())
}

const BATCH_HELPERS_CODE: &CStr = cr#"
import enum
import functools
import json

Enum = enum.Enum
_IMMUTABLE_TYPES = (int, str, bool, type(None), float, bytes, frozenset)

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

def expand_fast(batch_states, batch_keys, events_fn, transition_fn, check_unmutated):
    counts = []
    evs = []
    nxts = []
    c_app = counts.append
    e_app = evs.append
    n_app = nxts.append
    for idx, state in enumerate(batch_states):
        check_key = None if type(state) in _IMMUTABLE_TYPES else batch_keys[idx]
        ev_iter = events_fn(state)
        n = 0
        for ev in ev_iter:
            res = transition_fn(state, ev)
            if check_key is not None:
                check_unmutated(state, check_key)
            if res is None:
                continue
            if (type(res) is not tuple and not isinstance(res, tuple)) or len(res) != 2:
                raise TypeError(
                    "transition(state, event) must return a (next_state, effects) 2-tuple or None"
                )
            nxt, fx = res
            if type(fx) is not list and type(fx) is not tuple:
                iter(fx)
            e_app(ev)
            n_app(nxt)
            n += 1
        c_app(n)
    return counts, evs, nxts

def expand_rules(batch_states, batch_keys, events_fn, transition_fn, check_unmutated, assume_rules, pre_rules, post_rules, inv_rules):
    counts = []
    evs = []
    nxts = []
    c_app = counts.append
    e_app = evs.append
    n_app = nxts.append
    for idx, state in enumerate(batch_states):
        check_key = None if type(state) in _IMMUTABLE_TYPES else batch_keys[idx]
        n = 0
        for ev in events_fn(state):
            if assume_rules:
                assumed = True
                for name, cb in assume_rules:
                    if _check_rule(name, cb(state, ev)) is not None:
                        assumed = False
                        break
                if not assumed:
                    continue
            for name, cb in pre_rules:
                msg = _check_rule(name, cb(state, ev))
                if msg is not None:
                    return (False, idx, ev, "pre", name, msg, len(nxts))
            res = transition_fn(state, ev)
            if check_key is not None:
                check_unmutated(state, check_key)
            if res is None:
                for name, cb, accepted_only in post_rules:
                    if accepted_only:
                        continue
                    msg = _check_rule(name, cb(state, ev, state, []))
                    if msg is not None:
                        return (False, idx, ev, "post", name, msg, len(nxts))
                continue
            if (type(res) is not tuple and not isinstance(res, tuple)) or len(res) != 2:
                raise TypeError(
                    "transition(state, event) must return a (next_state, effects) 2-tuple or None"
                )
            nxt, fx = res
            fx_list = fx if type(fx) is list else list(fx)
            for name, cb, _accepted_only in post_rules:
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

pub(crate) fn get_batch_helpers(py: Python<'_>) -> PyResult<&'static PyBatchHelpers> {
    BATCH_HELPERS.get_or_try_init(py, || {
        let module = PyModule::from_code(
            py,
            BATCH_HELPERS_CODE,
            c"spectre_batch.py",
            c"spectre_batch",
        )?;
        let check_fn = pyo3::wrap_pyfunction!(_check_unmutated, py)?;
        Ok(PyBatchHelpers {
            expand_fast: module.getattr("expand_fast")?.unbind(),
            expand_rules: module.getattr("expand_rules")?.unbind(),
            eval_phases: module.getattr("eval_phases")?.unbind(),
            json_dumps: module.getattr("json_dumps")?.unbind(),
            enum_type: module.getattr("Enum")?.unbind(),
            check_unmutated: check_fn.into_any().unbind(),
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
pub(crate) struct InternedVal(pub(crate) usize);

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
    enum_type: &Py<PyAny>,
) -> PyResult<()> {
    out.push('{');
    for (idx, (k, v)) in dict.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        if let Ok(ks) = k.cast_exact::<PyString>() {
            out.push_str("s:");
            write_json_str(&ks.to_cow()?, out);
        } else {
            canonicalize_py(py, &k, out, json_dumps, enum_type)?;
        }
        out.push(':');
        canonicalize_py(py, &v, out, json_dumps, enum_type)?;
    }
    out.push('}');
    Ok(())
}

/// Write a deterministic, type-tagged canonical representation of `obj` directly into `out`,
/// ensuring distinct Python types (e.g. `list` vs `tuple`, `bool` vs `int`, `set` vs `frozenset`,
/// `bytes` vs `str`, `-0.0` vs `0.0`, distinct `NamedTuple`/`Enum`/`dataclass` types) never collide.
fn canonicalize_py(
    py: Python<'_>,
    obj: &Bound<'_, PyAny>,
    out: &mut String,
    json_dumps: &Py<PyAny>,
    enum_type: &Py<PyAny>,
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
            canonicalize_py(py, &item, out, json_dumps, enum_type)?;
        }
        out.push(']');
        return Ok(());
    }
    if let Ok(dict) = obj.cast_exact::<PyDict>() {
        return canonicalize_dict(py, dict, out, json_dumps, enum_type);
    }
    if let Ok(tuple) = obj.cast_exact::<PyTuple>() {
        out.push('(');
        for (idx, item) in tuple.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            canonicalize_py(py, &item, out, json_dumps, enum_type)?;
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
    if obj.is_instance(enum_type.bind(py))? {
        let ty = obj.get_type();
        let module: String = ty.getattr("__module__")?.extract()?;
        let qualname: String = ty.getattr("__qualname__")?.extract()?;
        let name: String = obj.getattr("name")?.extract()?;
        out.push_str("E:");
        write_json_str(&module, out);
        out.push(':');
        write_json_str(&qualname, out);
        out.push(':');
        write_json_str(&name, out);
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
            canonicalize_py(py, &item, &mut buf, json_dumps, enum_type)?;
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
            canonicalize_py(py, &item, &mut buf, json_dumps, enum_type)?;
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
            canonicalize_py(py, &item, out, json_dumps, enum_type)?;
        }
        out.push(']');
        return Ok(());
    }
    if let Ok(tuple) = obj.cast::<PyTuple>() {
        // Exact `tuple` was handled above, so this branch is only reached for tuple
        // subclasses such as `NamedTuple` / `collections.namedtuple`.
        let ty = obj.get_type();
        let module: String = ty.getattr("__module__")?.extract()?;
        let qualname: String = ty.getattr("__qualname__")?.extract()?;
        out.push_str("NT:");
        write_json_str(&module, out);
        out.push(':');
        write_json_str(&qualname, out);
        out.push('(');
        for (idx, item) in tuple.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            canonicalize_py(py, &item, out, json_dumps, enum_type)?;
        }
        out.push(')');
        return Ok(());
    }
    if let Ok(dict) = obj.cast::<PyDict>() {
        return canonicalize_dict(py, dict, out, json_dumps, enum_type);
    }
    if obj.hasattr("__dataclass_fields__")?
        && let Ok(fields) = obj.getattr("__dataclass_fields__")
        && let Ok(fields_dict) = fields.cast::<PyDict>()
    {
        let ty = obj.get_type();
        let module: String = ty.getattr("__module__")?.extract()?;
        let qualname: String = ty.getattr("__qualname__")?.extract()?;
        out.push_str("DC:");
        write_json_str(&module, out);
        out.push(':');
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
            canonicalize_py(py, &val, out, json_dumps, enum_type)?;
        }
        out.push('}');
        return Ok(());
    }

    if obj.hasattr("_smt_concrete")? {
        let ty = obj.get_type();
        let module: String = ty.getattr("__module__")?.extract()?;
        let qualname: String = ty.getattr("__qualname__")?.extract()?;
        let concrete = obj.call_method0("get")?;
        out.push_str("SMT:");
        write_json_str(&module, out);
        out.push(':');
        write_json_str(&qualname, out);
        out.push(':');
        canonicalize_py(py, &concrete, out, json_dumps, enum_type)?;
        return Ok(());
    }

    let ty = obj.get_type();
    let module: String = ty.getattr("__module__")?.extract()?;
    let qualname: String = ty.getattr("__qualname__")?.extract()?;
    let dumped: String = json_dumps.bind(py).call1((obj,))?.extract()?;
    out.push_str("J:");
    write_json_str(&module, out);
    out.push(':');
    write_json_str(&qualname, out);
    out.push(':');
    out.push_str(&dumped);
    Ok(())
}

fn is_immutable_py_scalar(obj: &Bound<'_, PyAny>) -> bool {
    obj.is_exact_instance_of::<PyInt>()
        || obj.is_exact_instance_of::<PyString>()
        || obj.is_exact_instance_of::<PyBool>()
        || obj.is_none()
        || obj.is_exact_instance_of::<PyFloat>()
        || obj.is_exact_instance_of::<PyBytes>()
        || obj.is_exact_instance_of::<PyFrozenSet>()
}

pub(crate) struct PyVerifyContext {
    pub(crate) json_dumps: Py<PyAny>,
    pub(crate) enum_type: Py<PyAny>,
    pub(crate) transition: Py<PyAny>,
    pub(crate) phase: Py<PyAny>,
    pub(crate) is_terminal: Option<Py<PyAny>>,
    pub(crate) key_to_id: FxHashMap<String, usize>,
    pub(crate) id_to_key: Vec<String>,
    pub(crate) small_int_ids: [Option<usize>; 256],
    pub(crate) id_to_py: Vec<Py<PyAny>>,
    pub(crate) observed_phases: DenseSet,
    pub(crate) observed_phase_order: Vec<InternedVal>,
    pub(crate) observed_events: DenseSet,
    /// Per event id: whether any transition on it changed state or emitted effects.
    pub(crate) event_activity: FxHashMap<usize, bool>,
    pub(crate) scratch: String,
    pub(crate) py_err: Option<PyErr>,
    pub(crate) fuzz_network: Option<SpectreNetwork>,
}

impl PyVerifyContext {
    pub(crate) fn new(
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
            enum_type: helpers.enum_type.clone_ref(py),
            transition: transition.unbind(),
            phase: phase.unbind(),
            is_terminal: is_terminal.map(Bound::unbind),
            key_to_id: FxHashMap::with_capacity_and_hasher(1024, Default::default()),
            id_to_key: Vec::with_capacity(1024),
            small_int_ids: [None; 256],
            id_to_py: Vec::with_capacity(1024),
            observed_phases: DenseSet::with_capacity(64),
            observed_phase_order: Vec::with_capacity(64),
            observed_events: DenseSet::with_capacity(64),
            event_activity: FxHashMap::default(),
            scratch: String::with_capacity(128),
            py_err: None,
            fuzz_network: None,
        })
    }

    #[inline]
    pub(crate) fn record_phase(&mut self, phase_id: InternedVal) {
        if self.observed_phases.insert(phase_id.0) {
            self.observed_phase_order.push(phase_id);
        }
    }

    pub(crate) fn check_state_unmutated(
        &mut self,
        py: Python<'_>,
        state: InternedVal,
        obj: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        if is_immutable_py_scalar(obj) {
            return Ok(());
        }
        self.scratch.clear();
        canonicalize_py(
            py,
            obj,
            &mut self.scratch,
            &self.json_dumps,
            &self.enum_type,
        )?;
        if self.scratch != self.id_to_key[state.0] {
            return Err(PyValueError::new_err(
                "transition mutated input state in place; return a new state instead",
            ));
        }
        Ok(())
    }

    pub(crate) fn intern_py(
        &mut self,
        py: Python<'_>,
        obj: &Bound<'_, PyAny>,
    ) -> PyResult<InternedVal> {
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
            let key = self.scratch.clone();
            self.key_to_id.insert(key.clone(), id);
            self.id_to_key.push(key);
            self.small_int_ids[idx] = Some(id);
            self.id_to_py.push(obj.clone().unbind());
            return Ok(InternedVal(id));
        }

        self.scratch.clear();
        canonicalize_py(
            py,
            obj,
            &mut self.scratch,
            &self.json_dumps,
            &self.enum_type,
        )?;
        if let Some(&id) = self.key_to_id.get(&self.scratch) {
            return Ok(InternedVal(id));
        }
        let id = self.id_to_py.len();
        let key = self.scratch.clone();
        self.key_to_id.insert(key.clone(), id);
        self.id_to_key.push(key);
        self.id_to_py.push(obj.clone().unbind());
        Ok(InternedVal(id))
    }

    pub(crate) fn get_py(&self, py: Python<'_>, val: InternedVal) -> Py<PyAny> {
        self.id_to_py[val.0].clone_ref(py)
    }
}

thread_local! {
    pub(crate) static ACTIVE_CTX: RefCell<Option<PyVerifyContext>> = const { RefCell::new(None) };
}

/// RAII guard that installs a [`PyVerifyContext`] for the duration of one verification call
/// and guarantees cleanup on normal return or panic.
pub(crate) struct ContextGuard;

impl ContextGuard {
    pub(crate) fn install(ctx: PyVerifyContext) -> PyResult<Self> {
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

    pub(crate) fn take_ctx(&self) -> Option<PyVerifyContext> {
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

pub(crate) fn has_py_err() -> bool {
    ACTIVE_CTX.with(|slot| {
        slot.borrow()
            .as_ref()
            .is_some_and(|ctx| ctx.py_err.is_some())
    })
}

pub(crate) fn record_py_err(err: PyErr) {
    ACTIVE_CTX.with(|slot| {
        if let Some(ctx) = slot.borrow_mut().as_mut()
            && ctx.py_err.is_none()
        {
            ctx.py_err = Some(err);
        }
    });
}

pub(crate) fn lookup_py(py: Python<'_>, val: InternedVal) -> Option<Py<PyAny>> {
    ACTIVE_CTX.with(|slot| {
        let borrow = slot.borrow();
        let ctx = borrow.as_ref()?;
        if ctx.py_err.is_some() {
            return None;
        }
        Some(ctx.get_py(py, val))
    })
}

pub(crate) fn intern_in_active_ctx(
    py: Python<'_>,
    obj: &Bound<'_, PyAny>,
) -> PyResult<InternedVal> {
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
pub(crate) struct PyMachine;

impl Machine for PyMachine {
    type State = InternedVal;
    type Event = InternedVal;
    type Effect = InternedVal;
    type Ctx = ();

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        _ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        Python::attach(|py| {
            let (transition_fn, py_state, py_event) = ACTIVE_CTX.with(|slot| {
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
            })?;

            let result = (|| -> PyResult<Option<(InternedVal, Vec<InternedVal>)>> {
                let out = transition_fn.bind(py).call1((&py_state, py_event))?;
                ACTIVE_CTX.with(|slot| {
                    let mut borrow = slot.borrow_mut();
                    let ctx = borrow.as_mut().ok_or_else(|| {
                        PyRuntimeError::new_err("Internal spectre context missing")
                    })?;
                    ctx.check_state_unmutated(py, *state, py_state.bind(py))
                })?;
                if out.is_none() {
                    return Ok(None);
                }
                let tuple = out.cast::<PyTuple>().map_err(|_| {
                    PyTypeError::new_err(
                        "transition(state, event) must return a (next_state, effects) 2-tuple or None",
                    )
                })?;
                if tuple.len() != 2 {
                    return Err(PyTypeError::new_err(
                        "transition(state, event) must return a (next_state, effects) 2-tuple or None",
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
                    Ok(Some((next, effects)))
                })
            })();

            match result {
                Ok(pair) => {
                    let active = pair
                        .as_ref()
                        .is_some_and(|(next, effects)| next != state || !effects.is_empty());
                    ACTIVE_CTX.with(|slot| {
                        if let Some(ctx) = slot.borrow_mut().as_mut() {
                            *ctx.event_activity.entry(event.0).or_insert(false) |= active;
                        }
                    });
                    pair
                }
                Err(err) => {
                    record_py_err(err);
                    None
                }
            }
        })
    }

    fn select_fuzz_event(
        _state: &Self::State,
        _ctx: &Self::Ctx,
        candidates: &[Self::Event],
        rand: u64,
    ) -> usize {
        if candidates.len() <= 1 {
            return 0;
        }
        let network = ACTIVE_CTX.with(|slot| slot.borrow().as_ref().and_then(|c| c.fuzz_network));
        let Some(network) = network else {
            return (rand as usize) % candidates.len();
        };
        Python::attach(|py| {
            let kinds: Vec<SystemEventKind> = ACTIVE_CTX.with(|slot| {
                let borrow = slot.borrow();
                let Some(ctx) = borrow.as_ref() else {
                    return vec![SystemEventKind::Normal; candidates.len()];
                };
                candidates
                    .iter()
                    .map(|ev| {
                        let obj = ctx.id_to_py[ev.0].bind(py);
                        if let Ok(tup) = obj.cast::<PyTuple>()
                            && let Ok(first) = tup.get_item(0)
                            && let Ok(tag) = first.cast::<PyString>()
                            && let Ok(s) = tag.to_cow()
                        {
                            match s.as_ref() {
                                "drop" => SystemEventKind::Drop,
                                "duplicate" => SystemEventKind::Duplicate,
                                "crash" => SystemEventKind::Crash,
                                "partition" => SystemEventKind::Partition,
                                _ => SystemEventKind::Normal,
                            }
                        } else {
                            SystemEventKind::Normal
                        }
                    })
                    .collect()
            });
            select_weighted_event(&network, &kinds, |k| *k, rand)
        })
    }
}

pub(crate) fn ensure_callable(obj: &Bound<'_, PyAny>, name: &str) -> PyResult<()> {
    if !obj.is_callable() {
        return Err(PyTypeError::new_err(format!("{name} must be callable")));
    }
    Ok(())
}

pub(crate) fn make_events_callback(
    events_fn: Py<PyAny>,
) -> impl Fn(&InternedVal) -> Vec<InternedVal> {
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

pub(crate) fn make_state_key_callback(
    state_key_fn: Py<PyAny>,
) -> impl Fn(&InternedVal) -> InternedVal {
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
