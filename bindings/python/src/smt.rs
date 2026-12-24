//! PyO3 bindings for [`spectre::smt`] symbolic inductive safety prover.

use std::collections::{BTreeMap, HashSet, VecDeque};

use pyo3::basic::CompareOp;
use pyo3::exceptions::{PyAssertionError, PyIndexError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyIterator, PyString};
use spectre::smt::backend::{BuiltIn, Cvc5, SmtBackend, Z3};
use spectre::smt::{
    ConformanceChecker, ConformanceMismatch, ConformanceReport, SmtConfig, SmtOutcome, SmtProof,
    SmtReport, SymBool, SymInt,
};

use crate::convert::{
    canonical_key_py, ensure_callable, snapshot_state_key, verify_state_unmutated,
};
use crate::model::PyModel;
use crate::rules::interpret_rule_result;

/// Maximum expression depth formatted recursively in `__repr__`.
const MAX_REPR_DEPTH: usize = 64;

/// Maximum expression depth allowed in `to_smtlib2_base` / `to_smtlib2_step`
/// (matching Rust `spectre::smt`'s `MAX_EXPR_DEPTH`).
const MAX_SMTLIB_DEPTH: usize = 256;

fn extract_i128(obj: &Bound<'_, PyAny>, name: &str) -> PyResult<i128> {
    if obj.is_instance_of::<PyBool>() {
        return Err(PyTypeError::new_err(format!(
            "{name} must be an int, not bool"
        )));
    }
    obj.extract::<i128>()
        .map_err(|_| PyTypeError::new_err(format!("{name} must be an int within i128 range")))
}

fn try_extract_sym_int(obj: &Bound<'_, PyAny>) -> Option<(SymInt, usize)> {
    if let Ok(sym) = obj.extract::<PyRef<'_, PySymInt>>() {
        return Some((sym.inner.clone(), sym.depth));
    }
    if obj.is_instance_of::<PyBool>() {
        return None;
    }
    obj.extract::<i128>().ok().map(|v| (SymInt::constant(v), 1))
}

fn extract_sym_int(obj: &Bound<'_, PyAny>, context: &str) -> PyResult<(SymInt, usize)> {
    try_extract_sym_int(obj)
        .ok_or_else(|| PyTypeError::new_err(format!("{context}: expected SymInt or int")))
}

fn try_extract_sym_bool(obj: &Bound<'_, PyAny>) -> Option<(SymBool, usize)> {
    if let Ok(sym) = obj.extract::<PyRef<'_, PySymBool>>() {
        return Some((sym.inner.clone(), sym.depth));
    }
    if obj.is_instance_of::<PyBool>() {
        return obj
            .extract::<bool>()
            .ok()
            .map(|b| (SymBool::constant(b), 1));
    }
    None
}

fn extract_sym_bool(obj: &Bound<'_, PyAny>, context: &str) -> PyResult<(SymBool, usize)> {
    try_extract_sym_bool(obj)
        .ok_or_else(|| PyTypeError::new_err(format!("{context}: expected SymBool or bool")))
}

fn extract_update_expr(obj: &Bound<'_, PyAny>) -> PyResult<(SymInt, usize)> {
    if let Ok(sym) = obj.extract::<PyRef<'_, PySymInt>>() {
        return Ok((sym.inner.clone(), sym.depth));
    }
    if let Ok(sym_b) = obj.extract::<PyRef<'_, PySymBool>>() {
        return Ok((
            SymInt::ite(sym_b.inner.clone(), 1, 0),
            sym_b.depth.saturating_add(1),
        ));
    }
    if obj.is_instance_of::<PyBool>() {
        let b = obj.extract::<bool>()?;
        return Ok((SymInt::constant(if b { 1 } else { 0 }), 1));
    }
    if let Ok(val) = obj.extract::<i128>() {
        return Ok((SymInt::constant(val), 1));
    }
    Err(PyTypeError::new_err(
        "transition update value must be SymInt, SymBool, int, or bool",
    ))
}

fn extract_updates(
    py: Python<'_>,
    updates: &Bound<'_, PyAny>,
) -> PyResult<(Vec<(String, SymInt)>, usize)> {
    if let Ok(dict) = updates.cast::<PyDict>() {
        let mut out = Vec::with_capacity(dict.len());
        let mut max_depth = 0usize;
        for (k, v) in dict.iter() {
            let key: String = k
                .extract()
                .map_err(|_| PyTypeError::new_err("transition update keys must be str"))?;
            let (expr, depth) = extract_update_expr(&v)?;
            max_depth = max_depth.max(depth);
            out.push((key, expr));
        }
        return Ok((out, max_depth));
    }

    let mapping_abc = py.import("collections.abc")?.getattr("Mapping")?;
    let source = if updates.is_instance(&mapping_abc)? {
        updates.call_method0("items")?
    } else {
        updates.clone()
    };

    let iter = PyIterator::from_object(&source).map_err(|_| {
        PyTypeError::new_err(
            "transition updates must be a mapping or iterable of (str, expr) pairs",
        )
    })?;
    let mut out = Vec::new();
    let mut max_depth = 0usize;
    for item in iter {
        let item = item?;
        let (k, v): (String, Bound<'_, PyAny>) = item.extract().map_err(|_| {
            PyTypeError::new_err("each transition update entry must be a (str, expr) pair")
        })?;
        let (expr, depth) = extract_update_expr(&v)?;
        max_depth = max_depth.max(depth);
        out.push((k, expr));
    }
    Ok((out, max_depth))
}

fn extract_param_bounds(
    obj: &Bound<'_, PyAny>,
    param_name: &str,
) -> PyResult<Option<(i128, i128)>> {
    if obj.is_none() {
        return Ok(None);
    }
    let items: Vec<Bound<'_, PyAny>> = obj.extract().map_err(|_| {
        PyTypeError::new_err(format!(
            "transition parameter '{param_name}' bounds must be a (min, max) tuple or None"
        ))
    })?;
    if items.len() != 2 {
        return Err(PyTypeError::new_err(format!(
            "transition parameter '{param_name}' bounds must be a 2-tuple (min, max) or None"
        )));
    }
    let lo = extract_i128(&items[0], &format!("param '{param_name}' min"))?;
    let hi = extract_i128(&items[1], &format!("param '{param_name}' max"))?;
    Ok(Some((lo, hi)))
}

type TransitionParamSpec = (String, Option<(i128, i128)>);

fn extract_params(
    py: Python<'_>,
    params: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<TransitionParamSpec>> {
    let Some(obj) = params else {
        return Ok(Vec::new());
    };
    if obj.is_none() {
        return Ok(Vec::new());
    }
    if let Ok(dict) = obj.cast::<PyDict>() {
        let mut out = Vec::with_capacity(dict.len());
        for (k, v) in dict.iter() {
            let key: String = k
                .extract()
                .map_err(|_| PyTypeError::new_err("transition parameter names must be str"))?;
            let bounds = extract_param_bounds(&v, &key)?;
            out.push((key, bounds));
        }
        return Ok(out);
    }

    let mapping_abc = py.import("collections.abc")?.getattr("Mapping")?;
    if !obj.is_instance(&mapping_abc)? {
        return Err(PyTypeError::new_err(
            "transition params must be a mapping of parameter name to (min, max) or None",
        ));
    }
    let items = obj.call_method0("items")?;
    let iter = PyIterator::from_object(&items)?;
    let mut out = Vec::new();
    for item in iter {
        let item = item?;
        let (k, v): (String, Bound<'_, PyAny>) = item.extract().map_err(|_| {
            PyTypeError::new_err("each transition param entry must be a (str, bounds) pair")
        })?;
        let bounds = extract_param_bounds(&v, &k)?;
        out.push((k, bounds));
    }
    Ok(out)
}

/// Symbolic integer expression over unbounded mathematical integers (`Int`).
#[pyclass(name = "SymInt", module = "spectre", frozen)]
#[derive(Clone)]
pub struct PySymInt {
    pub(crate) inner: SymInt,
    pub(crate) depth: usize,
}

#[pymethods]
impl PySymInt {
    /// Reference a symbolic integer state variable by name.
    #[staticmethod]
    fn var(name: String) -> Self {
        Self {
            inner: SymInt::var(name),
            depth: 1,
        }
    }

    /// Construct a symbolic integer constant.
    #[staticmethod]
    fn r#const(val: &Bound<'_, PyAny>) -> PyResult<Self> {
        let v = extract_i128(val, "val")?;
        Ok(Self {
            inner: SymInt::constant(v),
            depth: 1,
        })
    }

    /// Alias for `SymInt.const(val)` matching Rust's `SymInt::constant`.
    #[staticmethod]
    fn constant(val: &Bound<'_, PyAny>) -> PyResult<Self> {
        Self::r#const(val)
    }

    /// Conditional expression: `then_expr` if `cond` else `else_expr`.
    #[staticmethod]
    fn ite(
        cond: &Bound<'_, PyAny>,
        then_expr: &Bound<'_, PyAny>,
        else_expr: &Bound<'_, PyAny>,
    ) -> PyResult<Self> {
        let (c, cd) = extract_sym_bool(cond, "SymInt.ite(cond)")?;
        let (t, td) = extract_sym_int(then_expr, "SymInt.ite(then_expr)")?;
        let (e, ed) = extract_sym_int(else_expr, "SymInt.ite(else_expr)")?;
        Ok(Self {
            inner: SymInt::ite(c, t, e),
            depth: cd.max(td).max(ed).saturating_add(1),
        })
    }

    /// Minimum of two symbolic integers.
    #[staticmethod]
    fn min(a: &Bound<'_, PyAny>, b: &Bound<'_, PyAny>) -> PyResult<Self> {
        let (lhs, ld) = extract_sym_int(a, "SymInt.min(a)")?;
        let (rhs, rd) = extract_sym_int(b, "SymInt.min(b)")?;
        Ok(Self {
            inner: SymInt::min(lhs, rhs),
            depth: ld.max(rd).saturating_add(1),
        })
    }

    /// Maximum of two symbolic integers.
    #[staticmethod]
    fn max(a: &Bound<'_, PyAny>, b: &Bound<'_, PyAny>) -> PyResult<Self> {
        let (lhs, ld) = extract_sym_int(a, "SymInt.max(a)")?;
        let (rhs, rd) = extract_sym_int(b, "SymInt.max(b)")?;
        Ok(Self {
            inner: SymInt::max(lhs, rhs),
            depth: ld.max(rd).saturating_add(1),
        })
    }

    fn add(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        let (rhs, rd) = extract_sym_int(other, "SymInt.add")?;
        Ok(Self {
            inner: &self.inner + rhs,
            depth: self.depth.max(rd).saturating_add(1),
        })
    }

    fn sub(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        let (rhs, rd) = extract_sym_int(other, "SymInt.sub")?;
        Ok(Self {
            inner: &self.inner - rhs,
            depth: self.depth.max(rd).saturating_add(1),
        })
    }

    fn mul(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        let (rhs, rd) = extract_sym_int(other, "SymInt.mul")?;
        Ok(Self {
            inner: &self.inner * rhs,
            depth: self.depth.max(rd).saturating_add(1),
        })
    }

    fn div(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        let (rhs, rd) = extract_sym_int(other, "SymInt.div")?;
        Ok(Self {
            inner: self.inner.div(rhs),
            depth: self.depth.max(rd).saturating_add(1),
        })
    }

    fn r#mod(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        let (rhs, rd) = extract_sym_int(other, "SymInt.mod")?;
        Ok(Self {
            inner: self.inner.rem(rhs),
            depth: self.depth.max(rd).saturating_add(1),
        })
    }

    fn neg(&self) -> Self {
        Self {
            inner: -&self.inner,
            depth: self.depth.saturating_add(1),
        }
    }

    fn eq(&self, other: &Bound<'_, PyAny>) -> PyResult<PySymBool> {
        let (rhs, rd) = extract_sym_int(other, "SymInt.eq")?;
        Ok(PySymBool {
            inner: self.inner.eq(rhs),
            depth: self.depth.max(rd).saturating_add(1),
        })
    }

    fn ne(&self, other: &Bound<'_, PyAny>) -> PyResult<PySymBool> {
        let (rhs, rd) = extract_sym_int(other, "SymInt.ne")?;
        Ok(PySymBool {
            inner: self.inner.ne(rhs),
            depth: self.depth.max(rd).saturating_add(1),
        })
    }

    fn lt(&self, other: &Bound<'_, PyAny>) -> PyResult<PySymBool> {
        let (rhs, rd) = extract_sym_int(other, "SymInt.lt")?;
        Ok(PySymBool {
            inner: self.inner.lt(rhs),
            depth: self.depth.max(rd).saturating_add(1),
        })
    }

    fn le(&self, other: &Bound<'_, PyAny>) -> PyResult<PySymBool> {
        let (rhs, rd) = extract_sym_int(other, "SymInt.le")?;
        Ok(PySymBool {
            inner: self.inner.le(rhs),
            depth: self.depth.max(rd).saturating_add(1),
        })
    }

    fn gt(&self, other: &Bound<'_, PyAny>) -> PyResult<PySymBool> {
        let (rhs, rd) = extract_sym_int(other, "SymInt.gt")?;
        Ok(PySymBool {
            inner: self.inner.gt(rhs),
            depth: self.depth.max(rd).saturating_add(1),
        })
    }

    fn ge(&self, other: &Bound<'_, PyAny>) -> PyResult<PySymBool> {
        let (rhs, rd) = extract_sym_int(other, "SymInt.ge")?;
        Ok(PySymBool {
            inner: self.inner.ge(rhs),
            depth: self.depth.max(rd).saturating_add(1),
        })
    }

    fn __add__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let Some((rhs, rd)) = try_extract_sym_int(other) else {
            return Ok(py.NotImplemented());
        };
        Ok(Py::new(
            py,
            Self {
                inner: &self.inner + rhs,
                depth: self.depth.max(rd).saturating_add(1),
            },
        )?
        .into_any())
    }

    fn __radd__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let Some((lhs, ld)) = try_extract_sym_int(other) else {
            return Ok(py.NotImplemented());
        };
        Ok(Py::new(
            py,
            Self {
                inner: lhs + &self.inner,
                depth: self.depth.max(ld).saturating_add(1),
            },
        )?
        .into_any())
    }

    fn __sub__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let Some((rhs, rd)) = try_extract_sym_int(other) else {
            return Ok(py.NotImplemented());
        };
        Ok(Py::new(
            py,
            Self {
                inner: &self.inner - rhs,
                depth: self.depth.max(rd).saturating_add(1),
            },
        )?
        .into_any())
    }

    fn __rsub__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let Some((lhs, ld)) = try_extract_sym_int(other) else {
            return Ok(py.NotImplemented());
        };
        Ok(Py::new(
            py,
            Self {
                inner: lhs - &self.inner,
                depth: self.depth.max(ld).saturating_add(1),
            },
        )?
        .into_any())
    }

    fn __mul__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let Some((rhs, rd)) = try_extract_sym_int(other) else {
            return Ok(py.NotImplemented());
        };
        Ok(Py::new(
            py,
            Self {
                inner: &self.inner * rhs,
                depth: self.depth.max(rd).saturating_add(1),
            },
        )?
        .into_any())
    }

    fn __rmul__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let Some((lhs, ld)) = try_extract_sym_int(other) else {
            return Ok(py.NotImplemented());
        };
        Ok(Py::new(
            py,
            Self {
                inner: lhs * &self.inner,
                depth: self.depth.max(ld).saturating_add(1),
            },
        )?
        .into_any())
    }

    fn __floordiv__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let Some((rhs, rd)) = try_extract_sym_int(other) else {
            return Ok(py.NotImplemented());
        };
        Ok(Py::new(
            py,
            Self {
                inner: self.inner.div(rhs),
                depth: self.depth.max(rd).saturating_add(1),
            },
        )?
        .into_any())
    }

    fn __rfloordiv__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let Some((lhs, ld)) = try_extract_sym_int(other) else {
            return Ok(py.NotImplemented());
        };
        Ok(Py::new(
            py,
            Self {
                inner: lhs.div(&self.inner),
                depth: self.depth.max(ld).saturating_add(1),
            },
        )?
        .into_any())
    }

    fn __mod__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let Some((rhs, rd)) = try_extract_sym_int(other) else {
            return Ok(py.NotImplemented());
        };
        Ok(Py::new(
            py,
            Self {
                inner: self.inner.rem(rhs),
                depth: self.depth.max(rd).saturating_add(1),
            },
        )?
        .into_any())
    }

    fn __rmod__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let Some((lhs, ld)) = try_extract_sym_int(other) else {
            return Ok(py.NotImplemented());
        };
        Ok(Py::new(
            py,
            Self {
                inner: lhs.rem(&self.inner),
                depth: self.depth.max(ld).saturating_add(1),
            },
        )?
        .into_any())
    }

    fn __neg__(&self) -> Self {
        Self {
            inner: -&self.inner,
            depth: self.depth.saturating_add(1),
        }
    }

    fn __richcmp__(
        &self,
        py: Python<'_>,
        other: &Bound<'_, PyAny>,
        op: CompareOp,
    ) -> PyResult<Py<PyAny>> {
        let Some((rhs, rd)) = try_extract_sym_int(other) else {
            return Err(PyTypeError::new_err(
                "SymInt comparisons require SymInt or int (not bool or other types)",
            ));
        };
        let b = match op {
            CompareOp::Eq => self.inner.eq(rhs),
            CompareOp::Ne => self.inner.ne(rhs),
            CompareOp::Lt => self.inner.lt(rhs),
            CompareOp::Le => self.inner.le(rhs),
            CompareOp::Gt => self.inner.gt(rhs),
            CompareOp::Ge => self.inner.ge(rhs),
        };
        Ok(Py::new(
            py,
            PySymBool {
                inner: b,
                depth: self.depth.max(rd).saturating_add(1),
            },
        )?
        .into_any())
    }

    fn __bool__(&self) -> PyResult<bool> {
        Err(PyTypeError::new_err(
            "SymInt cannot be coerced to Python bool; compare it explicitly with ==, !=, <, <=, >, >=",
        ))
    }

    fn __repr__(&self) -> String {
        if self.depth > MAX_REPR_DEPTH {
            return format!("SymInt(<deep expression, depth={}>)", self.depth);
        }
        format!("{:?}", self.inner)
    }
}

/// Symbolic boolean formula over [`SymInt`] expressions.
#[pyclass(name = "SymBool", module = "spectre", frozen)]
#[derive(Clone)]
pub struct PySymBool {
    pub(crate) inner: SymBool,
    pub(crate) depth: usize,
}

#[pymethods]
impl PySymBool {
    /// Construct a boolean constant (`True` or `False`).
    #[staticmethod]
    fn r#const(val: bool) -> Self {
        Self {
            inner: SymBool::constant(val),
            depth: 1,
        }
    }

    /// Alias for `SymBool.const(val)` matching Rust's `SymBool::constant`.
    #[staticmethod]
    fn constant(val: bool) -> Self {
        Self {
            inner: SymBool::constant(val),
            depth: 1,
        }
    }

    /// Reference a symbolic boolean variable declared with `SmtProof.bool_var(name)`.
    #[staticmethod]
    fn var(name: String) -> Self {
        Self {
            inner: SymBool::var(name),
            depth: 2,
        }
    }

    fn and_(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        let (rhs, rd) = extract_sym_bool(other, "SymBool.and_")?;
        Ok(Self {
            inner: self.inner.and(rhs),
            depth: self.depth.max(rd).saturating_add(1),
        })
    }

    fn or_(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        let (rhs, rd) = extract_sym_bool(other, "SymBool.or_")?;
        Ok(Self {
            inner: self.inner.or(rhs),
            depth: self.depth.max(rd).saturating_add(1),
        })
    }

    fn not_(&self) -> Self {
        Self {
            inner: self.inner.not(),
            depth: self.depth.saturating_add(1),
        }
    }

    fn implies(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        let (rhs, rd) = extract_sym_bool(other, "SymBool.implies")?;
        Ok(Self {
            inner: self.inner.implies(rhs),
            depth: self.depth.max(rd).saturating_add(1),
        })
    }

    fn __and__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let Some((rhs, rd)) = try_extract_sym_bool(other) else {
            return Ok(py.NotImplemented());
        };
        Ok(Py::new(
            py,
            Self {
                inner: self.inner.and(rhs),
                depth: self.depth.max(rd).saturating_add(1),
            },
        )?
        .into_any())
    }

    fn __rand__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let Some((lhs, ld)) = try_extract_sym_bool(other) else {
            return Ok(py.NotImplemented());
        };
        Ok(Py::new(
            py,
            Self {
                inner: lhs.and(&self.inner),
                depth: self.depth.max(ld).saturating_add(1),
            },
        )?
        .into_any())
    }

    fn __or__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let Some((rhs, rd)) = try_extract_sym_bool(other) else {
            return Ok(py.NotImplemented());
        };
        Ok(Py::new(
            py,
            Self {
                inner: self.inner.or(rhs),
                depth: self.depth.max(rd).saturating_add(1),
            },
        )?
        .into_any())
    }

    fn __ror__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let Some((lhs, ld)) = try_extract_sym_bool(other) else {
            return Ok(py.NotImplemented());
        };
        Ok(Py::new(
            py,
            Self {
                inner: lhs.or(&self.inner),
                depth: self.depth.max(ld).saturating_add(1),
            },
        )?
        .into_any())
    }

    fn __invert__(&self) -> Self {
        Self {
            inner: self.inner.not(),
            depth: self.depth.saturating_add(1),
        }
    }

    fn __richcmp__(
        &self,
        py: Python<'_>,
        other: &Bound<'_, PyAny>,
        op: CompareOp,
    ) -> PyResult<Py<PyAny>> {
        let Some((rhs, rd)) = try_extract_sym_bool(other) else {
            return Err(PyTypeError::new_err(
                "SymBool comparisons require SymBool or bool",
            ));
        };
        let (expr, depth) = match op {
            CompareOp::Eq => {
                // a <=> b  ===  (a => b) && (b => a)
                let iff = self.inner.implies(&rhs).and(rhs.implies(&self.inner));
                (iff, self.depth.max(rd).saturating_add(2))
            }
            CompareOp::Ne => {
                // a != b  ===  !((a => b) && (b => a))
                let xor = self.inner.implies(&rhs).and(rhs.implies(&self.inner)).not();
                (xor, self.depth.max(rd).saturating_add(3))
            }
            _ => {
                return Err(PyTypeError::new_err(
                    "SymBool only supports == and != comparisons",
                ));
            }
        };
        Ok(Py::new(py, Self { inner: expr, depth })?.into_any())
    }

    fn __bool__(&self) -> PyResult<bool> {
        Err(PyTypeError::new_err(
            "SymBool cannot be coerced to Python bool; use &, |, ~ or .and_(), .or_(), .not_()",
        ))
    }

    fn __repr__(&self) -> String {
        if self.depth > MAX_REPR_DEPTH {
            return format!("SymBool(<deep expression, depth={}>)", self.depth);
        }
        format!("{:?}", self.inner)
    }
}

/// Pure-Rust, zero-dependency SMT solver backend.
#[pyclass(name = "BuiltIn", module = "spectre", frozen)]
#[derive(Clone, Default)]
pub struct PyBuiltIn;

#[pymethods]
impl PyBuiltIn {
    #[new]
    fn new() -> Self {
        Self
    }

    #[getter]
    fn name(&self) -> &'static str {
        BuiltIn.name()
    }

    fn __repr__(&self) -> &'static str {
        "BuiltIn()"
    }
}

/// External Z3 solver backend (`z3 -in -smt2`).
#[pyclass(name = "Z3", module = "spectre", frozen)]
#[derive(Clone)]
pub struct PyZ3 {
    pub(crate) inner: Z3,
}

#[pymethods]
impl PyZ3 {
    #[new]
    #[pyo3(signature = (binary=None))]
    fn new(binary: Option<String>) -> Self {
        let inner = match binary {
            Some(bin) => Z3::with_binary(bin),
            None => Z3::default(),
        };
        Self { inner }
    }

    #[staticmethod]
    fn with_binary(binary: String) -> Self {
        Self {
            inner: Z3::with_binary(binary),
        }
    }

    #[staticmethod]
    fn cached_binary_path() -> Option<String> {
        Z3::cached_binary_path().map(|p| p.to_string_lossy().into_owned())
    }

    #[staticmethod]
    fn ensure_installed(py: Python<'_>) -> PyResult<Self> {
        let inner = py
            .detach(Z3::ensure_installed)
            .map_err(PyRuntimeError::new_err)?;
        Ok(Self { inner })
    }

    #[getter]
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    #[getter]
    fn binary(&self) -> &str {
        self.inner.binary()
    }

    fn __repr__(&self) -> String {
        format!("Z3(binary={:?})", self.inner.binary())
    }
}

/// External cvc5 solver backend (`cvc5 --lang smt2 --produce-models`).
#[pyclass(name = "Cvc5", module = "spectre", frozen)]
#[derive(Clone)]
pub struct PyCvc5 {
    pub(crate) inner: Cvc5,
}

#[pymethods]
impl PyCvc5 {
    #[new]
    #[pyo3(signature = (binary=None))]
    fn new(binary: Option<String>) -> Self {
        let inner = match binary {
            Some(bin) => Cvc5::with_binary(bin),
            None => Cvc5::default(),
        };
        Self { inner }
    }

    #[staticmethod]
    fn with_binary(binary: String) -> Self {
        Self {
            inner: Cvc5::with_binary(binary),
        }
    }

    #[staticmethod]
    fn cached_binary_path() -> Option<String> {
        Cvc5::cached_binary_path().map(|p| p.to_string_lossy().into_owned())
    }

    #[staticmethod]
    fn ensure_installed(py: Python<'_>) -> PyResult<Self> {
        let inner = py
            .detach(Cvc5::ensure_installed)
            .map_err(PyRuntimeError::new_err)?;
        Ok(Self { inner })
    }

    #[getter]
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    #[getter]
    fn binary(&self) -> &str {
        self.inner.binary()
    }

    fn __repr__(&self) -> String {
        format!("Cvc5(binary={:?})", self.inner.binary())
    }
}

/// Configuration for [`SmtProof::verify`].
#[pyclass(name = "SmtConfig", module = "spectre")]
#[derive(Clone)]
pub struct PySmtConfig {
    #[pyo3(get, set)]
    pub timeout_ms: u64,
    #[pyo3(get, set)]
    pub heuristic_probes: usize,
    #[pyo3(get, set)]
    pub rng_seed: u64,
}

#[pymethods]
impl PySmtConfig {
    #[new]
    #[pyo3(signature = (*, timeout_ms=5_000, heuristic_probes=256, rng_seed=0x5EED_5A17))]
    fn new(timeout_ms: u64, heuristic_probes: usize, rng_seed: u64) -> Self {
        Self {
            timeout_ms,
            heuristic_probes,
            rng_seed,
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "SmtConfig(timeout_ms={}, heuristic_probes={}, rng_seed={:#x})",
            self.timeout_ms, self.heuristic_probes, self.rng_seed
        )
    }
}

impl PySmtConfig {
    fn to_rust(&self) -> SmtConfig {
        SmtConfig::default()
            .with_timeout_ms(self.timeout_ms)
            .with_heuristic_probes(self.heuristic_probes)
            .with_rng_seed(self.rng_seed)
    }
}

/// Summary report returned by [`SmtProof::verify`].
#[pyclass(name = "SmtReport", module = "spectre", frozen)]
#[derive(Clone)]
pub struct PySmtReport {
    inner: SmtReport,
}

#[pymethods]
impl PySmtReport {
    #[getter]
    fn status(&self) -> &'static str {
        match &self.inner.outcome {
            SmtOutcome::Proved { .. } => "proved",
            SmtOutcome::Counterexample { .. } => "counterexample",
            SmtOutcome::Vacuous { .. } => "vacuous",
            SmtOutcome::Unknown { .. } => "unknown",
            _ => "unknown",
        }
    }

    #[getter]
    fn is_proved(&self) -> bool {
        self.inner.is_proved()
    }

    #[getter]
    fn is_counterexample(&self) -> bool {
        self.inner.is_counterexample()
    }

    #[getter]
    fn is_inductive_step(&self) -> bool {
        self.inner.is_inductive_step()
    }

    #[getter]
    fn is_vacuous(&self) -> bool {
        self.inner.is_vacuous()
    }

    #[getter]
    fn is_unknown(&self) -> bool {
        self.inner.is_unknown()
    }

    #[getter]
    fn method(&self) -> Option<&'static str> {
        match &self.inner.outcome {
            SmtOutcome::Proved { method } | SmtOutcome::Counterexample { method, .. } => {
                Some(*method)
            }
            _ => None,
        }
    }

    #[getter]
    fn phase(&self) -> Option<String> {
        match &self.inner.outcome {
            SmtOutcome::Counterexample { phase, .. } | SmtOutcome::Unknown { phase, .. } => {
                Some(phase.clone())
            }
            SmtOutcome::Vacuous { .. } => Some("init".to_string()),
            _ => None,
        }
    }

    #[getter]
    fn invariant(&self) -> Option<String> {
        match &self.inner.outcome {
            SmtOutcome::Counterexample { invariant, .. }
            | SmtOutcome::Unknown { invariant, .. } => Some(invariant.clone()),
            _ => None,
        }
    }

    #[getter]
    fn reason(&self) -> Option<String> {
        match &self.inner.outcome {
            SmtOutcome::Vacuous { reason } | SmtOutcome::Unknown { reason, .. } => {
                Some(reason.clone())
            }
            _ => None,
        }
    }

    #[getter]
    fn counterexample(&self, py: Python<'_>) -> PyResult<Option<Py<PyDict>>> {
        match &self.inner.outcome {
            SmtOutcome::Counterexample { values, .. } => {
                let dict = PyDict::new(py);
                for (k, v) in values {
                    dict.set_item(k, *v)?;
                }
                Ok(Some(dict.unbind()))
            }
            _ => Ok(None),
        }
    }

    #[getter]
    fn obligations_checked(&self) -> usize {
        self.inner.obligations_checked
    }

    #[getter]
    fn elapsed_ms(&self) -> u64 {
        self.inner.elapsed_ms
    }

    #[getter]
    fn assumptions(&self) -> Vec<String> {
        self.inner.assumptions().to_vec()
    }

    fn assert_ok<'py>(slf: PyRef<'py, Self>) -> PyResult<PyRef<'py, Self>> {
        if !slf.inner.is_proved() {
            return Err(PyAssertionError::new_err(format!(
                "SMT proof failed:\n{}",
                slf.inner.format_pretty()
            )));
        }
        Ok(slf)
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

    fn __str__(&self) -> String {
        self.inner.format_pretty()
    }

    fn __repr__(&self) -> String {
        format!(
            "SmtReport(status={:?}, obligations_checked={}, elapsed_ms={})",
            self.status(),
            self.inner.obligations_checked,
            self.inner.elapsed_ms
        )
    }
}

/// Concrete mismatch witnessed by [`SmtProof::check_conformance`].
#[pyclass(name = "ConformanceMismatch", module = "spectre", frozen)]
#[derive(Clone)]
pub struct PyConformanceMismatch {
    inner: ConformanceMismatch,
}

#[pymethods]
impl PyConformanceMismatch {
    #[getter]
    fn reason(&self) -> &str {
        &self.inner.reason
    }

    #[getter]
    fn transition(&self) -> Option<&str> {
        self.inner.transition.as_deref()
    }

    #[getter]
    fn concrete_state(&self) -> &str {
        &self.inner.concrete_state
    }

    #[getter]
    fn concrete_event(&self) -> Option<&str> {
        self.inner.concrete_event.as_deref()
    }

    #[getter]
    fn pre_vars(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let dict = PyDict::new(py);
        for (k, v) in &self.inner.pre_vars {
            dict.set_item(k, *v)?;
        }
        Ok(dict.unbind())
    }

    #[getter]
    fn post_vars(&self, py: Python<'_>) -> PyResult<Option<Py<PyDict>>> {
        match &self.inner.post_vars {
            Some(vars) => {
                let dict = PyDict::new(py);
                for (k, v) in vars {
                    dict.set_item(k, *v)?;
                }
                Ok(Some(dict.unbind()))
            }
            None => Ok(None),
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "ConformanceMismatch(reason={:?}, transition={:?}, concrete_state={:?})",
            self.inner.reason, self.inner.transition, self.inner.concrete_state
        )
    }
}

/// Summary report returned by [`SmtProof::check_conformance`].
#[pyclass(name = "ConformanceReport", module = "spectre", frozen)]
#[derive(Clone)]
pub struct PyConformanceReport {
    inner: ConformanceReport,
}

#[pymethods]
impl PyConformanceReport {
    #[getter]
    fn ok(&self) -> bool {
        self.inner.ok
    }

    #[getter]
    fn states_checked(&self) -> usize {
        self.inner.states_checked
    }

    #[getter]
    fn transitions_checked(&self) -> usize {
        self.inner.transitions_checked
    }

    #[getter]
    fn exhaustive(&self) -> bool {
        self.inner.exhaustive
    }

    #[getter]
    fn mismatch(&self) -> Option<PyConformanceMismatch> {
        self.inner
            .mismatch
            .clone()
            .map(|inner| PyConformanceMismatch { inner })
    }

    fn assert_ok<'py>(slf: PyRef<'py, Self>) -> PyResult<PyRef<'py, Self>> {
        if !slf.inner.ok || slf.inner.transitions_checked == 0 {
            return Err(PyAssertionError::new_err(format!(
                "SMT conformance check failed:\n{}",
                slf.inner.format_pretty()
            )));
        }
        if !slf.inner.exhaustive {
            return Err(PyAssertionError::new_err(format!(
                "SMT conformance check did not exhaust state space (increase max_states or use assert_ok_bounded):\n{}",
                slf.inner.format_pretty()
            )));
        }
        Ok(slf)
    }

    fn assert_ok_bounded<'py>(slf: PyRef<'py, Self>) -> PyResult<PyRef<'py, Self>> {
        if !slf.inner.ok || slf.inner.transitions_checked == 0 {
            return Err(PyAssertionError::new_err(format!(
                "SMT conformance check failed:\n{}",
                slf.inner.format_pretty()
            )));
        }
        Ok(slf)
    }

    fn format_pretty(&self) -> String {
        self.inner.format_pretty()
    }

    fn __str__(&self) -> String {
        self.inner.format_pretty()
    }

    fn __repr__(&self) -> String {
        format!(
            "ConformanceReport(ok={}, states_checked={}, transitions_checked={}, exhaustive={})",
            self.inner.ok,
            self.inner.states_checked,
            self.inner.transitions_checked,
            self.inner.exhaustive
        )
    }
}

fn extract_i64_or_bool(obj: &Bound<'_, PyAny>, context: &str) -> PyResult<i64> {
    if obj.is_instance_of::<PyBool>() {
        return Ok(if obj.extract::<bool>()? { 1 } else { 0 });
    }
    obj.extract::<i64>()
        .map_err(|_| PyTypeError::new_err(format!("{context} must be an int within i64 range")))
}

fn extract_var_map(
    py: Python<'_>,
    obj: &Bound<'_, PyAny>,
    context: &str,
) -> PyResult<BTreeMap<String, i64>> {
    if let Ok(dict) = obj.cast::<PyDict>() {
        let mut map = BTreeMap::new();
        for (k, v) in dict.iter() {
            let key: String = k
                .extract()
                .map_err(|_| PyTypeError::new_err(format!("{context}: keys must be str")))?;
            let val = extract_i64_or_bool(&v, &format!("{context}[{key:?}]"))?;
            map.insert(key, val);
        }
        return Ok(map);
    }

    let mapping_abc = py.import("collections.abc")?.getattr("Mapping")?;
    if !obj.is_instance(&mapping_abc)? {
        return Err(PyTypeError::new_err(format!(
            "{context} must return a mapping of str -> int"
        )));
    }
    let items = obj.call_method0("items")?;
    let iter = PyIterator::from_object(&items)?;
    let mut map = BTreeMap::new();
    for item in iter {
        let item = item?;
        let (k, v): (String, Bound<'_, PyAny>) = item.extract().map_err(|_| {
            PyTypeError::new_err(format!("{context}: entries must be (str, int) pairs"))
        })?;
        let val = extract_i64_or_bool(&v, &format!("{context}[{k:?}]"))?;
        map.insert(k, val);
    }
    Ok(map)
}

fn parse_map_event_result(
    py: Python<'_>,
    obj: &Bound<'_, PyAny>,
) -> PyResult<Option<(String, BTreeMap<String, i64>)>> {
    if obj.is_none() {
        return Ok(None);
    }
    let (tx_name, params_obj): (String, Bound<'_, PyAny>) = obj.extract().map_err(|_| {
        PyTypeError::new_err(
            "map_event(event) must return None or a (transition_name: str, params: Mapping[str, int]) tuple",
        )
    })?;
    let params = if params_obj.is_none() {
        BTreeMap::new()
    } else {
        extract_var_map(py, &params_obj, "map_event params")?
    };
    Ok(Some((tx_name, params)))
}

fn state_dedup_key(
    py: Python<'_>,
    state: &Bound<'_, PyAny>,
    state_key_fn: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    if let Some(sk) = state_key_fn {
        let keyed = sk.call1((state,))?;
        canonical_key_py(py, &keyed)
    } else {
        canonical_key_py(py, state)
    }
}

fn py_debug_repr(obj: &Bound<'_, PyAny>) -> String {
    obj.repr()
        .and_then(|s| s.extract::<String>())
        .unwrap_or_else(|_| "<unrepresentable>".to_string())
}

enum ResolvedBackend {
    BuiltIn,
    Z3(Z3),
    Cvc5(Cvc5),
}

fn resolve_backend(backend: Option<&Bound<'_, PyAny>>) -> PyResult<ResolvedBackend> {
    let Some(obj) = backend else {
        return Ok(ResolvedBackend::BuiltIn);
    };
    if obj.is_none() {
        return Ok(ResolvedBackend::BuiltIn);
    }
    if obj.extract::<PyRef<'_, PyBuiltIn>>().is_ok() {
        return Ok(ResolvedBackend::BuiltIn);
    }
    if let Ok(z3) = obj.extract::<PyRef<'_, PyZ3>>() {
        return Ok(ResolvedBackend::Z3(z3.inner.clone()));
    }
    if let Ok(cvc5) = obj.extract::<PyRef<'_, PyCvc5>>() {
        return Ok(ResolvedBackend::Cvc5(cvc5.inner.clone()));
    }
    if let Ok(s) = obj.cast::<PyString>() {
        let name = s.to_cow()?;
        return match name.as_ref() {
            "builtin" | "built-in" => Ok(ResolvedBackend::BuiltIn),
            "z3" => Ok(ResolvedBackend::Z3(Z3::default())),
            "cvc5" => Ok(ResolvedBackend::Cvc5(Cvc5::default())),
            other => Err(PyValueError::new_err(format!(
                "unknown SMT backend {other:?}; expected 'builtin', 'z3', 'cvc5', BuiltIn(), Z3(), or Cvc5()"
            ))),
        };
    }
    Err(PyTypeError::new_err(
        "backend must be 'builtin', 'z3', 'cvc5', BuiltIn(), Z3(), or Cvc5()",
    ))
}

/// Inductive safety proof builder over symbolic integer and boolean variables.
#[pyclass(name = "SmtProof", module = "spectre")]
#[derive(Clone, Default)]
pub struct PySmtProof {
    inner: SmtProof,
    transition_count: usize,
    max_expr_depth: usize,
}

#[pymethods]
impl PySmtProof {
    #[new]
    fn new() -> Self {
        Self {
            inner: SmtProof::new(),
            transition_count: 0,
            max_expr_depth: 0,
        }
    }

    /// Declare a bounded integer variable (`min <= name <= max`).
    fn var<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        min: &Bound<'py, PyAny>,
        max: &Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let lo = extract_i128(min, "min")?;
        let hi = extract_i128(max, "max")?;
        slf.inner = std::mem::take(&mut slf.inner).var(name, lo, hi);
        Ok(slf)
    }

    /// Declare an unbounded integer variable (`-∞ < name < +∞`).
    fn unbounded_var(mut slf: PyRefMut<'_, Self>, name: String) -> PyRefMut<'_, Self> {
        slf.inner = std::mem::take(&mut slf.inner).unbounded_var(name);
        slf
    }

    /// Declare a boolean variable encoded as a `0..=1` bounded integer variable.
    fn bool_var(mut slf: PyRefMut<'_, Self>, name: String) -> PyRefMut<'_, Self> {
        slf.inner = std::mem::take(&mut slf.inner).bool_var(name);
        slf.max_expr_depth = slf.max_expr_depth.max(3);
        slf
    }

    /// Add an initial-state constraint. Multiple calls are conjoined.
    fn init<'py>(
        mut slf: PyRefMut<'py, Self>,
        expr: &Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let (cond, depth) = extract_sym_bool(expr, "SmtProof.init")?;
        slf.inner = std::mem::take(&mut slf.inner).init(cond);
        slf.max_expr_depth = slf.max_expr_depth.max(depth);
        Ok(slf)
    }

    /// Add a named assumption conjoined into initial states and every transition pre-state.
    fn assume<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        expr: &Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let (cond, depth) = extract_sym_bool(expr, "SmtProof.assume")?;
        slf.inner = std::mem::take(&mut slf.inner).assume(name, cond);
        slf.max_expr_depth = slf.max_expr_depth.max(depth);
        Ok(slf)
    }

    /// Add a named safety invariant to prove inductively.
    fn invariant<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        expr: &Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let (cond, depth) = extract_sym_bool(expr, "SmtProof.invariant")?;
        slf.inner = std::mem::take(&mut slf.inner).invariant(name, cond);
        slf.max_expr_depth = slf.max_expr_depth.max(depth);
        Ok(slf)
    }

    /// Add a named symbolic transition with a guard, variable updates, and optional
    /// per-transition event parameters (`params: Mapping[str, tuple[int, int] | None]`).
    #[pyo3(signature = (name, guard, updates, params=None))]
    fn transition<'py>(
        mut slf: PyRefMut<'py, Self>,
        py: Python<'py>,
        name: String,
        guard: &Bound<'py, PyAny>,
        updates: &Bound<'py, PyAny>,
        params: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let (g, g_depth) = extract_sym_bool(guard, "SmtProof.transition(guard)")?;
        let (ups, up_depth) = extract_updates(py, updates)?;
        let parsed_params = extract_params(py, params)?;
        slf.inner =
            std::mem::take(&mut slf.inner).transition_with_params(name, parsed_params, g, ups);
        slf.transition_count += 1;
        slf.max_expr_depth = slf.max_expr_depth.max(g_depth).max(up_depth);
        Ok(slf)
    }

    /// Add an unguarded named symbolic transition (`guard = True`) with optional
    /// per-transition event parameters.
    #[pyo3(signature = (name, updates, params=None))]
    fn transition_always<'py>(
        mut slf: PyRefMut<'py, Self>,
        py: Python<'py>,
        name: String,
        updates: &Bound<'py, PyAny>,
        params: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let (ups, up_depth) = extract_updates(py, updates)?;
        let parsed_params = extract_params(py, params)?;
        slf.inner = std::mem::take(&mut slf.inner).transition_with_params(
            name,
            parsed_params,
            SymBool::constant(true),
            ups,
        );
        slf.transition_count += 1;
        slf.max_expr_depth = slf.max_expr_depth.max(up_depth);
        Ok(slf)
    }

    /// Emit a standalone SMT-LIB2 script checking the base case.
    fn to_smtlib2_base(&self) -> PyResult<String> {
        if self.max_expr_depth > MAX_SMTLIB_DEPTH {
            return Err(PyValueError::new_err(format!(
                "expression depth ({}) exceeded maximum ({MAX_SMTLIB_DEPTH})",
                self.max_expr_depth
            )));
        }
        Ok(self.inner.to_smtlib2_base())
    }

    /// Emit a standalone SMT-LIB2 script checking the inductive step for `transition_idx`.
    fn to_smtlib2_step(&self, transition_idx: isize) -> PyResult<String> {
        if transition_idx < 0 || (transition_idx as usize) >= self.transition_count {
            return Err(PyIndexError::new_err(format!(
                "transition_idx {transition_idx} out of range (have {} transitions)",
                self.transition_count
            )));
        }
        if self.max_expr_depth > MAX_SMTLIB_DEPTH {
            return Err(PyValueError::new_err(format!(
                "expression depth ({}) exceeded maximum ({MAX_SMTLIB_DEPTH})",
                self.max_expr_depth
            )));
        }
        Ok(self.inner.to_smtlib2_step(transition_idx as usize))
    }

    /// Execute the inductive safety verification pipeline.
    #[pyo3(signature = (backend=None, *, config=None, timeout_ms=None, heuristic_probes=None, rng_seed=None))]
    fn verify(
        &self,
        py: Python<'_>,
        backend: Option<&Bound<'_, PyAny>>,
        config: Option<PyRef<'_, PySmtConfig>>,
        timeout_ms: Option<u64>,
        heuristic_probes: Option<usize>,
        rng_seed: Option<u64>,
    ) -> PyResult<PySmtReport> {
        let resolved = resolve_backend(backend)?;
        let mut cfg = config.map(|c| c.to_rust()).unwrap_or_default();
        if let Some(t) = timeout_ms {
            cfg = cfg.with_timeout_ms(t);
        }
        if let Some(p) = heuristic_probes {
            cfg = cfg.with_heuristic_probes(p);
        }
        if let Some(s) = rng_seed {
            cfg = cfg.with_rng_seed(s);
        }
        let proof = self.inner.clone();
        let report = py.detach(move || match resolved {
            ResolvedBackend::BuiltIn => proof.verify_with(&BuiltIn, cfg),
            ResolvedBackend::Z3(z3) => proof.verify_with(&z3, cfg),
            ResolvedBackend::Cvc5(cvc5) => proof.verify_with(&cvc5, cfg),
        });
        Ok(PySmtReport { inner: report })
    }

    /// Check refinement conformance between a concrete `Machine` and this `SmtProof`
    /// via BFS over reachable concrete states up to `max_states`.
    #[pyo3(signature = (machine, extract, map_event, max_states=10_000))]
    fn check_conformance(
        &self,
        py: Python<'_>,
        machine: PyRef<'_, PyModel>,
        extract: &Bound<'_, PyAny>,
        map_event: &Bound<'_, PyAny>,
        max_states: usize,
    ) -> PyResult<PyConformanceReport> {
        ensure_callable(extract, "extract")?;
        ensure_callable(map_event, "map_event")?;

        let (init_py, transition_fn, events_fn, state_key_fn, assumptions) =
            machine.conformance_parts(py);
        let init_debug = py_debug_repr(&init_py);

        let checker = match ConformanceChecker::new(&self.inner, &init_debug) {
            Ok(c) => c,
            Err(mismatch) => {
                return Ok(PyConformanceReport {
                    inner: ConformanceReport {
                        ok: false,
                        states_checked: 0,
                        transitions_checked: 0,
                        exhaustive: false,
                        mismatch: Some(*mismatch),
                    },
                });
            }
        };

        let v0_obj = extract.call1((&init_py,))?;
        let v0 = extract_var_map(py, &v0_obj, "extract(init)")?;
        if let Err(mismatch) = checker.check_init(&init_debug, &v0) {
            return Ok(PyConformanceReport {
                inner: ConformanceReport {
                    ok: false,
                    states_checked: 1,
                    transitions_checked: 0,
                    exhaustive: false,
                    mismatch: Some(*mismatch),
                },
            });
        }

        if max_states == 0 {
            return Ok(PyConformanceReport {
                inner: ConformanceReport {
                    ok: true,
                    states_checked: 0,
                    transitions_checked: 0,
                    exhaustive: false,
                    mismatch: None,
                },
            });
        }

        type PyConformanceQueueItem = (Py<PyAny>, Option<BTreeMap<String, i64>>);
        let init_key = state_dedup_key(py, &init_py, state_key_fn.as_ref())?;
        let mut visited: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<PyConformanceQueueItem> = VecDeque::new();
        visited.insert(init_key);
        queue.push_back((init_py.unbind(), Some(v0)));

        let mut states_checked = 1usize;
        let mut transitions_checked = 0usize;
        let mut hit_limit = false;

        while let Some((state_obj, mut cached_v_s)) = queue.pop_front() {
            let s = state_obj.bind(py);
            let ev_iterable = events_fn.call1((s,))?;
            let ev_iter = PyIterator::from_object(&ev_iterable)?;

            for ev_item in ev_iter {
                let ev = ev_item?;

                let mut assumed = true;
                for (name, rule_cb) in &assumptions {
                    let out = rule_cb.call1((s, &ev))?;
                    if interpret_rule_result(name, &out)?.is_err() {
                        assumed = false;
                        break;
                    }
                }
                if !assumed {
                    continue;
                }

                let before_key = snapshot_state_key(py, s)?;
                let res = transition_fn.call1((s, &ev))?;
                verify_state_unmutated(py, s, before_key.as_deref())?;
                if res.is_none() {
                    continue;
                }
                let (s_next, _effects): (Bound<'_, PyAny>, Bound<'_, PyAny>) =
                    res.extract().map_err(|_| {
                        PyTypeError::new_err(
                            "transition(state, event) must return None or a (next_state, effects) 2-tuple",
                        )
                    })?;

                let v_s = match &mut cached_v_s {
                    Some(v) => v,
                    None => {
                        let obj = extract.call1((s,))?;
                        cached_v_s.insert(extract_var_map(py, &obj, "extract(state)")?)
                    }
                };
                let v_next_obj = extract.call1((&s_next,))?;
                let v_next = extract_var_map(py, &v_next_obj, "extract(next_state)")?;

                let mapped_obj = map_event.call1((&ev,))?;
                if let Some((tx_name, params)) = parse_map_event_result(py, &mapped_obj)? {
                    if let Err(mismatch) = checker.check_step(
                        &py_debug_repr(s),
                        &py_debug_repr(&ev),
                        &tx_name,
                        &params,
                        v_s,
                        &v_next,
                    ) {
                        return Ok(PyConformanceReport {
                            inner: ConformanceReport {
                                ok: false,
                                states_checked,
                                transitions_checked,
                                exhaustive: false,
                                mismatch: Some(*mismatch),
                            },
                        });
                    }
                    transitions_checked += 1;
                } else if let Err(mismatch) =
                    checker.check_stutter(&py_debug_repr(s), &py_debug_repr(&ev), v_s, &v_next)
                {
                    return Ok(PyConformanceReport {
                        inner: ConformanceReport {
                            ok: false,
                            states_checked,
                            transitions_checked,
                            exhaustive: false,
                            mismatch: Some(*mismatch),
                        },
                    });
                }

                let next_key = state_dedup_key(py, &s_next, state_key_fn.as_ref())?;
                if !visited.contains(&next_key) {
                    if visited.len() < max_states {
                        visited.insert(next_key);
                        states_checked += 1;
                        queue.push_back((s_next.unbind(), Some(v_next)));
                    } else {
                        hit_limit = true;
                    }
                }
            }
        }

        Ok(PyConformanceReport {
            inner: ConformanceReport {
                ok: true,
                states_checked,
                transitions_checked,
                exhaustive: !hit_limit && queue.is_empty(),
                mismatch: None,
            },
        })
    }
}
