//! In-process Python bindings for [`spectre::verify`].

#![forbid(unsafe_code)]

mod concurrency;
mod convert;
mod model;
mod report;
mod rules;
mod runner;
mod smt;

use pyo3::prelude::*;

use concurrency::{PyLockOrderReport, check_lock_order};
use model::PyModel;
use report::{
    PyFuzzOptions, PyLintWarning, PyPhaseGraph, PyTraceStep, PyVerifyReport, PyViolation,
};
use runner::{PyActorCore, PyPreview, PyStepOutcome};
use smt::{
    PyBuiltIn, PyConformanceMismatch, PyConformanceReport, PyCvc5, PySmtConfig, PySmtProof,
    PySmtReport, PySymBool, PySymInt, PyZ3,
};

/// Native Python extension module exposing `spectre::verify` and `spectre::smt` in-process.
#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyActorCore>()?;
    m.add_class::<PyBuiltIn>()?;
    m.add_class::<PyConformanceMismatch>()?;
    m.add_class::<PyConformanceReport>()?;
    m.add_class::<PyCvc5>()?;
    m.add_class::<PyFuzzOptions>()?;
    m.add_class::<PyLintWarning>()?;
    m.add_class::<PyLockOrderReport>()?;
    m.add_class::<PyModel>()?;
    m.add_class::<PyPhaseGraph>()?;
    m.add_class::<PyPreview>()?;
    m.add_class::<PySmtConfig>()?;
    m.add_class::<PySmtProof>()?;
    m.add_class::<PySmtReport>()?;
    m.add_class::<PyStepOutcome>()?;
    m.add_class::<PySymBool>()?;
    m.add_class::<PySymInt>()?;
    m.add_class::<PyTraceStep>()?;
    m.add_class::<PyVerifyReport>()?;
    m.add_class::<PyViolation>()?;
    m.add_class::<PyZ3>()?;
    m.add_function(wrap_pyfunction!(check_lock_order, m)?)?;
    Ok(())
}
