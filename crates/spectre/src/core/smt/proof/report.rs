use std::fmt::{self, Write as _};

use crate::fmt_util::write_json_str;

use super::SmtOutcome;

/// Summary report returned by [`crate::smt::SmtProofBuilder::verify`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtReport {
    /// Final proof outcome.
    pub outcome: SmtOutcome,
    /// Number of `(phase, invariant)` proof obligations checked.
    pub obligations_checked: usize,
    /// Total wall-clock time elapsed in milliseconds.
    pub elapsed_ms: u64,
    /// Names of assumptions registered via [`crate::smt::SmtProofBuilder::assume`].
    pub assumptions: Vec<String>,
}

impl SmtReport {
    /// Return the names of all assumptions registered on the [`SmtProof`](crate::smt::SmtProof).
    #[must_use]
    pub fn assumptions(&self) -> &[String] {
        &self.assumptions
    }

    /// Returns `true` if all proof obligations were proved.
    pub fn is_proved(&self) -> bool {
        matches!(self.outcome, SmtOutcome::Proved { .. })
    }

    /// Returns `true` if a counterexample was found.
    pub fn is_counterexample(&self) -> bool {
        matches!(self.outcome, SmtOutcome::Counterexample { .. })
    }

    /// Returns `true` if a counterexample was found during an inductive step
    /// (`phase` starts with `"step:"`).
    pub fn is_inductive_step(&self) -> bool {
        matches!(
            &self.outcome,
            SmtOutcome::Counterexample { phase, .. } if phase.starts_with("step:")
        )
    }

    /// Returns `true` if the initial constraints are contradictory / unsatisfiable (vacuous proof).
    pub fn is_vacuous(&self) -> bool {
        matches!(self.outcome, SmtOutcome::Vacuous { .. })
    }

    /// Returns `true` if verification ended inconclusively.
    pub fn is_unknown(&self) -> bool {
        matches!(self.outcome, SmtOutcome::Unknown { .. })
    }

    /// Assert that verification proved all obligations, panicking with [`Self::format_pretty`]
    /// on any counterexample, vacuous initial constraints, or inconclusive outcome.
    ///
    /// # Panics
    ///
    /// Panics if `self.outcome` is not [`SmtOutcome::Proved`].
    #[track_caller]
    pub fn assert_ok(self) -> Self {
        if !self.is_proved() {
            panic!("SMT proof failed:\n{}", self.format_pretty());
        }
        self
    }

    /// Render a `rustc`-style human-readable diagnostic for this SMT proof report.
    #[must_use]
    pub fn format_pretty(&self) -> String {
        let queries = self.obligations_checked;
        let mut out = match &self.outcome {
            SmtOutcome::Proved { method } => {
                format!("ok[smt]: proved via {method} ({queries} queries)")
            }
            SmtOutcome::Counterexample {
                phase,
                invariant,
                values,
                method,
            } => {
                let mut out =
                    format!("error[smt]: {invariant}\n  = phase: {phase}\n  = method: {method}");
                if !values.is_empty() {
                    out.push_str("\n  = counterexample:");
                    for (var, val) in values {
                        let _ = write!(out, "\n      {var} = {val}");
                    }
                }
                if phase.starts_with("step:") {
                    let _ = write!(
                        out,
                        "\n  = note: {queries} queries run (inductive step failed: pre-state may be unreachable unless constrained by an auxiliary invariant)"
                    );
                } else {
                    let _ = write!(
                        out,
                        "\n  = note: {queries} queries run (base case failed: initial state violates invariant)"
                    );
                }
                out
            }
            SmtOutcome::Vacuous { reason } => {
                format!(
                    "error[smt]: vacuous proof: initial constraints are contradictory / unsatisfiable ({reason})\n  = phase: init\n  = note: {queries} queries run"
                )
            }
            SmtOutcome::Unknown {
                phase,
                invariant,
                reason,
            } => {
                format!(
                    "warning[smt]: {invariant}\n  = phase: {phase}\n  = reason: {reason}\n  = note: {queries} queries run (simplify the proof, raise timeout_ms, or try VerifyConfig::fuzz)"
                )
            }
        };
        if !self.assumptions.is_empty() {
            let _ = write!(out, "\n  Assumptions: {}", self.assumptions.join(", "));
        }
        out
    }

    /// Render a single-line compact CI summary for this SMT proof report.
    #[must_use]
    pub fn format_compact(&self) -> String {
        let queries = self.obligations_checked;
        match &self.outcome {
            SmtOutcome::Proved { method } => {
                format!("PASS [smt] proved via {method} ({queries} queries)")
            }
            SmtOutcome::Counterexample {
                phase,
                invariant,
                values,
                method,
            } => {
                let mut out = format!("FAIL [smt] {invariant} ({phase})");
                if !values.is_empty() {
                    out.push_str(": ");
                    for (idx, (var, val)) in values.iter().enumerate() {
                        if idx > 0 {
                            out.push_str(", ");
                        }
                        let _ = write!(out, "{var}={val}");
                    }
                }
                let _ = write!(out, " [method={method}]");
                out
            }
            SmtOutcome::Vacuous { reason } => {
                format!(
                    "VACUOUS [smt] init: vacuous proof: initial constraints are contradictory / unsatisfiable ({reason})"
                )
            }
            SmtOutcome::Unknown {
                phase,
                invariant,
                reason,
            } => {
                format!("UNKNOWN [smt] {invariant} ({phase}): {reason}")
            }
        }
    }

    /// Render a valid, zero-dependency, properly escaped JSON summary of this report.
    #[must_use]
    pub fn format_json(&self) -> String {
        let queries = self.obligations_checked;
        let mut out = String::with_capacity(160);
        out.push('{');
        match &self.outcome {
            SmtOutcome::Proved { method } => {
                out.push_str("\"status\":\"proved\",\"method\":");
                write_json_str(method, &mut out);
                let _ = write!(out, ",\"queries_run\":{queries}");
            }
            SmtOutcome::Counterexample {
                phase,
                invariant,
                values,
                method,
            } => {
                out.push_str("\"status\":\"counterexample\",\"phase\":");
                write_json_str(phase, &mut out);
                out.push_str(",\"invariant\":");
                write_json_str(invariant, &mut out);
                out.push_str(",\"method\":");
                write_json_str(method, &mut out);
                out.push_str(",\"values\":{");
                for (idx, (var, val)) in values.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_json_str(var, &mut out);
                    let _ = write!(out, ":{val}");
                }
                let _ = write!(out, "}},\"queries_run\":{queries}");
            }
            SmtOutcome::Vacuous { reason } => {
                out.push_str("\"status\":\"vacuous\",\"phase\":\"init\",\"reason\":");
                write_json_str(reason, &mut out);
                let _ = write!(out, ",\"queries_run\":{queries}");
            }
            SmtOutcome::Unknown {
                phase,
                invariant,
                reason,
            } => {
                out.push_str("\"status\":\"unknown\",\"phase\":");
                write_json_str(phase, &mut out);
                out.push_str(",\"invariant\":");
                write_json_str(invariant, &mut out);
                out.push_str(",\"reason\":");
                write_json_str(reason, &mut out);
                let _ = write!(out, ",\"queries_run\":{queries}");
            }
        }
        if !self.assumptions.is_empty() {
            out.push_str(",\"assumptions\":[");
            for (idx, name) in self.assumptions.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_str(name, &mut out);
            }
            out.push(']');
        }
        out.push('}');
        out
    }
}

impl fmt::Display for SmtReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_pretty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn smt_report_synthetic_counterexample_and_unknown_formatters() {
        let multi_cex = SmtReport {
            outcome: SmtOutcome::Counterexample {
                phase: "step:transfer".to_string(),
                invariant: "conservation".to_string(),
                values: BTreeMap::from([("x".to_string(), -5_i128), ("y".to_string(), 15_i128)]),
                method: "z3",
            },
            obligations_checked: 3,
            elapsed_ms: 12,
            assumptions: Vec::new(),
        };
        assert!(multi_cex.is_inductive_step());
        assert_eq!(
            multi_cex.format_pretty(),
            "error[smt]: conservation\n  = phase: step:transfer\n  = method: z3\n  = counterexample:\n      x = -5\n      y = 15\n  = note: 3 queries run (inductive step failed: pre-state may be unreachable unless constrained by an auxiliary invariant)"
        );
        assert_eq!(
            multi_cex.format_compact(),
            "FAIL [smt] conservation (step:transfer): x=-5, y=15 [method=z3]"
        );
        assert_eq!(
            multi_cex.format_json(),
            "{\"status\":\"counterexample\",\"phase\":\"step:transfer\",\"invariant\":\"conservation\",\"method\":\"z3\",\"values\":{\"x\":-5,\"y\":15},\"queries_run\":3}"
        );

        let unknown = SmtReport {
            outcome: SmtOutcome::Unknown {
                phase: "step:settle".to_string(),
                invariant: "balance_ok".to_string(),
                reason: "solver \"z3\" timed out\nafter \\5000ms".to_string(),
            },
            obligations_checked: 4,
            elapsed_ms: 5000,
            assumptions: Vec::new(),
        };
        assert_eq!(
            unknown.format_pretty(),
            "warning[smt]: balance_ok\n  = phase: step:settle\n  = reason: solver \"z3\" timed out\nafter \\5000ms\n  = note: 4 queries run (simplify the proof, raise timeout_ms, or try VerifyConfig::fuzz)"
        );
        assert_eq!(unknown.to_string(), unknown.format_pretty());
        assert_eq!(
            unknown.format_compact(),
            "UNKNOWN [smt] balance_ok (step:settle): solver \"z3\" timed out\nafter \\5000ms"
        );
        assert_eq!(
            unknown.format_json(),
            "{\"status\":\"unknown\",\"phase\":\"step:settle\",\"invariant\":\"balance_ok\",\"reason\":\"solver \\\"z3\\\" timed out\\nafter \\\\5000ms\",\"queries_run\":4}"
        );
    }
}
