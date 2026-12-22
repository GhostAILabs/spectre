use core::fmt::{self, Write as _};

use crate::Machine;

/// Category of verification rule that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViolationKind {
    Invariant,
    PreCondition,
    PostCondition,
}

impl ViolationKind {
    /// Lowercase machine- and human-readable label for this violation kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invariant => "invariant",
            Self::PreCondition => "pre_condition",
            Self::PostCondition => "post_condition",
        }
    }
}

impl fmt::Display for ViolationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Counterexample returned when a verification rule fails.
pub struct Violation<M: Machine> {
    /// Category of rule that failed (invariant, pre-condition, or post-condition).
    pub kind: ViolationKind,
    /// Name of the failing rule.
    pub rule: String,
    /// Diagnostic message returned by the failing rule.
    pub message: String,
    /// Sequence of events from the originating seed leading to the failure.
    pub trace: Vec<M::Event>,
    /// Machine state at the point of failure.
    pub state: Box<M::State>,
    /// Zero-based index of the seed state from which this violation was reached.
    pub seed_index: usize,
}

impl<M: Machine> Violation<M> {
    /// Replay the shrunk counterexample trace from `init` and render a human-scannable
    /// step-by-step phase and effect trace.
    #[must_use]
    pub fn format_trace(&self, init: &M::State, ctx: &M::Ctx) -> String
    where
        M::Event: fmt::Debug,
        M::Phase: fmt::Debug,
        M::Effect: fmt::Debug,
    {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "FAIL [{}] {}: {}",
            self.kind.as_str(),
            self.rule,
            self.message
        );
        if self.seed_index > 0 {
            let _ = writeln!(out, "  seed #{}", self.seed_index);
        }

        let init_phase = M::phase(init);
        if self.trace.is_empty() {
            let _ = write!(out, "  init: {init_phase:?}  <-- violated here");
            return out;
        }

        let _ = writeln!(out, "  init: {init_phase:?}");

        let mut current = init.clone();
        let last_idx = self.trace.len() - 1;
        for (idx, event) in self.trace.iter().enumerate() {
            let step = idx + 1;
            let is_last = idx == last_idx;
            let old_phase = M::phase(&current);
            let marker = if is_last { "  <-- violated here" } else { "" };

            if is_last && self.kind == ViolationKind::PreCondition {
                let _ = write!(
                    out,
                    "  {step}. {event:?}  =>  {old_phase:?} -> (blocked)  effects: []{marker}"
                );
            } else {
                let (next, effects) = M::transition(&current, event, ctx);
                let next_phase = M::phase(&next);
                let _ = write!(
                    out,
                    "  {step}. {event:?}  =>  {old_phase:?} -> {next_phase:?}  effects: {effects:?}{marker}"
                );
                current = next;
            }

            if !is_last {
                out.push('\n');
            }
        }

        out
    }
}

impl<M: Machine> Clone for Violation<M> {
    fn clone(&self) -> Self {
        Self {
            kind: self.kind,
            rule: self.rule.clone(),
            message: self.message.clone(),
            trace: self.trace.clone(),
            state: self.state.clone(),
            seed_index: self.seed_index,
        }
    }
}

impl<M: Machine> fmt::Debug for Violation<M>
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Violation")
            .field("kind", &self.kind)
            .field("rule", &self.rule)
            .field("message", &self.message)
            .field("trace", &self.trace)
            .field("state", &self.state)
            .field("seed_index", &self.seed_index)
            .finish()
    }
}

impl<M: Machine> fmt::Display for Violation<M>
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "FAIL [{}] {}: {}",
            self.kind.as_str(),
            self.rule,
            self.message
        )?;
        if self.seed_index > 0 {
            writeln!(f, "  seed #{}", self.seed_index)?;
        }
        if self.trace.is_empty() {
            writeln!(f, "  trace: (initial state, 0 steps)")?;
        } else {
            let step_word = if self.trace.len() == 1 {
                "step"
            } else {
                "steps"
            };
            writeln!(f, "  trace ({} {step_word}):", self.trace.len())?;
            for (idx, event) in self.trace.iter().enumerate() {
                writeln!(f, "    {}. {event:?}", idx + 1)?;
            }
        }
        write!(f, "  state: {:?}", self.state)
    }
}

impl<M: Machine> std::error::Error for Violation<M>
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
{
}

/// Summary returned when verification completes without finding a violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VerifyReport {
    /// Number of unique states explored.
    pub states_explored: usize,
    /// Number of transitions evaluated against rules.
    pub transitions_checked: usize,
    /// Number of distinct [`Machine::Phase`] values reached.
    pub phases_covered: usize,
    /// `true` if BFS saturated the entire reachable state space before hitting any bound.
    pub exhaustive: bool,
}

impl VerifyReport {
    /// Render a rich, replayed failure report when `result` is `Err(violation)`,
    /// or `None` when verification passed.
    #[must_use]
    pub fn render_failure<M>(
        result: &Result<Self, Violation<M>>,
        init: &M::State,
        ctx: &M::Ctx,
    ) -> Option<String>
    where
        M: Machine,
        M::Event: fmt::Debug,
        M::Phase: fmt::Debug,
        M::Effect: fmt::Debug,
    {
        match result {
            Ok(_) => None,
            Err(violation) => Some(violation.format_trace(init, ctx)),
        }
    }
}

impl fmt::Display for VerifyReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = if self.exhaustive {
            "exhaustive"
        } else {
            "bounded"
        };
        write!(
            f,
            "PASS ({mode}): {} states, {} transitions, {} phases",
            self.states_explored, self.transitions_checked, self.phases_covered
        )
    }
}

/// Assert that a Spectre verification `Result<VerifyReport, Violation<M>>` succeeded,
/// returning the [`VerifyReport`] on success or panicking with a formatted counterexample.
///
/// # Forms
/// - `assert_verified!(result)` — panics with [`Violation`]'s `Display` output on `Err`.
/// - `assert_verified!(result, exhaustive)` — also panics if `!report.exhaustive`.
/// - `assert_verified!(result, init, ctx)` — panics with [`VerifyReport::render_failure`]
///   step-by-step replay output on `Err`.
/// - `assert_verified!(result, init, ctx, exhaustive)` — step-by-step replay on `Err`,
///   and panics if `!report.exhaustive`.
#[macro_export]
macro_rules! assert_verified {
    ($result:expr $(,)?) => {
        match $result {
            ::core::result::Result::Ok(report) => report,
            ::core::result::Result::Err(violation) => {
                ::std::panic!("{violation}");
            }
        }
    };
    ($result:expr, exhaustive $(,)?) => {{
        let report = $crate::assert_verified!($result);
        if !report.exhaustive {
            ::std::panic!(
                "Spectre: exhaustive verification required — no violation found, but exploration stopped at limit ({report})"
            );
        }
        report
    }};
    ($result:expr, $init:expr, $ctx:expr $(,)?) => {{
        let res = $result;
        if let ::core::option::Option::Some(rendered) =
            $crate::verify::VerifyReport::render_failure(&res, $init, $ctx)
        {
            ::std::panic!("{rendered}");
        }
        match res {
            ::core::result::Result::Ok(report) => report,
            ::core::result::Result::Err(_) => ::core::unreachable!(),
        }
    }};
    ($result:expr, $init:expr, $ctx:expr, exhaustive $(,)?) => {{
        let report = $crate::assert_verified!($result, $init, $ctx);
        if !report.exhaustive {
            ::std::panic!(
                "Spectre: exhaustive verification required — no violation found, but exploration stopped at limit ({report})"
            );
        }
        report
    }};
}
