use core::fmt;

use spectre_core::Machine;

/// Category of verification rule that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViolationKind {
    Invariant,
    PreCondition,
    PostCondition,
}

/// Counterexample returned when a verification rule fails.
pub struct Violation<M: Machine> {
    pub kind: ViolationKind,
    pub rule: &'static str,
    pub message: &'static str,
    pub trace: Vec<M::Event>,
    pub state: Box<M::State>,
}

impl<M: Machine> Clone for Violation<M> {
    fn clone(&self) -> Self {
        Self {
            kind: self.kind,
            rule: self.rule,
            message: self.message,
            trace: self.trace.clone(),
            state: self.state.clone(),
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
            .finish()
    }
}

impl<M: Machine> fmt::Display for Violation<M>
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} `{}` failed: {} (trace len: {}, state: {:?})",
            self.kind,
            self.rule,
            self.message,
            self.trace.len(),
            self.state
        )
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
    pub states_explored: usize,
    pub transitions_checked: usize,
    pub phases_covered: usize,
    pub exhaustive: bool,
}
