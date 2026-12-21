mod machine;
mod proof;

pub use machine::Machine;
pub use proof::{
    Invariant, InvariantFn, PostCondition, PostConditionFn, PreCondition, PreConditionFn,
    ProofReport, ProofSuite, StepOutput, Violation, ViolationKind,
};
