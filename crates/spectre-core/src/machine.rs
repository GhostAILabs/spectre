use core::hash::Hash;

use crate::Outcome;

/// Pure, deterministic state machine definition.
///
/// Side effects are modeled as data returned inside [`Outcome`]; awaiting
/// external work and handling failures are modeled as explicit states and
/// normal events rather than implicit rollback.
pub trait Machine {
    /// Complete state representation (may carry domain data).
    type State: Clone + PartialEq + Eq;
    /// Input event applied to a state.
    type Event: Clone;
    /// Side effect emitted as data by a transition.
    type Effect: Clone;
    /// Read-only context supplied to transitions (e.g. clock, configuration).
    type Ctx;
    /// Coarse, hashable phase projection of [`Self::State`].
    type Phase: Clone + PartialEq + Eq + Hash;

    /// Pure transition function mapping `(state, event, ctx)` to an [`Outcome`].
    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> Outcome<Self::State, Self::Effect>;

    /// Projects a full state onto its coarse [`Self::Phase`].
    fn phase(state: &Self::State) -> Self::Phase;

    /// Returns `true` when `state` is terminal and no further progress is expected.
    fn is_terminal(_state: &Self::State) -> bool {
        false
    }
}
