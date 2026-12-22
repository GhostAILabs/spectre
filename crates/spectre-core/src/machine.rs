use core::hash::Hash;

/// Projects a state value onto a coarse, hashable phase and identifies terminal states.
pub trait HasPhase {
    /// Coarse, hashable phase representation.
    type Phase: Clone + PartialEq + Eq + Hash;

    /// Projects this state onto its coarse [`Self::Phase`].
    fn phase(&self) -> Self::Phase;

    /// Returns `true` when this state is terminal and no further progress is expected.
    fn is_terminal(&self) -> bool {
        false
    }
}

/// Pure, deterministic state machine definition.
///
/// Transitions take `(&State, &Event, &Ctx)` and return `(NextState, Vec<Effect>)`.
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

    /// Pure transition function mapping `(state, event, ctx)` to `(next_state, effects)`.
    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>);

    /// Projects a full state onto its coarse [`Self::Phase`].
    fn phase(state: &Self::State) -> Self::Phase;

    /// Returns `true` when `state` is terminal and no further progress is expected.
    fn is_terminal(_state: &Self::State) -> bool {
        false
    }
}
