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

/// Coarse phase type associated with a [`Machine`]'s state.
pub type MachinePhase<M> = <<M as Machine>::State as HasPhase>::Phase;

/// Pure, deterministic state machine definition.
///
/// Transitions take `(&State, &Event, &Ctx)` and return `(NextState, Vec<Effect>)`.
pub trait Machine {
    /// Complete state representation (may carry domain data).
    ///
    /// Implements [`HasPhase`] (e.g. via `#[derive(Phase)]`) to project states onto a
    /// coarse phase and identify terminal states.
    type State: HasPhase + Clone + PartialEq + Eq;
    /// Input event applied to a state.
    type Event: Clone;
    /// Side effect emitted as data by a transition.
    type Effect: Clone;
    /// Read-only context supplied to transitions (e.g. clock, configuration).
    type Ctx;

    /// Pure transition function mapping `(state, event, ctx)` to `(next_state, effects)`.
    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>);

    /// Optional fast-path for partial/fallible transitions.
    ///
    /// Return `None` when `event` is rejected in `state` (no state change and no
    /// effects) so BFS and parallel exploration skip cloning `State`, computing
    /// `state_key`, hashing, visited-table lookup, and re-running invariants.
    #[inline]
    fn try_transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        Some(Self::transition(state, event, ctx))
    }
}

#[cfg(test)]
mod tests {
    use super::{HasPhase, Machine};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    enum SwitchState {
        Off,
        On,
        Broken,
    }

    impl HasPhase for SwitchState {
        type Phase = Self;

        fn phase(&self) -> Self::Phase {
            *self
        }

        fn is_terminal(&self) -> bool {
            matches!(self, Self::Broken)
        }
    }

    #[derive(Debug, Clone, Copy)]
    enum SwitchEvent {
        Toggle,
        Break,
    }

    struct SwitchMachine;

    impl Machine for SwitchMachine {
        type State = SwitchState;
        type Event = SwitchEvent;
        type Effect = &'static str;
        type Ctx = ();

        fn transition(
            state: &Self::State,
            event: &Self::Event,
            _ctx: &Self::Ctx,
        ) -> (Self::State, Vec<Self::Effect>) {
            match (state, event) {
                (SwitchState::Off, SwitchEvent::Toggle) => (SwitchState::On, vec!["on"]),
                (SwitchState::On, SwitchEvent::Toggle) => (SwitchState::Off, vec!["off"]),
                (SwitchState::Off | SwitchState::On, SwitchEvent::Break) => {
                    (SwitchState::Broken, vec!["broken"])
                }
                _ => (*state, Vec::new()),
            }
        }
    }

    #[test]
    fn core_machine_works_without_macros_or_verifier() {
        let s = SwitchState::Off;
        let (s, fx) = SwitchMachine::transition(&s, &SwitchEvent::Toggle, &());
        assert_eq!(s.phase(), SwitchState::On);
        assert_eq!(fx, vec!["on"]);
        assert!(!s.is_terminal());

        let (s, fx) = SwitchMachine::transition(&s, &SwitchEvent::Break, &());
        assert_eq!(s, SwitchState::Broken);
        assert_eq!(fx, vec!["broken"]);
        assert!(s.is_terminal());
    }
}
