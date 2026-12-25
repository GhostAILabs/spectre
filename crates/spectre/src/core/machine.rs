use core::hash::Hash;

/// Projects a state value onto a coarse, hashable phase and identifies terminal states.
///
/// # Example
///
/// ```
/// use spectre::HasPhase;
///
/// enum Job { Running { attempt: u32 }, Done }
///
/// #[derive(Clone, Debug, PartialEq, Eq, Hash)]
/// enum JobPhase { Running, Done }
///
/// impl HasPhase for Job {
///     type Phase = JobPhase;
///     fn phase(&self) -> JobPhase {
///         match self {
///             Job::Running { .. } => JobPhase::Running,
///             Job::Done => JobPhase::Done,
///         }
///     }
///     fn is_terminal(&self) -> bool { matches!(self, Job::Done) }
/// }
///
/// assert_eq!(Job::Running { attempt: 3 }.phase(), JobPhase::Running);
/// assert!(Job::Done.is_terminal());
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not implement `spectre::HasPhase`",
    label = "machine states must project to a coarse phase",
    note = "add `#[derive(spectre::Phase)]` to your state enum, or implement `spectre::HasPhase` manually"
)]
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
/// Transitions take `(&State, &Event, &Ctx)` and return `Option<(NextState, Vec<Effect>)>`:
/// `Some((next_state, effects))` when the event is accepted, or `None` when the event is
/// rejected / ignored in the current state (no state change and no effects).
///
/// # Example
///
/// ```
/// use spectre::{HasPhase, Machine};
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
/// enum Light { Off, On }
///
/// impl HasPhase for Light {
///     type Phase = Self;
///     fn phase(&self) -> Self { *self }
/// }
///
/// struct Switch;
/// impl Machine for Switch {
///     type State = Light;
///     type Event = bool; // requested power
///     type Effect = &'static str;
///     type Ctx = ();
///
///     fn transition(s: &Light, on: &bool, _: &()) -> Option<(Light, Vec<&'static str>)> {
///         match (s, on) {
///             (Light::Off, true) => Some((Light::On, vec!["click"])),
///             (Light::On, false) => Some((Light::Off, vec![])),
///             _ => None, // already in the requested position
///         }
///     }
/// }
///
/// assert_eq!(Switch::transition(&Light::Off, &true, &()), Some((Light::On, vec!["click"])));
/// assert_eq!(Switch::transition(&Light::On, &true, &()), None);
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not implement `spectre::Machine`",
    label = "expected a type implementing `spectre::Machine`",
    note = "define `type State`, `type Event`, `type Effect`, `type Ctx`, and `fn transition` on `{Self}`"
)]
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
    /// Read-only static configuration or limits supplied to transitions, fixed
    /// for the lifetime of verification and execution.
    ///
    /// Model wall-clock time, deadlines, or other changing external inputs as
    /// explicit [`Self::Event`] values rather than mutable fields in `Ctx`.
    type Ctx;

    /// Pure transition function mapping `(state, event, ctx)` to
    /// `Some((next_state, effects))` when `event` is accepted, or `None` when
    /// `event` is rejected / ignored in `state` (no state change and no effects).
    ///
    /// Returning `None` lets drivers avoid cloning `State` and lets the verifier
    /// skip `state_key`, hashing, visited-table lookup, and invariant re-evaluation.
    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)>;

    /// Optional custom event selector for deterministic fuzzing / DST.
    ///
    /// Given the current `state`, static `ctx`, non-empty `candidates` list, and a
    /// deterministic random `u64`, returns an index in `0..candidates.len()`.
    ///
    /// The default implementation selects uniformly across `candidates`.
    /// [`crate::System`] overrides this to sample by event category according to
    /// the configured [`crate::Network`] fault rates.
    #[inline]
    fn select_fuzz_event(
        _state: &Self::State,
        _ctx: &Self::Ctx,
        candidates: &[Self::Event],
        rand: u64,
    ) -> usize {
        (rand as usize) % candidates.len()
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
        ) -> Option<(Self::State, Vec<Self::Effect>)> {
            match (state, event) {
                (SwitchState::Off, SwitchEvent::Toggle) => Some((SwitchState::On, vec!["on"])),
                (SwitchState::On, SwitchEvent::Toggle) => Some((SwitchState::Off, vec!["off"])),
                (SwitchState::Off | SwitchState::On, SwitchEvent::Break) => {
                    Some((SwitchState::Broken, vec!["broken"]))
                }
                _ => None,
            }
        }
    }

    #[test]
    fn core_machine_works_without_macros_or_verifier() {
        let s = SwitchState::Off;
        let (s, fx) = SwitchMachine::transition(&s, &SwitchEvent::Toggle, &()).expect("toggle on");
        assert_eq!(s.phase(), SwitchState::On);
        assert_eq!(fx, vec!["on"]);
        assert!(!s.is_terminal());

        let (s, fx) = SwitchMachine::transition(&s, &SwitchEvent::Break, &()).expect("break");
        assert_eq!(s, SwitchState::Broken);
        assert_eq!(fx, vec!["broken"]);
        assert!(s.is_terminal());

        assert!(SwitchMachine::transition(&s, &SwitchEvent::Toggle, &()).is_none());
    }
}
