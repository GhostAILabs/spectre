use alloc::borrow::Cow;
use alloc::vec::Vec;

/// The result of applying an event to a [`Machine`](crate::Machine) state.
///
/// Every transition either advances to a new state ([`Outcome::To`]), remains
/// in the current state ([`Outcome::Stay`]), or rejects the event
/// ([`Outcome::Reject`]) without emitting any effects.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome<S, Fx = ()> {
    /// Transition to `state` and emit `effects`.
    To { state: S, effects: Vec<Fx> },
    /// Remain in the current state and optionally emit `effects`.
    Stay { effects: Vec<Fx> },
    /// Reject the event with a human-readable `reason` and no effects.
    Reject { reason: Cow<'static, str> },
}

impl<S, Fx> Outcome<S, Fx> {
    /// Construct a transition to `state` with no effects.
    pub const fn to(state: S) -> Self {
        Self::To {
            state,
            effects: Vec::new(),
        }
    }

    /// Construct a no-op transition that stays in the current state with no effects.
    pub const fn stay() -> Self {
        Self::Stay {
            effects: Vec::new(),
        }
    }

    /// Construct a rejected transition with the given reason.
    pub fn reject(reason: impl Into<Cow<'static, str>>) -> Self {
        Self::Reject {
            reason: reason.into(),
        }
    }

    /// Append a single effect to a `To` or `Stay` outcome.
    ///
    /// Calling this on [`Outcome::Reject`] triggers a `debug_assert!` in debug
    /// builds and is a no-op in release builds so a rejected transition can
    /// never carry effects.
    pub fn emit(mut self, effect: Fx) -> Self {
        match &mut self {
            Self::To { effects, .. } | Self::Stay { effects } => effects.push(effect),
            Self::Reject { .. } => {
                debug_assert!(false, "cannot emit an effect on Outcome::Reject");
            }
        }
        self
    }

    /// Append multiple effects to a `To` or `Stay` outcome.
    ///
    /// Calling this on [`Outcome::Reject`] triggers a `debug_assert!` in debug
    /// builds and is a no-op in release builds so a rejected transition can
    /// never carry effects.
    pub fn emit_all(mut self, effects: impl IntoIterator<Item = Fx>) -> Self {
        match &mut self {
            Self::To {
                effects: existing, ..
            }
            | Self::Stay { effects: existing } => existing.extend(effects),
            Self::Reject { .. } => {
                debug_assert!(false, "cannot emit effects on Outcome::Reject");
            }
        }
        self
    }

    /// Returns `true` if this outcome is [`Outcome::To`].
    #[must_use]
    pub const fn is_to(&self) -> bool {
        matches!(self, Self::To { .. })
    }

    /// Returns `true` if this outcome is [`Outcome::Stay`].
    #[must_use]
    pub const fn is_stay(&self) -> bool {
        matches!(self, Self::Stay { .. })
    }

    /// Returns `true` if this outcome is [`Outcome::Reject`].
    #[must_use]
    pub const fn is_reject(&self) -> bool {
        matches!(self, Self::Reject { .. })
    }

    /// Returns the target state if this outcome is [`Outcome::To`].
    #[must_use]
    pub const fn state(&self) -> Option<&S> {
        match self {
            Self::To { state, .. } => Some(state),
            Self::Stay { .. } | Self::Reject { .. } => None,
        }
    }

    /// Returns the emitted effects (always empty for [`Outcome::Reject`]).
    #[must_use]
    pub fn effects(&self) -> &[Fx] {
        match self {
            Self::To { effects, .. } | Self::Stay { effects } => effects.as_slice(),
            Self::Reject { .. } => &[],
        }
    }

    /// Returns the rejection reason if this outcome is [`Outcome::Reject`].
    #[must_use]
    pub fn rejection_reason(&self) -> Option<&str> {
        match self {
            Self::Reject { reason } => Some(reason.as_ref()),
            Self::To { .. } | Self::Stay { .. } => None,
        }
    }

    /// Resolves the next state: returns the new state for [`Outcome::To`], or
    /// `prev` for [`Outcome::Stay`] and [`Outcome::Reject`].
    #[must_use]
    pub fn into_next_state(self, prev: S) -> S {
        match self {
            Self::To { state, .. } => state,
            Self::Stay { .. } | Self::Reject { .. } => prev,
        }
    }
}
