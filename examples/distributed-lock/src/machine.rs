use spectre_core::{HasPhase, Machine};

use crate::types::{LockCtx, LockEffect, LockEvent, LockPhase, LockState, LockStatus};

/// Distributed lock / lease state machine with monotonic fencing tokens.
pub struct LockMachine;

impl Machine for LockMachine {
    type State = LockState;
    type Event = LockEvent;
    type Effect = LockEffect;
    type Ctx = LockCtx;
    type Phase = LockPhase;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        let mut next = *state;
        let mut fx = Vec::new();
        match *event {
            LockEvent::Tick => next.now = next.now.saturating_add(1),
            LockEvent::Acquire { owner } if ctx.lease_ttl > 0 && state.active_owner().is_none() => {
                next.last_token = next.last_token.saturating_add(1);
                next.status = LockStatus::Held {
                    owner,
                    token: next.last_token,
                    expires_at: next.now.saturating_add(ctx.lease_ttl),
                };
            }
            LockEvent::Renew { owner, token } if state.active_owner() == Some((owner, token)) => {
                next.status = LockStatus::Held {
                    owner,
                    token,
                    expires_at: next.now.saturating_add(ctx.lease_ttl),
                };
            }
            LockEvent::Release { owner, token } if matches!(state.status, LockStatus::Held { owner: o, token: t, .. } if o == owner && t == token) =>
            {
                next.status = LockStatus::Unlocked;
            }
            LockEvent::Write { owner, token } if state.active_owner() == Some((owner, token)) => {
                fx.push(LockEffect::ApplyWrite { owner, token });
            }
            _ => {}
        }
        (next, fx)
    }

    fn phase(state: &Self::State) -> Self::Phase {
        state.status.phase()
    }

    fn is_terminal(state: &Self::State) -> bool {
        state.status.is_terminal()
    }
}
