use spectre_core::{HasPhase, Machine};

use crate::types::{
    PaymentCtx, PaymentEffect, PaymentEvent, PaymentPhase, PaymentState, PaymentStatus,
};

/// Payment and refund saga state machine enforcing no double-charge and no over-refund.
pub struct PaymentMachine;

impl Machine for PaymentMachine {
    type State = PaymentState;
    type Event = PaymentEvent;
    type Effect = PaymentEffect;
    type Ctx = PaymentCtx;
    type Phase = PaymentPhase;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        _ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        if state.status.is_terminal() {
            return (*state, Vec::new());
        }
        let mut next = *state;
        let mut fx = Vec::new();
        match (state.status, *event) {
            (PaymentStatus::Draft, PaymentEvent::Submit) if state.amount_cents > 0 => {
                next.status = PaymentStatus::Authorizing;
                next.charges_emitted = next.charges_emitted.saturating_add(1);
                fx.push(PaymentEffect::Charge {
                    cents: state.amount_cents,
                });
            }
            (PaymentStatus::Draft, PaymentEvent::Cancel)
            | (PaymentStatus::Authorizing, PaymentEvent::ChargeFailed | PaymentEvent::Cancel) => {
                next.status = PaymentStatus::Cancelled
            }
            (PaymentStatus::Authorizing, PaymentEvent::ChargeSucceeded) => {
                next.status = PaymentStatus::Captured;
                next.captured_cents = state.amount_cents;
            }
            (PaymentStatus::Captured, PaymentEvent::RequestRefund { cents })
                if cents > 0 && cents <= state.captured_cents - state.refunded_cents =>
            {
                next.status = PaymentStatus::Refunding {
                    pending_cents: cents,
                };
                fx.push(PaymentEffect::Refund { cents });
            }
            (PaymentStatus::Refunding { pending_cents }, PaymentEvent::RefundSucceeded) => {
                next.refunded_cents = next.refunded_cents.saturating_add(pending_cents);
                next.status = if next.refunded_cents == next.captured_cents {
                    PaymentStatus::Refunded
                } else {
                    PaymentStatus::Captured
                };
            }
            (PaymentStatus::Refunding { .. }, PaymentEvent::RefundFailed) => {
                next.status = PaymentStatus::Captured;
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
