use std::collections::HashSet;

use spectre_core::{Machine, Outcome};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum OrderPhase {
    Draft,
    Charging,
    Paid,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OrderState {
    Draft {
        amount_cents: u64,
    },
    Charging {
        amount_cents: u64,
        attempt: u32,
    },
    Paid {
        amount_cents: u64,
        receipt_id: String,
    },
    Failed {
        amount_cents: u64,
        attempts: u32,
        last_error: String,
    },
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OrderEvent {
    Submit,
    ChargeOk { receipt_id: String },
    ChargeFailed { error: String },
    Retry,
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OrderEffect {
    ChargePayment { amount_cents: u64, attempt: u32 },
    SendReceipt { receipt_id: String },
    RecordMetric { name: &'static str },
    NotifyFailure { reason: String },
}

struct OrderCtx {
    max_attempts: u32,
}

struct OrderMachine;

impl Machine for OrderMachine {
    type State = OrderState;
    type Event = OrderEvent;
    type Effect = OrderEffect;
    type Ctx = OrderCtx;
    type Phase = OrderPhase;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> Outcome<Self::State, Self::Effect> {
        match (state, event) {
            // Draft -> Charging (explicit in-flight state while awaiting payment)
            (OrderState::Draft { amount_cents: 0 }, OrderEvent::Submit) => {
                Outcome::reject("cannot submit an order with zero amount")
            }
            (OrderState::Draft { amount_cents }, OrderEvent::Submit) => {
                Outcome::to(OrderState::Charging {
                    amount_cents: *amount_cents,
                    attempt: 1,
                })
                .emit(OrderEffect::ChargePayment {
                    amount_cents: *amount_cents,
                    attempt: 1,
                })
            }
            (OrderState::Draft { .. }, OrderEvent::Cancel) => Outcome::to(OrderState::Cancelled),

            // Idempotent duplicate Submit while already in-flight
            (OrderState::Charging { .. }, OrderEvent::Submit) => Outcome::stay(),

            // Explicit effect completion: Charging -> Paid
            (OrderState::Charging { amount_cents, .. }, OrderEvent::ChargeOk { receipt_id }) => {
                Outcome::to(OrderState::Paid {
                    amount_cents: *amount_cents,
                    receipt_id: receipt_id.clone(),
                })
                .emit_all([
                    OrderEffect::SendReceipt {
                        receipt_id: receipt_id.clone(),
                    },
                    OrderEffect::RecordMetric { name: "order.paid" },
                ])
            }

            // Explicit effect failure: Charging -> Failed
            (
                OrderState::Charging {
                    amount_cents,
                    attempt,
                },
                OrderEvent::ChargeFailed { error },
            ) => Outcome::to(OrderState::Failed {
                amount_cents: *amount_cents,
                attempts: *attempt,
                last_error: error.clone(),
            })
            .emit(OrderEffect::NotifyFailure {
                reason: error.clone(),
            }),

            // Retry from Failed -> Charging if within attempt budget
            (
                OrderState::Failed {
                    amount_cents,
                    attempts,
                    ..
                },
                OrderEvent::Retry,
            ) => {
                if *attempts >= ctx.max_attempts {
                    Outcome::reject(format!(
                        "max charge attempts ({}) exceeded",
                        ctx.max_attempts
                    ))
                } else {
                    let next_attempt = *attempts + 1;
                    Outcome::to(OrderState::Charging {
                        amount_cents: *amount_cents,
                        attempt: next_attempt,
                    })
                    .emit(OrderEffect::ChargePayment {
                        amount_cents: *amount_cents,
                        attempt: next_attempt,
                    })
                }
            }
            (OrderState::Failed { .. }, OrderEvent::Cancel) => Outcome::to(OrderState::Cancelled),

            // Idempotent duplicate ChargeOk once already Paid with the same receipt
            (
                OrderState::Paid {
                    receipt_id: existing,
                    ..
                },
                OrderEvent::ChargeOk { receipt_id },
            ) if existing == receipt_id => Outcome::stay(),

            // Everything else is rejected
            (OrderState::Paid { .. }, _) => Outcome::reject("order is already paid"),
            (OrderState::Cancelled, _) => Outcome::reject("order is cancelled"),
            _ => Outcome::reject("event not allowed in current order state"),
        }
    }

    fn phase(state: &Self::State) -> Self::Phase {
        match state {
            OrderState::Draft { .. } => OrderPhase::Draft,
            OrderState::Charging { .. } => OrderPhase::Charging,
            OrderState::Paid { .. } => OrderPhase::Paid,
            OrderState::Failed { .. } => OrderPhase::Failed,
            OrderState::Cancelled => OrderPhase::Cancelled,
        }
    }

    fn is_terminal(state: &Self::State) -> bool {
        matches!(state, OrderState::Paid { .. } | OrderState::Cancelled)
    }
}

#[test]
fn happy_path_with_idempotent_duplicates() {
    let ctx = OrderCtx { max_attempts: 3 };
    let state = OrderState::Draft { amount_cents: 4200 };
    assert_eq!(OrderMachine::phase(&state), OrderPhase::Draft);
    assert!(!OrderMachine::is_terminal(&state));

    // Draft -> Charging
    let out = OrderMachine::transition(&state, &OrderEvent::Submit, &ctx);
    assert!(out.is_to());
    assert!(!out.is_stay());
    assert!(!out.is_reject());
    assert_eq!(
        out.effects(),
        &[OrderEffect::ChargePayment {
            amount_cents: 4200,
            attempt: 1,
        }]
    );
    let state = out.into_next_state(state);
    assert_eq!(OrderMachine::phase(&state), OrderPhase::Charging);

    // Duplicate Submit while Charging -> Stay with no effects
    let dup = OrderMachine::transition(&state, &OrderEvent::Submit, &ctx);
    assert!(dup.is_stay());
    assert_eq!(dup.state(), None);
    assert!(dup.effects().is_empty());
    assert_eq!(dup.rejection_reason(), None);
    let state = dup.into_next_state(state);
    assert_eq!(OrderMachine::phase(&state), OrderPhase::Charging);

    // Charging -> Paid
    let paid = OrderMachine::transition(
        &state,
        &OrderEvent::ChargeOk {
            receipt_id: "rcpt_01".into(),
        },
        &ctx,
    );
    assert!(paid.is_to());
    assert_eq!(
        paid.effects(),
        &[
            OrderEffect::SendReceipt {
                receipt_id: "rcpt_01".into(),
            },
            OrderEffect::RecordMetric { name: "order.paid" },
        ]
    );
    let state = paid.into_next_state(state);
    assert_eq!(OrderMachine::phase(&state), OrderPhase::Paid);
    assert!(OrderMachine::is_terminal(&state));

    // Duplicate ChargeOk with same receipt -> Stay
    let dup_ok = OrderMachine::transition(
        &state,
        &OrderEvent::ChargeOk {
            receipt_id: "rcpt_01".into(),
        },
        &ctx,
    );
    assert!(dup_ok.is_stay());
    assert!(dup_ok.effects().is_empty());
}

#[test]
fn charge_failure_retry_and_attempt_limit() {
    let ctx = OrderCtx { max_attempts: 2 };
    let state = OrderState::Draft { amount_cents: 1500 };

    // Attempt 1
    let state = OrderMachine::transition(&state, &OrderEvent::Submit, &ctx).into_next_state(state);
    let failed = OrderMachine::transition(
        &state,
        &OrderEvent::ChargeFailed {
            error: "card declined".into(),
        },
        &ctx,
    );
    assert!(failed.is_to());
    assert_eq!(
        failed.effects(),
        &[OrderEffect::NotifyFailure {
            reason: "card declined".into(),
        }]
    );
    let state = failed.into_next_state(state);
    assert_eq!(OrderMachine::phase(&state), OrderPhase::Failed);
    assert!(!OrderMachine::is_terminal(&state));

    // Attempt 2 via Retry
    let retry = OrderMachine::transition(&state, &OrderEvent::Retry, &ctx);
    assert!(retry.is_to());
    assert_eq!(
        retry.effects(),
        &[OrderEffect::ChargePayment {
            amount_cents: 1500,
            attempt: 2,
        }]
    );
    let state = retry.into_next_state(state);

    // Fail attempt 2
    let state = OrderMachine::transition(
        &state,
        &OrderEvent::ChargeFailed {
            error: "gateway timeout".into(),
        },
        &ctx,
    )
    .into_next_state(state);

    // Retry beyond max_attempts -> Reject (owned String reason via Cow::Owned)
    let rejected = OrderMachine::transition(&state, &OrderEvent::Retry, &ctx);
    assert!(rejected.is_reject());
    assert_eq!(
        rejected.rejection_reason(),
        Some("max charge attempts (2) exceeded")
    );
    assert!(rejected.effects().is_empty());
    let state_after = rejected.into_next_state(state.clone());
    assert_eq!(state_after, state);

    // Cancel from Failed -> Cancelled (terminal)
    let cancelled = OrderMachine::transition(&state_after, &OrderEvent::Cancel, &ctx);
    assert!(cancelled.is_to());
    let state = cancelled.into_next_state(state_after);
    assert_eq!(OrderMachine::phase(&state), OrderPhase::Cancelled);
    assert!(OrderMachine::is_terminal(&state));
}

#[test]
fn invalid_transitions_are_rejected_without_effects() {
    let ctx = OrderCtx { max_attempts: 3 };

    let empty_draft = OrderState::Draft { amount_cents: 0 };
    let out = OrderMachine::transition(&empty_draft, &OrderEvent::Submit, &ctx);
    assert!(out.is_reject());
    assert_eq!(
        out.rejection_reason(),
        Some("cannot submit an order with zero amount")
    );
    assert!(out.effects().is_empty());
    assert_eq!(out.state(), None);

    let paid = OrderState::Paid {
        amount_cents: 1000,
        receipt_id: "rcpt_99".into(),
    };
    let cancel_paid = OrderMachine::transition(&paid, &OrderEvent::Cancel, &ctx);
    assert!(cancel_paid.is_reject());
    assert_eq!(
        cancel_paid.rejection_reason(),
        Some("order is already paid")
    );
    assert!(cancel_paid.effects().is_empty());
    assert_eq!(cancel_paid.into_next_state(paid.clone()), paid);
}

#[test]
fn phases_are_hashable() {
    let phases: HashSet<OrderPhase> = [
        OrderState::Draft { amount_cents: 10 },
        OrderState::Charging {
            amount_cents: 10,
            attempt: 1,
        },
        OrderState::Paid {
            amount_cents: 10,
            receipt_id: "r1".into(),
        },
        OrderState::Failed {
            amount_cents: 10,
            attempts: 1,
            last_error: "err".into(),
        },
        OrderState::Cancelled,
    ]
    .iter()
    .map(OrderMachine::phase)
    .collect();

    assert_eq!(phases.len(), 5);
}

#[test]
fn outcome_stay_can_emit_effects() {
    let out: Outcome<u32, &str> = Outcome::stay().emit("audit").emit_all(["metric", "log"]);
    assert!(out.is_stay());
    assert_eq!(out.state(), None);
    assert_eq!(out.effects(), &["audit", "metric", "log"]);
    assert_eq!(out.into_next_state(7), 7);
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "cannot emit an effect on Outcome::Reject")]
fn reject_emit_panics_in_debug() {
    let _ = Outcome::<u32, &str>::reject("nope").emit("side_effect");
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "cannot emit effects on Outcome::Reject")]
fn reject_emit_all_panics_in_debug() {
    let _ = Outcome::<u32, &str>::reject("nope").emit_all(["a", "b"]);
}

#[cfg(not(debug_assertions))]
#[test]
fn reject_emit_is_noop_in_release() {
    let out = Outcome::<u32, &str>::reject("nope")
        .emit("side_effect")
        .emit_all(["a", "b"]);
    assert!(out.is_reject());
    assert_eq!(out.rejection_reason(), Some("nope"));
    assert!(out.effects().is_empty());
}
