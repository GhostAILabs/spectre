#![cfg(feature = "derive")]

use std::collections::HashSet;

use spectre::{HasPhase, Machine, Phase};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Phase)]
#[phase(name = OrderPhase)]
enum OrderState {
    Draft {
        amount_cents: u64,
    },
    Charging {
        amount_cents: u64,
        attempt: u32,
    },
    #[terminal]
    Paid {
        amount_cents: u64,
        receipt_id: String,
    },
    Failed {
        amount_cents: u64,
        attempts: u32,
        last_error: String,
    },
    #[terminal]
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

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        match (state, event) {
            // Zero-amount drafts cannot be submitted
            (OrderState::Draft { amount_cents: 0 }, OrderEvent::Submit) => None,
            // Draft -> Charging
            (OrderState::Draft { amount_cents }, OrderEvent::Submit) => Some((
                OrderState::Charging {
                    amount_cents: *amount_cents,
                    attempt: 1,
                },
                vec![OrderEffect::ChargePayment {
                    amount_cents: *amount_cents,
                    attempt: 1,
                }],
            )),
            (OrderState::Draft { .. }, OrderEvent::Cancel) => {
                Some((OrderState::Cancelled, Vec::new()))
            }

            // Idempotent duplicate Submit while already in-flight
            (OrderState::Charging { .. }, OrderEvent::Submit) => None,

            // Charging -> Paid
            (OrderState::Charging { amount_cents, .. }, OrderEvent::ChargeOk { receipt_id }) => {
                Some((
                    OrderState::Paid {
                        amount_cents: *amount_cents,
                        receipt_id: receipt_id.clone(),
                    },
                    vec![
                        OrderEffect::SendReceipt {
                            receipt_id: receipt_id.clone(),
                        },
                        OrderEffect::RecordMetric { name: "order.paid" },
                    ],
                ))
            }

            // Charging -> Failed
            (
                OrderState::Charging {
                    amount_cents,
                    attempt,
                },
                OrderEvent::ChargeFailed { error },
            ) => Some((
                OrderState::Failed {
                    amount_cents: *amount_cents,
                    attempts: *attempt,
                    last_error: error.clone(),
                },
                vec![OrderEffect::NotifyFailure {
                    reason: error.clone(),
                }],
            )),

            // Retry from Failed -> Charging if within attempt budget
            (
                OrderState::Failed {
                    amount_cents,
                    attempts,
                    ..
                },
                OrderEvent::Retry,
            ) if *attempts < ctx.max_attempts => {
                let next_attempt = *attempts + 1;
                Some((
                    OrderState::Charging {
                        amount_cents: *amount_cents,
                        attempt: next_attempt,
                    },
                    vec![OrderEffect::ChargePayment {
                        amount_cents: *amount_cents,
                        attempt: next_attempt,
                    }],
                ))
            }
            (OrderState::Failed { .. }, OrderEvent::Cancel) => {
                Some((OrderState::Cancelled, Vec::new()))
            }

            // Terminal states and disallowed events leave state unchanged with no effects
            _ => None,
        }
    }
}

#[test]
fn happy_path_with_idempotent_duplicates() {
    let ctx = OrderCtx { max_attempts: 3 };
    let state = OrderState::Draft { amount_cents: 4200 };
    assert_eq!(state.phase(), OrderPhase::Draft);
    assert!(!state.is_terminal());

    // Draft -> Charging
    let (state, effects) =
        OrderMachine::transition(&state, &OrderEvent::Submit, &ctx).expect("submit");
    assert_eq!(state.phase(), OrderPhase::Charging);
    assert_eq!(
        effects,
        vec![OrderEffect::ChargePayment {
            amount_cents: 4200,
            attempt: 1,
        }]
    );

    // Duplicate Submit while Charging -> rejected (None)
    assert!(OrderMachine::transition(&state, &OrderEvent::Submit, &ctx).is_none());

    // Charging -> Paid
    let (state, effects) = OrderMachine::transition(
        &state,
        &OrderEvent::ChargeOk {
            receipt_id: "rcpt_01".into(),
        },
        &ctx,
    )
    .expect("charge ok");
    assert_eq!(state.phase(), OrderPhase::Paid);
    assert!(state.is_terminal());
    assert_eq!(
        effects,
        vec![
            OrderEffect::SendReceipt {
                receipt_id: "rcpt_01".into(),
            },
            OrderEffect::RecordMetric { name: "order.paid" },
        ]
    );

    // Duplicate ChargeOk once Paid -> rejected (None)
    assert!(
        OrderMachine::transition(
            &state,
            &OrderEvent::ChargeOk {
                receipt_id: "rcpt_01".into(),
            },
            &ctx,
        )
        .is_none()
    );
}

#[test]
fn charge_failure_retry_and_attempt_limit() {
    let ctx = OrderCtx { max_attempts: 2 };
    let state = OrderState::Draft { amount_cents: 1500 };

    // Attempt 1
    let (state, _) = OrderMachine::transition(&state, &OrderEvent::Submit, &ctx).expect("submit");
    let (state, effects) = OrderMachine::transition(
        &state,
        &OrderEvent::ChargeFailed {
            error: "card declined".into(),
        },
        &ctx,
    )
    .expect("charge failed");
    assert_eq!(state.phase(), OrderPhase::Failed);
    assert!(!state.is_terminal());
    assert_eq!(
        effects,
        vec![OrderEffect::NotifyFailure {
            reason: "card declined".into(),
        }]
    );

    // Attempt 2 via Retry
    let (state, effects) =
        OrderMachine::transition(&state, &OrderEvent::Retry, &ctx).expect("retry");
    assert_eq!(
        effects,
        vec![OrderEffect::ChargePayment {
            amount_cents: 1500,
            attempt: 2,
        }]
    );

    // Fail attempt 2
    let (state, _) = OrderMachine::transition(
        &state,
        &OrderEvent::ChargeFailed {
            error: "gateway timeout".into(),
        },
        &ctx,
    )
    .expect("charge failed 2");

    // Retry beyond max_attempts -> rejected (None)
    assert!(OrderMachine::transition(&state, &OrderEvent::Retry, &ctx).is_none());

    // Cancel from Failed -> Cancelled (terminal)
    let (state, effects) =
        OrderMachine::transition(&state, &OrderEvent::Cancel, &ctx).expect("cancel");
    assert_eq!(state.phase(), OrderPhase::Cancelled);
    assert!(state.is_terminal());
    assert!(effects.is_empty());
}

#[test]
fn invalid_transitions_leave_state_unchanged_without_effects() {
    let ctx = OrderCtx { max_attempts: 3 };

    let empty_draft = OrderState::Draft { amount_cents: 0 };
    assert!(OrderMachine::transition(&empty_draft, &OrderEvent::Submit, &ctx).is_none());

    let paid = OrderState::Paid {
        amount_cents: 1000,
        receipt_id: "rcpt_99".into(),
    };
    assert!(OrderMachine::transition(&paid, &OrderEvent::Cancel, &ctx).is_none());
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
    .map(HasPhase::phase)
    .collect();

    assert_eq!(phases.len(), 5);
}
