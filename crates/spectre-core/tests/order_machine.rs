use std::collections::HashSet;

use spectre_core::{Machine, ProofSuite};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum OrderPhase {
    Draft,
    Charging,
    Paid,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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
    ) -> (Self::State, Vec<Self::Effect>) {
        match (state, event) {
            // Zero-amount drafts cannot be submitted
            (OrderState::Draft { amount_cents: 0 }, OrderEvent::Submit) => {
                (state.clone(), Vec::new())
            }
            // Draft -> Charging
            (OrderState::Draft { amount_cents }, OrderEvent::Submit) => (
                OrderState::Charging {
                    amount_cents: *amount_cents,
                    attempt: 1,
                },
                vec![OrderEffect::ChargePayment {
                    amount_cents: *amount_cents,
                    attempt: 1,
                }],
            ),
            (OrderState::Draft { .. }, OrderEvent::Cancel) => (OrderState::Cancelled, Vec::new()),

            // Idempotent duplicate Submit while already in-flight
            (OrderState::Charging { .. }, OrderEvent::Submit) => (state.clone(), Vec::new()),

            // Charging -> Paid
            (OrderState::Charging { amount_cents, .. }, OrderEvent::ChargeOk { receipt_id }) => (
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
            ),

            // Charging -> Failed
            (
                OrderState::Charging {
                    amount_cents,
                    attempt,
                },
                OrderEvent::ChargeFailed { error },
            ) => (
                OrderState::Failed {
                    amount_cents: *amount_cents,
                    attempts: *attempt,
                    last_error: error.clone(),
                },
                vec![OrderEffect::NotifyFailure {
                    reason: error.clone(),
                }],
            ),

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
                (
                    OrderState::Charging {
                        amount_cents: *amount_cents,
                        attempt: next_attempt,
                    },
                    vec![OrderEffect::ChargePayment {
                        amount_cents: *amount_cents,
                        attempt: next_attempt,
                    }],
                )
            }
            (OrderState::Failed { .. }, OrderEvent::Cancel) => (OrderState::Cancelled, Vec::new()),

            // Terminal states and disallowed events leave state unchanged with no effects
            _ => (state.clone(), Vec::new()),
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
    let (state, effects) = OrderMachine::transition(&state, &OrderEvent::Submit, &ctx);
    assert_eq!(OrderMachine::phase(&state), OrderPhase::Charging);
    assert_eq!(
        effects,
        vec![OrderEffect::ChargePayment {
            amount_cents: 4200,
            attempt: 1,
        }]
    );

    // Duplicate Submit while Charging -> no change, no effects
    let (next, effects) = OrderMachine::transition(&state, &OrderEvent::Submit, &ctx);
    assert_eq!(next, state);
    assert!(effects.is_empty());

    // Charging -> Paid
    let (state, effects) = OrderMachine::transition(
        &next,
        &OrderEvent::ChargeOk {
            receipt_id: "rcpt_01".into(),
        },
        &ctx,
    );
    assert_eq!(OrderMachine::phase(&state), OrderPhase::Paid);
    assert!(OrderMachine::is_terminal(&state));
    assert_eq!(
        effects,
        vec![
            OrderEffect::SendReceipt {
                receipt_id: "rcpt_01".into(),
            },
            OrderEffect::RecordMetric { name: "order.paid" },
        ]
    );

    // Duplicate ChargeOk once Paid -> no change, no effects
    let (after_dup, effects) = OrderMachine::transition(
        &state,
        &OrderEvent::ChargeOk {
            receipt_id: "rcpt_01".into(),
        },
        &ctx,
    );
    assert_eq!(after_dup, state);
    assert!(effects.is_empty());
}

#[test]
fn charge_failure_retry_and_attempt_limit() {
    let ctx = OrderCtx { max_attempts: 2 };
    let state = OrderState::Draft { amount_cents: 1500 };

    // Attempt 1
    let (state, _) = OrderMachine::transition(&state, &OrderEvent::Submit, &ctx);
    let (state, effects) = OrderMachine::transition(
        &state,
        &OrderEvent::ChargeFailed {
            error: "card declined".into(),
        },
        &ctx,
    );
    assert_eq!(OrderMachine::phase(&state), OrderPhase::Failed);
    assert!(!OrderMachine::is_terminal(&state));
    assert_eq!(
        effects,
        vec![OrderEffect::NotifyFailure {
            reason: "card declined".into(),
        }]
    );

    // Attempt 2 via Retry
    let (state, effects) = OrderMachine::transition(&state, &OrderEvent::Retry, &ctx);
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
    );

    // Retry beyond max_attempts -> unchanged, no effects
    let (state_after, effects) = OrderMachine::transition(&state, &OrderEvent::Retry, &ctx);
    assert_eq!(state_after, state);
    assert!(effects.is_empty());

    // Cancel from Failed -> Cancelled (terminal)
    let (state, effects) = OrderMachine::transition(&state_after, &OrderEvent::Cancel, &ctx);
    assert_eq!(OrderMachine::phase(&state), OrderPhase::Cancelled);
    assert!(OrderMachine::is_terminal(&state));
    assert!(effects.is_empty());
}

#[test]
fn invalid_transitions_leave_state_unchanged_without_effects() {
    let ctx = OrderCtx { max_attempts: 3 };

    let empty_draft = OrderState::Draft { amount_cents: 0 };
    let (next, effects) = OrderMachine::transition(&empty_draft, &OrderEvent::Submit, &ctx);
    assert_eq!(next, empty_draft);
    assert!(effects.is_empty());

    let paid = OrderState::Paid {
        amount_cents: 1000,
        receipt_id: "rcpt_99".into(),
    };
    let (next, effects) = OrderMachine::transition(&paid, &OrderEvent::Cancel, &ctx);
    assert_eq!(next, paid);
    assert!(effects.is_empty());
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
fn order_machine_proofs_hold_exhaustively() {
    let ctx = OrderCtx { max_attempts: 2 };
    let suite = ProofSuite::<OrderMachine>::new()
        .invariant("nonzero_amount_when_paid", |state| match state {
            OrderState::Paid {
                amount_cents: 0, ..
            } => Err("paid order has zero amount"),
            _ => Ok(()),
        })
        .post_condition("terminal_states_immutable", |old, _ev, next, effects| {
            if OrderMachine::is_terminal(old) && (next != old || !effects.is_empty()) {
                return Err("terminal state mutated or emitted effects");
            }
            Ok(())
        });

    let report = suite
        .verify_bfs(
            OrderState::Draft { amount_cents: 1500 },
            |_state| {
                vec![
                    OrderEvent::Submit,
                    OrderEvent::ChargeOk {
                        receipt_id: "r1".into(),
                    },
                    OrderEvent::ChargeFailed {
                        error: "declined".into(),
                    },
                    OrderEvent::Retry,
                    OrderEvent::Cancel,
                ]
            },
            &ctx,
            100,
        )
        .expect("order machine proofs should pass");

    assert!(report.exhaustive);
    assert!(report.states_explored > 1);
    assert!(report.transitions_checked > 0);
}
