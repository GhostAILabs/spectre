//! Payment and refund saga state machine.
//!
//! Models payment submission, authorization, capture, partial/full refunds, and cancellation,
//! and proves no double-charge, no over-refund, exact full refund, and terminal immutability.

use spectre::verify::{RuleSet, VerifyConfig, VerifyReport, Violation, ensure, verify};
use spectre::{Actor, HasPhase, Machine, Phase};

// ---------------------------------------------------------------------------
// State, Event, Effect, Context
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Phase)]
#[phase(name = PaymentPhase)]
enum PaymentStatus {
    Draft,
    Authorizing,
    Captured,
    Refunding {
        pending_cents: u64,
    },
    #[terminal]
    Refunded,
    #[terminal]
    Cancelled,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
struct PaymentCtx;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PaymentState {
    status: PaymentStatus,
    amount_cents: u64,
    captured_cents: u64,
    refunded_cents: u64,
    charges_emitted: u8,
}

impl PaymentState {
    const fn new(amount_cents: u64) -> Self {
        Self {
            status: PaymentStatus::Draft,
            amount_cents,
            captured_cents: 0,
            refunded_cents: 0,
            charges_emitted: 0,
        }
    }

    fn phase(&self) -> PaymentPhase {
        self.status.phase()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PaymentEvent {
    Submit,
    ChargeSucceeded,
    ChargeFailed,
    RequestRefund { cents: u64 },
    RefundSucceeded,
    RefundFailed,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PaymentEffect {
    Charge { cents: u64 },
    Refund { cents: u64 },
}

// ---------------------------------------------------------------------------
// Machine
// ---------------------------------------------------------------------------

struct PaymentMachine;

impl PaymentMachine {
    fn on_draft(
        state: &PaymentState,
        event: &PaymentEvent,
        _ctx: &PaymentCtx,
    ) -> (PaymentState, Vec<PaymentEffect>) {
        let mut next = *state;
        let mut fx = Vec::new();
        match *event {
            PaymentEvent::Submit if state.amount_cents > 0 => {
                next.status = PaymentStatus::Authorizing;
                next.charges_emitted = next.charges_emitted.saturating_add(1);
                fx.push(PaymentEffect::Charge {
                    cents: state.amount_cents,
                });
            }
            PaymentEvent::Cancel => next.status = PaymentStatus::Cancelled,
            _ => {}
        }
        (next, fx)
    }

    fn on_authorizing(
        state: &PaymentState,
        event: &PaymentEvent,
        _ctx: &PaymentCtx,
    ) -> (PaymentState, Vec<PaymentEffect>) {
        let mut next = *state;
        match *event {
            PaymentEvent::ChargeSucceeded => {
                next.status = PaymentStatus::Captured;
                next.captured_cents = state.amount_cents;
            }
            PaymentEvent::ChargeFailed | PaymentEvent::Cancel => {
                next.status = PaymentStatus::Cancelled;
            }
            _ => {}
        }
        (next, Vec::new())
    }

    fn on_captured(
        state: &PaymentState,
        event: &PaymentEvent,
        _ctx: &PaymentCtx,
    ) -> (PaymentState, Vec<PaymentEffect>) {
        let mut next = *state;
        let mut fx = Vec::new();
        if let PaymentEvent::RequestRefund { cents } = *event
            && cents > 0
            && cents <= state.captured_cents - state.refunded_cents
        {
            next.status = PaymentStatus::Refunding {
                pending_cents: cents,
            };
            fx.push(PaymentEffect::Refund { cents });
        }
        (next, fx)
    }

    fn on_refunding(
        state: &PaymentState,
        event: &PaymentEvent,
        _ctx: &PaymentCtx,
    ) -> (PaymentState, Vec<PaymentEffect>) {
        let mut next = *state;
        match (state.status, *event) {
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
        (next, Vec::new())
    }
}

impl Machine for PaymentMachine {
    type State = PaymentState;
    type Event = PaymentEvent;
    type Effect = PaymentEffect;
    type Ctx = PaymentCtx;
    type Phase = PaymentPhase;

    fn transition(
        state: &PaymentState,
        event: &PaymentEvent,
        ctx: &PaymentCtx,
    ) -> (PaymentState, Vec<PaymentEffect>) {
        spectre::phase_transitions!(Self::phase(state), state, event, ctx; {
            PaymentPhase::Draft       => Self::on_draft,
            PaymentPhase::Authorizing => Self::on_authorizing,
            PaymentPhase::Captured    => Self::on_captured,
            PaymentPhase::Refunding   => Self::on_refunding,
            terminal: PaymentPhase::Refunded | PaymentPhase::Cancelled,
        })
    }

    fn phase(state: &PaymentState) -> PaymentPhase {
        state.status.phase()
    }

    fn is_terminal(state: &PaymentState) -> bool {
        state.status.is_terminal()
    }
}

// ---------------------------------------------------------------------------
// Proofs & Event Generators
// ---------------------------------------------------------------------------

const ALL_PHASES: [PaymentPhase; 6] = [
    PaymentPhase::Draft,
    PaymentPhase::Authorizing,
    PaymentPhase::Captured,
    PaymentPhase::Refunding,
    PaymentPhase::Refunded,
    PaymentPhase::Cancelled,
];

fn rule_set() -> RuleSet<PaymentMachine> {
    RuleSet::<PaymentMachine>::new()
        .invariant("charges_at_most_once", |s| {
            ensure(s.charges_emitted <= 1, "more than one charge emitted")
        })
        .invariant("refund_never_exceeds_captured", |s| {
            let pending = match s.status {
                PaymentStatus::Refunding { pending_cents } => pending_cents,
                _ => 0,
            };
            ensure(
                s.refunded_cents.saturating_add(pending) <= s.captured_cents,
                "refunded or pending refund exceeds captured amount",
            )
        })
        .in_phase(PaymentPhase::Refunded, "refunded_is_exact", |s| {
            ensure(
                s.refunded_cents == s.captured_cents,
                "Refunded phase reached without exact full refund",
            )
        })
        .on_enter(
            PaymentPhase::Authorizing,
            "charge_emitted_once_on_authorize",
            |old, _ev, next, fx| {
                ensure(
                    old.charges_emitted == 0 && next.charges_emitted == 1,
                    "expected exactly one charge when entering Authorizing",
                )?;
                ensure(
                    fx == [PaymentEffect::Charge {
                        cents: old.amount_cents,
                    }],
                    "entering Authorizing must emit exact Charge effect",
                )
            },
        )
        .on_transition(
            PaymentPhase::Captured,
            PaymentPhase::Refunding,
            "refund_effect_matches_pending",
            |_old, _ev, next, fx| {
                let PaymentStatus::Refunding { pending_cents } = next.status else {
                    return Err("expected Refunding status");
                };
                ensure(
                    fx == [PaymentEffect::Refund {
                        cents: pending_cents,
                    }],
                    "Captured -> Refunding must emit matching Refund effect",
                )
            },
        )
        .post("no_double_charge", |old, _ev, next, fx| {
            ensure(next.charges_emitted <= 1, "charges_emitted exceeded 1")?;
            let charged = fx.iter().any(|e| matches!(e, PaymentEffect::Charge { .. }));
            ensure(
                !charged || (old.phase() == PaymentPhase::Draft && old.charges_emitted == 0),
                "Charge effect emitted after payment already authorized or captured",
            )
        })
        .terminal_immutable()
        .can_always_reach_terminal()
        .require_phases(&ALL_PHASES)
}

fn events_for(refunds: &[u64]) -> Vec<PaymentEvent> {
    use PaymentEvent::*;
    let mut evs = vec![
        Submit,
        ChargeSucceeded,
        ChargeFailed,
        RefundSucceeded,
        RefundFailed,
        Cancel,
    ];
    evs.extend(refunds.iter().map(|&cents| RequestRefund { cents }));
    evs
}

fn bfs_events(_state: &PaymentState) -> Vec<PaymentEvent> {
    events_for(&[0, 20, 40, 60, 100, 150])
}

fn fuzz_events(_state: &PaymentState) -> Vec<PaymentEvent> {
    events_for(&[0, 1, 15, 25, 40, 50, 60, 100, 200])
}

#[allow(clippy::result_large_err)]
fn verify_payment_bfs() -> Result<VerifyReport<PaymentMachine>, Violation<PaymentMachine>> {
    verify(
        &PaymentState::new(100),
        &PaymentCtx,
        &rule_set(),
        bfs_events,
        VerifyConfig::exhaustive(10_000),
    )
}

#[allow(clippy::result_large_err)]
fn verify_payment_fuzz(
    seed: u64,
) -> Result<VerifyReport<PaymentMachine>, Violation<PaymentMachine>> {
    let cfg = VerifyConfig::fuzz(500, 24, seed);
    verify(
        &PaymentState::new(100),
        &PaymentCtx,
        &rule_set(),
        fuzz_events,
        cfg,
    )
}

// ---------------------------------------------------------------------------
// Demo Binary
// ---------------------------------------------------------------------------

fn print_report(label: &str, res: Result<VerifyReport<PaymentMachine>, Violation<PaymentMachine>>) {
    let r = res.unwrap_or_else(|v| {
        eprintln!("FAIL ({label}):\n{}", v.format_pretty());
        std::process::exit(1);
    });
    println!("=== {label} ===\n{}", r.format_pretty());
}

fn main() {
    println!("=== Payment & Refund Saga Demo ===");
    let mut actor = Actor::<PaymentMachine>::standalone(PaymentState::new(100), PaymentCtx);
    for event in [
        PaymentEvent::Submit,
        PaymentEvent::Submit,
        PaymentEvent::RequestRefund { cents: 40 },
        PaymentEvent::RequestRefund { cents: 80 },
        PaymentEvent::RequestRefund { cents: 60 },
    ] {
        actor.drive(event, |effect| {
            println!("  effect {effect:?}");
            match effect {
                PaymentEffect::Charge { .. } => Some(PaymentEvent::ChargeSucceeded),
                PaymentEffect::Refund { .. } => Some(PaymentEvent::RefundSucceeded),
            }
        });
        let s = actor.state();
        println!(
            "  after {event:?} -> {:?} (captured={}, refunded={}, charges={})",
            actor.phase(),
            s.captured_cents,
            s.refunded_cents,
            s.charges_emitted
        );
    }
    println!();
    print_report("Exhaustive BFS Verification", verify_payment_bfs());
    print_report("Fuzz Verification", verify_payment_fuzz(0x5EED_1001));
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use spectre::verify::ViolationKind;

    #[test]
    fn charge_duplicate_retries_and_partial_refunds() {
        let rules = rule_set();
        let s = PaymentState::new(100);

        // First submit emits exactly one Charge; duplicate submit is an idempotent no-op
        let (s, fx) = rules
            .check_step(&s, &PaymentEvent::Submit, &PaymentCtx)
            .unwrap();
        assert_eq!(s.phase(), PaymentPhase::Authorizing);
        assert_eq!(s.charges_emitted, 1);
        assert_eq!(fx, vec![PaymentEffect::Charge { cents: 100 }]);
        let (s, fx) = rules
            .check_step(&s, &PaymentEvent::Submit, &PaymentCtx)
            .unwrap();
        assert_eq!(s.charges_emitted, 1);
        assert!(fx.is_empty());

        // Capture succeeds; late Submit does nothing
        let (s, _) = rules
            .check_step(&s, &PaymentEvent::ChargeSucceeded, &PaymentCtx)
            .unwrap();
        assert_eq!(s.phase(), PaymentPhase::Captured);
        assert_eq!(s.captured_cents, 100);
        let (s, fx) = rules
            .check_step(&s, &PaymentEvent::Submit, &PaymentCtx)
            .unwrap();
        assert!(fx.is_empty());

        // Partial refund 40 -> succeeds -> over-refund 80 rejected -> remaining 60 -> Refunded
        let (s, fx) = rules
            .check_step(&s, &PaymentEvent::RequestRefund { cents: 40 }, &PaymentCtx)
            .unwrap();
        assert_eq!(s.phase(), PaymentPhase::Refunding);
        assert_eq!(fx, vec![PaymentEffect::Refund { cents: 40 }]);
        let (s, _) = rules
            .check_step(&s, &PaymentEvent::RefundSucceeded, &PaymentCtx)
            .unwrap();
        assert_eq!(s.phase(), PaymentPhase::Captured);
        assert_eq!(s.refunded_cents, 40);

        let (s, fx) = rules
            .check_step(&s, &PaymentEvent::RequestRefund { cents: 80 }, &PaymentCtx)
            .unwrap();
        assert_eq!(s.phase(), PaymentPhase::Captured);
        assert!(fx.is_empty());

        let (s, _) = rules
            .check_step(&s, &PaymentEvent::RequestRefund { cents: 60 }, &PaymentCtx)
            .unwrap();
        let (s, _) = rules
            .check_step(&s, &PaymentEvent::RefundSucceeded, &PaymentCtx)
            .unwrap();
        assert_eq!(s.phase(), PaymentPhase::Refunded);
        assert!(PaymentMachine::is_terminal(&s));
        assert_eq!(s.refunded_cents, 100);

        // Terminal state is immutable
        let (after, fx) = rules
            .check_step(&s, &PaymentEvent::Submit, &PaymentCtx)
            .unwrap();
        assert_eq!(after, s);
        assert!(fx.is_empty());
    }

    #[test]
    fn cancelled_payment_stays_terminal() {
        let rules = rule_set();
        let s = PaymentState::new(50);
        let (s, _) = rules
            .check_step(&s, &PaymentEvent::Cancel, &PaymentCtx)
            .unwrap();
        assert_eq!(s.phase(), PaymentPhase::Cancelled);
        assert!(PaymentMachine::is_terminal(&s));

        let (after, fx) = rules
            .check_step(&s, &PaymentEvent::Submit, &PaymentCtx)
            .unwrap();
        assert_eq!(after, s);
        assert!(fx.is_empty());
    }

    #[test]
    fn payment_saga_verified_exhaustively_with_bfs() {
        let report = verify_payment_bfs().expect("all payment-saga rules must hold under BFS");
        assert!(report.exhaustive, "BFS should exhaust bounded state space");
        assert_eq!(report.phases_covered, 6);
        assert!(
            report.lints.is_empty(),
            "unexpected lints: {:?}",
            report.lints
        );
        assert!(report.states_explored >= 10);
        assert!(report.transitions_checked >= 100);
    }

    #[test]
    fn payment_saga_verified_with_fuzz() {
        let report =
            verify_payment_fuzz(0xCAFE_BABE).expect("all payment-saga rules must hold under fuzz");
        assert!(!report.exhaustive);
        assert_eq!(report.phases_covered, 6);
        assert!(report.transitions_checked > 500);
    }

    #[test]
    fn catches_violated_rule_and_shrinks_counterexample() {
        let init = PaymentState::new(100);
        let broken_rules = rule_set().invariant("forbid_refunded_bug", |s| {
            ensure(
                s.phase() != PaymentPhase::Refunded,
                "unexpectedly reached Refunded",
            )
        });
        let cfg = VerifyConfig::fuzz(2_000, 24, 42);
        let violation = verify(&init, &PaymentCtx, &broken_rules, fuzz_events, cfg)
            .expect_err("broken invariant must be caught");
        assert_eq!(violation.kind, ViolationKind::Invariant);
        assert_eq!(violation.rule, "forbid_refunded_bug");
        assert!(
            broken_rules
                .check_trace(&init, &violation.trace, &PaymentCtx)
                .is_err()
        );
        // Shortest path: Submit -> ChargeSucceeded -> RequestRefund(100) -> RefundSucceeded
        assert_eq!(violation.trace.len(), 4);
    }
}
