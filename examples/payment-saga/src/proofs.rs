use spectre_core::Machine;
use spectre_verify::{
    BfsConfig, FuzzConfig, HybridConfig, RuleSet, VerifyReport, Violation, ensure, verify_bfs,
    verify_hybrid,
};

use crate::machine::PaymentMachine;
use crate::types::{
    PaymentCtx, PaymentEffect, PaymentEvent, PaymentPhase, PaymentState, PaymentStatus,
};

/// Build the full [`RuleSet`] for [`PaymentMachine`].
#[must_use]
pub fn rule_set() -> RuleSet<PaymentMachine> {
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
        .invariant("refunded_is_exact", |s| {
            ensure(
                s.phase() != PaymentPhase::Refunded || s.refunded_cents == s.captured_cents,
                "Refunded phase reached without exact full refund",
            )
        })
        .post("no_double_charge", |old, _ev, next, fx| {
            ensure(next.charges_emitted <= 1, "charges_emitted exceeded 1")?;
            let charged = fx.iter().any(|e| matches!(e, PaymentEffect::Charge { .. }));
            ensure(
                !charged || (old.phase() == PaymentPhase::Draft && old.charges_emitted == 0),
                "Charge effect emitted after payment already authorized or captured",
            )
        })
        .post("terminal_immutable", |old, _ev, next, fx| {
            ensure(
                !PaymentMachine::is_terminal(old) || (next == old && fx.is_empty()),
                "terminal payment mutated or emitted effects",
            )
        })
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

/// Bounded event generator for exhaustive BFS verification.
#[must_use]
pub fn bfs_events(_state: &PaymentState) -> Vec<PaymentEvent> {
    events_for(&[0, 40, 60, 100, 150])
}

/// Richer event generator for seeded coverage-guided fuzzing and hybrid runs.
#[must_use]
pub fn fuzz_events(_state: &PaymentState) -> Vec<PaymentEvent> {
    events_for(&[0, 1, 15, 25, 40, 50, 60, 100, 200])
}

/// Run exhaustive bounded BFS verification over [`PaymentMachine`].
pub fn verify_payment_bfs() -> Result<VerifyReport, Violation<PaymentMachine>> {
    verify_bfs(
        &rule_set(),
        PaymentState::new(100),
        bfs_events,
        &PaymentCtx,
        BfsConfig::new(10_000),
    )
}

/// Run hybrid verification (bounded BFS + seeded coverage-guided fuzzing) over [`PaymentMachine`].
pub fn verify_payment_hybrid(seed: u64) -> Result<VerifyReport, Violation<PaymentMachine>> {
    let cfg = HybridConfig {
        bfs: BfsConfig::new(8),
        fuzz: FuzzConfig {
            seed,
            iterations: 500,
            max_steps: 24,
        },
    };
    verify_hybrid(
        &rule_set(),
        PaymentState::new(100),
        fuzz_events,
        &PaymentCtx,
        cfg,
    )
}
