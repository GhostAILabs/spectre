use payment_saga::{
    PaymentCtx, PaymentEffect, PaymentEvent, PaymentMachine, PaymentPhase, PaymentState,
    fuzz_events, rule_set, verify_payment_bfs, verify_payment_hybrid,
};
use spectre_core::Machine;
use spectre_verify::{BfsConfig, FuzzConfig, HybridConfig, ViolationKind, verify_hybrid};

#[test]
fn charge_duplicate_retries_and_partial_refunds() {
    let rules = rule_set();
    let state = PaymentState::new(100);

    // First submit emits exactly one Charge
    let (state, fx) = rules
        .check_step(&state, &PaymentEvent::Submit, &PaymentCtx)
        .unwrap();
    assert_eq!(state.phase(), PaymentPhase::Authorizing);
    assert_eq!(state.charges_emitted, 1);
    assert_eq!(fx, vec![PaymentEffect::Charge { cents: 100 }]);

    // Duplicate submit while Authorizing is an idempotent no-op (no double charge)
    let (state, fx) = rules
        .check_step(&state, &PaymentEvent::Submit, &PaymentCtx)
        .unwrap();
    assert_eq!(state.charges_emitted, 1);
    assert!(fx.is_empty());

    // Capture succeeds; duplicate webhook and late Submit do nothing
    let (state, _) = rules
        .check_step(&state, &PaymentEvent::ChargeSucceeded, &PaymentCtx)
        .unwrap();
    assert_eq!(state.phase(), PaymentPhase::Captured);
    assert_eq!(state.captured_cents, 100);

    let (state, fx) = rules
        .check_step(&state, &PaymentEvent::Submit, &PaymentCtx)
        .unwrap();
    assert!(fx.is_empty());
    assert_eq!(state.charges_emitted, 1);

    // Partial refund 40 -> succeeds -> over-refund 80 rejected -> remaining 60 -> Refunded
    let (state, fx) = rules
        .check_step(
            &state,
            &PaymentEvent::RequestRefund { cents: 40 },
            &PaymentCtx,
        )
        .unwrap();
    assert_eq!(state.phase(), PaymentPhase::Refunding);
    assert_eq!(fx, vec![PaymentEffect::Refund { cents: 40 }]);

    let (state, _) = rules
        .check_step(&state, &PaymentEvent::RefundSucceeded, &PaymentCtx)
        .unwrap();
    assert_eq!(state.phase(), PaymentPhase::Captured);
    assert_eq!(state.refunded_cents, 40);

    let (state, fx) = rules
        .check_step(
            &state,
            &PaymentEvent::RequestRefund { cents: 80 },
            &PaymentCtx,
        )
        .unwrap();
    assert_eq!(state.phase(), PaymentPhase::Captured);
    assert!(fx.is_empty());

    let (state, _) = rules
        .check_step(
            &state,
            &PaymentEvent::RequestRefund { cents: 60 },
            &PaymentCtx,
        )
        .unwrap();
    let (state, _) = rules
        .check_step(&state, &PaymentEvent::RefundSucceeded, &PaymentCtx)
        .unwrap();
    assert_eq!(state.phase(), PaymentPhase::Refunded);
    assert!(PaymentMachine::is_terminal(&state));
    assert_eq!(state.refunded_cents, 100);

    // Terminal state is immutable
    let (after, fx) = rules
        .check_step(&state, &PaymentEvent::Submit, &PaymentCtx)
        .unwrap();
    assert_eq!(after, state);
    assert!(fx.is_empty());
}

#[test]
fn cancelled_payment_stays_terminal() {
    let rules = rule_set();
    let state = PaymentState::new(50);
    let (state, _) = rules
        .check_step(&state, &PaymentEvent::Cancel, &PaymentCtx)
        .unwrap();
    assert_eq!(state.phase(), PaymentPhase::Cancelled);
    assert!(PaymentMachine::is_terminal(&state));

    let (after, fx) = rules
        .check_step(&state, &PaymentEvent::Submit, &PaymentCtx)
        .unwrap();
    assert_eq!(after, state);
    assert!(fx.is_empty());
}

#[test]
fn payment_saga_verified_exhaustively_with_bfs() {
    let report = verify_payment_bfs().expect("all payment-saga rules must hold under BFS");
    assert!(report.exhaustive, "BFS should exhaust bounded state space");
    assert_eq!(report.phases_covered, 6);
    assert!(report.states_explored >= 10);
    assert!(report.transitions_checked >= 100);
}

#[test]
fn payment_saga_verified_with_hybrid() {
    let report =
        verify_payment_hybrid(0xCAFE_BABE).expect("all payment-saga rules must hold under hybrid");
    assert!(!report.exhaustive);
    assert_eq!(report.phases_covered, 6);
    assert!(report.transitions_checked > 500);
}

#[test]
fn catches_violated_rule_and_shrinks_counterexample() {
    let init = PaymentState::new(100);
    // Deliberately forbid reaching Refunded so the verifier finds & shrinks a counterexample.
    let broken_rules = rule_set().invariant("forbid_refunded_bug", |s| {
        if s.phase() == PaymentPhase::Refunded {
            return Err("unexpectedly reached Refunded");
        }
        Ok(())
    });

    let cfg = HybridConfig {
        bfs: BfsConfig::new(5),
        fuzz: FuzzConfig {
            seed: 42,
            iterations: 2_000,
            max_steps: 24,
        },
    };

    let violation = verify_hybrid(&broken_rules, init, fuzz_events, &PaymentCtx, cfg)
        .expect_err("broken invariant must be caught");

    assert_eq!(violation.kind, ViolationKind::Invariant);
    assert_eq!(violation.rule, "forbid_refunded_bug");
    assert!(
        broken_rules
            .check_trace(&init, &violation.trace, &PaymentCtx)
            .is_err(),
        "shrunk trace must still reproduce the violation"
    );
    // Shortest path to Refunded is 4 steps: Submit -> ChargeSucceeded -> RequestRefund(100) -> RefundSucceeded
    assert_eq!(violation.trace.len(), 4);
}
