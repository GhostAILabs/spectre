use distributed_lock::{
    LockCtx, LockEffect, LockEvent, LockPhase, LockState, fuzz_events, rule_set, verify_lock_bfs,
    verify_lock_hybrid,
};
use spectre_verify::{BfsConfig, FuzzConfig, HybridConfig, ViolationKind, verify_hybrid};

#[test]
fn mutual_exclusion_renewal_and_stale_write_rejection() {
    let ctx = LockCtx { lease_ttl: 2 };
    let rules = rule_set();
    let state = LockState::new();

    // Worker 1 acquires token 1 (expires at t=2)
    let (state, _) = rules
        .check_step(&state, &LockEvent::Acquire { owner: 1 }, &ctx)
        .unwrap();
    assert_eq!(state.phase(), LockPhase::Held);
    assert_eq!(state.active_owner(), Some((1, 1)));

    // Worker 2 cannot steal active lease
    let (state, _) = rules
        .check_step(&state, &LockEvent::Acquire { owner: 2 }, &ctx)
        .unwrap();
    assert_eq!(state.active_owner(), Some((1, 1)));
    assert_eq!(state.last_token, 1);

    // Worker 1 writes with valid token 1
    let (state, fx) = rules
        .check_step(&state, &LockEvent::Write { owner: 1, token: 1 }, &ctx)
        .unwrap();
    assert_eq!(fx, vec![LockEffect::ApplyWrite { owner: 1, token: 1 }]);

    // Advance 1 tick and renew -> expires at t=3
    let (state, _) = rules.check_step(&state, &LockEvent::Tick, &ctx).unwrap();
    let (state, _) = rules
        .check_step(&state, &LockEvent::Renew { owner: 1, token: 1 }, &ctx)
        .unwrap();
    assert_eq!(state.active_owner(), Some((1, 1)));

    // Advance 2 ticks -> t=3, lease expired; stale worker 1 write must be rejected
    let (state, _) = rules.check_step(&state, &LockEvent::Tick, &ctx).unwrap();
    let (state, _) = rules.check_step(&state, &LockEvent::Tick, &ctx).unwrap();
    assert_eq!(state.active_owner(), None);
    let (state, fx) = rules
        .check_step(&state, &LockEvent::Write { owner: 1, token: 1 }, &ctx)
        .unwrap();
    assert!(fx.is_empty());

    // Worker 2 acquires after expiry -> strictly higher token 2
    let (state, _) = rules
        .check_step(&state, &LockEvent::Acquire { owner: 2 }, &ctx)
        .unwrap();
    assert_eq!(state.active_owner(), Some((2, 2)));
    assert_eq!(state.last_token, 2);

    // Stale worker 1 cannot write or release worker 2's lease
    let (state, fx) = rules
        .check_step(&state, &LockEvent::Write { owner: 1, token: 1 }, &ctx)
        .unwrap();
    assert!(fx.is_empty());
    let (state, _) = rules
        .check_step(&state, &LockEvent::Release { owner: 1, token: 1 }, &ctx)
        .unwrap();
    assert_eq!(state.active_owner(), Some((2, 2)));

    // Worker 2 writes and releases cleanly
    let (state, fx) = rules
        .check_step(&state, &LockEvent::Write { owner: 2, token: 2 }, &ctx)
        .unwrap();
    assert_eq!(fx, vec![LockEffect::ApplyWrite { owner: 2, token: 2 }]);
    let (state, _) = rules
        .check_step(&state, &LockEvent::Release { owner: 2, token: 2 }, &ctx)
        .unwrap();
    assert_eq!(state.phase(), LockPhase::Unlocked);
}

#[test]
fn distributed_lock_verified_exhaustively_with_bfs() {
    let report = verify_lock_bfs().expect("all distributed-lock rules must hold under BFS");
    assert!(report.exhaustive, "BFS should exhaust bounded state space");
    assert_eq!(report.phases_covered, 2);
    assert!(report.states_explored >= 20);
    assert!(report.transitions_checked >= 200);
}

#[test]
fn distributed_lock_verified_with_hybrid() {
    let report =
        verify_lock_hybrid(0xDEAD_BEEF).expect("all distributed-lock rules must hold under hybrid");
    assert!(!report.exhaustive);
    assert_eq!(report.phases_covered, 2);
    assert!(report.transitions_checked > 500);
}

#[test]
fn catches_violated_rule_and_shrinks_counterexample() {
    let ctx = LockCtx { lease_ttl: 2 };
    let init = LockState::new();

    // Deliberately forbid ApplyWrite so the verifier finds & shrinks a minimal counterexample.
    let broken_rules = rule_set().post("forbid_writes_bug", |_old, _ev, _next, fx| {
        if fx
            .iter()
            .any(|e| matches!(e, LockEffect::ApplyWrite { .. }))
        {
            return Err("ApplyWrite unexpectedly emitted");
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

    let violation = verify_hybrid(&broken_rules, init, fuzz_events, &ctx, cfg)
        .expect_err("broken post-condition must be caught");

    assert_eq!(violation.kind, ViolationKind::PostCondition);
    assert_eq!(violation.rule, "forbid_writes_bug");
    assert!(
        broken_rules
            .check_trace(&init, &violation.trace, &ctx)
            .is_err(),
        "shrunk trace must still reproduce the violation"
    );
    // Minimal trace: Acquire { owner } -> Write { owner, token: 1 }
    assert_eq!(violation.trace.len(), 2);
}
