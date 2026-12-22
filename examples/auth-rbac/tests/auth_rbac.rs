use auth_rbac::{
    AuthCtx, AuthEffect, AuthEvent, AuthMachine, AuthPhase, AuthState, Role, fuzz_events, rule_set,
    verify_auth_bfs, verify_auth_fuzz, verify_auth_hybrid,
};
use spectre_core::Machine;
use spectre_verify::{BfsConfig, FuzzConfig, HybridConfig, ViolationKind, verify_hybrid};

#[test]
fn normal_member_and_admin_flows() {
    let ctx = AuthCtx {
        max_failed_attempts: 3,
        admin_allowlist: vec!["alice".into()],
    };
    let rules = rule_set();

    // Member login and logout
    let state = AuthState::new(&ctx);
    let (state, _) = rules
        .check_step(&state, &AuthEvent::Login { user: "bob".into() }, &ctx)
        .unwrap();
    assert_eq!(state.phase(), AuthPhase::Authenticated);
    assert_eq!(state.role, Role::Member);

    let (state, _) = rules.check_step(&state, &AuthEvent::Logout, &ctx).unwrap();
    assert_eq!(state.phase(), AuthPhase::Anonymous);
    assert_eq!(state.role, Role::Guest);

    // Authorized admin login -> MFA -> AdminSession -> ExecuteAdminAction
    let (state, _) = rules
        .check_step(
            &state,
            &AuthEvent::Login {
                user: "alice".into(),
            },
            &ctx,
        )
        .unwrap();
    let (state, _) = rules
        .check_step(&state, &AuthEvent::VerifyMfa, &ctx)
        .unwrap();
    let (state, _) = rules
        .check_step(&state, &AuthEvent::RequestAdmin, &ctx)
        .unwrap();
    assert_eq!(state.phase(), AuthPhase::AdminSession);
    assert_eq!(state.role, Role::Admin);

    let (state, fx) = rules
        .check_step(
            &state,
            &AuthEvent::RunAdminAction {
                action: "rotate-keys".into(),
            },
            &ctx,
        )
        .unwrap();
    assert_eq!(state.phase(), AuthPhase::AdminSession);
    assert!(fx.iter().any(|e| matches!(
        e,
        AuthEffect::ExecuteAdminAction { user, action }
            if user == "alice" && action == "rotate-keys"
    )));
}

#[test]
fn rejects_escalation_and_locks_after_max_failures() {
    let ctx = AuthCtx {
        max_failed_attempts: 2,
        admin_allowlist: vec!["alice".into()],
    };
    let rules = rule_set();

    // Non-allowlisted user cannot escalate even with MFA
    let state = AuthState::new(&ctx);
    let (state, _) = rules
        .check_step(&state, &AuthEvent::Login { user: "bob".into() }, &ctx)
        .unwrap();
    let (state, _) = rules
        .check_step(&state, &AuthEvent::VerifyMfa, &ctx)
        .unwrap();
    let (state, _) = rules
        .check_step(&state, &AuthEvent::RequestAdmin, &ctx)
        .unwrap();
    assert_eq!(state.phase(), AuthPhase::Authenticated);
    assert_eq!(state.role, Role::Member);

    let (state, fx) = rules
        .check_step(
            &state,
            &AuthEvent::RunAdminAction {
                action: "drop-db".into(),
            },
            &ctx,
        )
        .unwrap();
    assert_eq!(state.phase(), AuthPhase::Authenticated);
    assert!(
        !fx.iter()
            .any(|e| matches!(e, AuthEffect::ExecuteAdminAction { .. }))
    );

    // Allowlisted user cannot escalate without MFA
    let state = AuthState::new(&ctx);
    let (state, _) = rules
        .check_step(
            &state,
            &AuthEvent::Login {
                user: "alice".into(),
            },
            &ctx,
        )
        .unwrap();
    let (state, _) = rules
        .check_step(&state, &AuthEvent::RequestAdmin, &ctx)
        .unwrap();
    assert_eq!(state.phase(), AuthPhase::Authenticated);
    assert_eq!(state.role, Role::Member);

    // Repeated failures lock the session permanently
    let (state, _) = rules
        .check_step(&state, &AuthEvent::FailedAuth, &ctx)
        .unwrap();
    let (state, _) = rules
        .check_step(&state, &AuthEvent::FailedAuth, &ctx)
        .unwrap();
    assert_eq!(state.phase(), AuthPhase::Locked);
    assert!(AuthMachine::is_terminal(&state));

    let (after_login, fx) = rules
        .check_step(
            &state,
            &AuthEvent::Login {
                user: "alice".into(),
            },
            &ctx,
        )
        .unwrap();
    assert_eq!(after_login, state);
    assert!(fx.is_empty());
}

#[test]
fn auth_rbac_verified_exhaustively_with_bfs() {
    let report = verify_auth_bfs().expect("all auth-rbac rules must hold under BFS");
    assert!(report.exhaustive, "BFS should exhaust bounded state space");
    assert_eq!(report.phases_covered, 5);
    assert!(report.states_explored >= 15);
    assert!(report.transitions_checked >= 100);
}

#[test]
fn auth_rbac_verified_with_seeded_fuzz_and_hybrid() {
    let fuzz_report =
        verify_auth_fuzz(0x1234_5678).expect("all auth-rbac rules must hold under fuzzing");
    assert!(!fuzz_report.exhaustive);
    assert_eq!(fuzz_report.phases_covered, 5);
    assert!(fuzz_report.transitions_checked > 500);

    let hybrid_report =
        verify_auth_hybrid(0x1234_5678).expect("all auth-rbac rules must hold under hybrid");
    assert!(!hybrid_report.exhaustive);
    assert_eq!(hybrid_report.phases_covered, 5);
    assert!(hybrid_report.transitions_checked > fuzz_report.transitions_checked);
}

#[test]
fn catches_violated_rule_and_shrinks_counterexample() {
    let ctx = AuthCtx {
        max_failed_attempts: 5,
        admin_allowlist: vec!["alice".into(), "carol".into()],
    };
    let init = AuthState::new(&ctx);

    // Deliberately add a post-condition forbidding ExecuteAdminAction so the verifier catches it
    let broken_rules =
        rule_set().post_condition("forbid_all_admin_actions_bug", |_old, _ev, _next, fx| {
            if fx
                .iter()
                .any(|e| matches!(e, AuthEffect::ExecuteAdminAction { .. }))
            {
                return Err("admin action unexpectedly executed");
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

    let violation = verify_hybrid(&broken_rules, init.clone(), fuzz_events, &ctx, cfg)
        .expect_err("broken post-condition must be caught");

    assert_eq!(violation.kind, ViolationKind::PostCondition);
    assert_eq!(violation.rule, "forbid_all_admin_actions_bug");
    assert!(
        broken_rules
            .check_trace(&init, &violation.trace, &ctx)
            .is_err()
    );
    // Minimal sequence is 4 events: Login(alice|carol) -> VerifyMfa -> RequestAdmin -> RunAdminAction
    assert_eq!(violation.trace.len(), 4);
    for i in 0..violation.trace.len() {
        let mut shorter = violation.trace.clone();
        shorter.remove(i);
        assert!(
            broken_rules.check_trace(&init, &shorter, &ctx).is_ok(),
            "trace should be 1-minimal, but removing index {i} still failed"
        );
    }
}
