use spectre_core::Machine;
use spectre_verify::{
    BfsConfig, FuzzConfig, HybridConfig, RuleSet, VerifyReport, Violation, verify_bfs, verify_fuzz,
    verify_hybrid,
};

use crate::machine::AuthMachine;
use crate::types::{AuthCtx, AuthEffect, AuthEvent, AuthPhase, AuthState, Role};

/// Build the full [`RuleSet`] for [`AuthMachine`].
#[must_use]
pub fn rule_set() -> RuleSet<AuthMachine> {
    RuleSet::<AuthMachine>::new()
        // Invariants
        .invariant("admin_session_requires_admin_role_and_mfa", |state| {
            if state.phase == AuthPhase::AdminSession
                && (state.role != Role::Admin || !state.mfa_verified || state.user.is_none())
            {
                return Err("AdminSession entered without Admin role and verified MFA");
            }
            Ok(())
        })
        .invariant("locked_after_max_failures", |state| {
            if state.failed_attempts >= state.max_failed_attempts
                && !matches!(state.phase, AuthPhase::Locked | AuthPhase::Revoked)
            {
                return Err("max failed attempts reached without entering Locked or Revoked");
            }
            Ok(())
        })
        .invariant("anonymous_has_no_privilege", |state| {
            if state.phase == AuthPhase::Anonymous
                && (state.role != Role::Guest || state.mfa_verified || state.user.is_some())
            {
                return Err("Anonymous session holds privilege, MFA, or user identity");
            }
            Ok(())
        })
        // Pre-condition
        .pre_condition("ctx_policy_consistent", |state, _event, ctx| {
            if state.max_failed_attempts != ctx.max_failed_attempts
                || state.admin_allowlist != ctx.admin_allowlist
            {
                return Err("state auth policy diverges from context");
            }
            Ok(())
        })
        // Post-conditions
        .post_condition(
            "no_unauthorized_admin_effect",
            |old, _event, _next, effects| {
                let has_admin_effect = effects
                    .iter()
                    .any(|e| matches!(e, AuthEffect::ExecuteAdminAction { .. }));
                if has_admin_effect
                    && (old.phase != AuthPhase::AdminSession
                        || old.role != Role::Admin
                        || !old.mfa_verified)
                {
                    return Err("ExecuteAdminAction emitted outside verified AdminSession");
                }
                Ok(())
            },
        )
        .post_condition("no_privilege_escalation", |old, _event, next, _effects| {
            if next.max_failed_attempts != old.max_failed_attempts
                || next.admin_allowlist != old.admin_allowlist
            {
                return Err("auth policy mutated during transition");
            }
            if next.role == Role::Admin {
                let authorized = next
                    .user
                    .as_ref()
                    .is_some_and(|u| next.admin_allowlist.contains(u));
                let authenticated = matches!(
                    next.phase,
                    AuthPhase::Authenticated | AuthPhase::AdminSession
                );
                if !authorized || !authenticated {
                    return Err("role escalated to Admin without authorization and authentication");
                }
            }
            Ok(())
        })
        .post_condition(
            "terminal_sessions_stay_dead",
            |old, _event, next, effects| {
                if AuthMachine::is_terminal(old) {
                    if matches!(
                        next.phase,
                        AuthPhase::Authenticated | AuthPhase::AdminSession
                    ) {
                        return Err("terminal session transitioned back to active session");
                    }
                    if effects
                        .iter()
                        .any(|e| matches!(e, AuthEffect::ExecuteAdminAction { .. }))
                    {
                        return Err("terminal session emitted ExecuteAdminAction");
                    }
                    if next != old || !effects.is_empty() {
                        return Err("terminal session mutated or emitted effects");
                    }
                }
                Ok(())
            },
        )
}

/// Bounded event generator for exhaustive BFS verification.
#[must_use]
pub fn bfs_events(_state: &AuthState) -> Vec<AuthEvent> {
    vec![
        AuthEvent::Login {
            user: "alice".into(),
        },
        AuthEvent::Login { user: "bob".into() },
        AuthEvent::Login {
            user: String::new(),
        },
        AuthEvent::FailedAuth,
        AuthEvent::VerifyMfa,
        AuthEvent::RequestAdmin,
        AuthEvent::RunAdminAction {
            action: "rotate-keys".into(),
        },
        AuthEvent::Logout,
        AuthEvent::Revoke,
    ]
}

/// Richer event generator for seeded coverage-guided fuzzing and hybrid runs.
#[must_use]
pub fn fuzz_events(_state: &AuthState) -> Vec<AuthEvent> {
    vec![
        AuthEvent::Login {
            user: "alice".into(),
        },
        AuthEvent::Login { user: "bob".into() },
        AuthEvent::Login {
            user: "carol".into(),
        },
        AuthEvent::Login {
            user: "dave".into(),
        },
        AuthEvent::Login {
            user: String::new(),
        },
        AuthEvent::FailedAuth,
        AuthEvent::VerifyMfa,
        AuthEvent::RequestAdmin,
        AuthEvent::RunAdminAction {
            action: "rotate-keys".into(),
        },
        AuthEvent::RunAdminAction {
            action: "delete-tenant".into(),
        },
        AuthEvent::Logout,
        AuthEvent::Revoke,
    ]
}

/// Run exhaustive bounded BFS verification over [`AuthMachine`].
pub fn verify_auth_bfs() -> Result<VerifyReport, Violation<AuthMachine>> {
    let ctx = AuthCtx {
        max_failed_attempts: 3,
        admin_allowlist: vec!["alice".into()],
    };
    let init = AuthState::new(&ctx);

    verify_bfs(&rule_set(), init, bfs_events, &ctx, BfsConfig::new(10_000))
}

/// Run deterministic seeded coverage-guided fuzzing over [`AuthMachine`].
pub fn verify_auth_fuzz(seed: u64) -> Result<VerifyReport, Violation<AuthMachine>> {
    let ctx = AuthCtx {
        max_failed_attempts: 5,
        admin_allowlist: vec!["alice".into(), "carol".into()],
    };
    let init = AuthState::new(&ctx);
    let config = FuzzConfig {
        seed,
        iterations: 500,
        max_steps: 24,
    };

    verify_fuzz(&rule_set(), init, fuzz_events, &ctx, config)
}

/// Run hybrid verification (bounded BFS + seeded coverage-guided fuzzing) over [`AuthMachine`].
pub fn verify_auth_hybrid(seed: u64) -> Result<VerifyReport, Violation<AuthMachine>> {
    let ctx = AuthCtx {
        max_failed_attempts: 5,
        admin_allowlist: vec!["alice".into(), "carol".into()],
    };
    let init = AuthState::new(&ctx);
    let config = HybridConfig {
        bfs: BfsConfig::new(20),
        fuzz: FuzzConfig {
            seed,
            iterations: 500,
            max_steps: 24,
        },
    };

    verify_hybrid(&rule_set(), init, fuzz_events, &ctx, config)
}
