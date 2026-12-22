use spectre_core::Machine;
use spectre_verify::{
    BfsConfig, FuzzConfig, HybridConfig, RuleSet, VerifyReport, Violation, ensure, verify_bfs,
    verify_fuzz, verify_hybrid,
};

use crate::machine::AuthMachine;
use crate::types::{AuthCtx, AuthEffect, AuthEvent, AuthPhase, AuthState, Role};

pub fn rule_set() -> RuleSet<AuthMachine> {
    use AuthPhase::{AdminSession, Anonymous, Authenticated};
    RuleSet::<AuthMachine>::new()
        .invariant("admin_session_requires_admin_role_and_mfa", |s| {
            let ok = s.phase() != AdminSession
                || (s.role == Role::Admin && s.mfa_verified() && s.user().is_some());
            ensure(ok, "AdminSession needs Admin + MFA")
        })
        .invariant("locked_after_max_failures", |s| {
            let ok = s.failed_attempts < s.max_failed_attempts || AuthMachine::is_terminal(s);
            ensure(ok, "max failures without terminal")
        })
        .invariant("anonymous_has_no_privilege", |s| {
            let ok = s.phase() != Anonymous
                || (s.role == Role::Guest && !s.mfa_verified() && s.user().is_none());
            ensure(ok, "Anonymous holds privilege")
        })
        .pre("ctx_policy_consistent", |s, _, c| {
            let ok = s.max_failed_attempts == c.max_failed_attempts
                && s.admin_allowlist == c.admin_allowlist;
            ensure(ok, "state policy diverges from ctx")
        })
        .post("no_unauthorized_admin_effect", |old, _, _, fx| {
            let fired = fx
                .iter()
                .any(|e| matches!(e, AuthEffect::ExecuteAdminAction { .. }));
            let ok = old.phase() == AdminSession && old.role == Role::Admin && old.mfa_verified();
            ensure(!fired || ok, "admin effect outside AdminSession")
        })
        .post("no_privilege_escalation", |old, _, next, _| {
            let same = next.max_failed_attempts == old.max_failed_attempts
                && next.admin_allowlist == old.admin_allowlist;
            ensure(same, "auth policy mutated")?;
            let allow = next
                .user()
                .is_some_and(|u| next.admin_allowlist.iter().any(|a| a == u));
            let active = matches!(next.phase(), Authenticated | AdminSession);
            ensure(
                next.role != Role::Admin || (allow && active),
                "unauthorized Admin",
            )
        })
        .post("terminal_sessions_stay_dead", |old, _, next, fx| {
            let ok = !AuthMachine::is_terminal(old) || (next == old && fx.is_empty());
            ensure(ok, "terminal session mutated")
        })
}

fn evs(users: &[&str], actions: &[&str]) -> Vec<AuthEvent> {
    use AuthEvent::*;
    let mut v: Vec<_> = users.iter().map(|u| Login { user: (*u).into() }).collect();
    v.extend([FailedAuth, VerifyMfa, RequestAdmin]);
    v.extend(actions.iter().map(|a| RunAdminAction {
        action: (*a).into(),
    }));
    v.extend([Logout, Revoke]);
    v
}

pub fn bfs_events(_: &AuthState) -> Vec<AuthEvent> {
    evs(&["alice", "bob", ""], &["rotate-keys"])
}
pub fn fuzz_events(_: &AuthState) -> Vec<AuthEvent> {
    evs(
        &["alice", "bob", "carol", "dave", ""],
        &["rotate-keys", "delete-tenant"],
    )
}

fn setup(max_failed_attempts: u8, admins: &[&str]) -> (RuleSet<AuthMachine>, AuthState, AuthCtx) {
    let admin_allowlist = admins.iter().map(|s| (*s).into()).collect();
    let ctx = AuthCtx {
        max_failed_attempts,
        admin_allowlist,
    };
    (rule_set(), AuthState::new(&ctx), ctx)
}
pub fn verify_auth_bfs() -> Result<VerifyReport, Violation<AuthMachine>> {
    let (r, init, ctx) = setup(3, &["alice"]);
    verify_bfs(&r, init, bfs_events, &ctx, BfsConfig::new(10_000))
}
pub fn verify_auth_fuzz(seed: u64) -> Result<VerifyReport, Violation<AuthMachine>> {
    let (r, init, ctx) = setup(5, &["alice", "carol"]);
    let cfg = FuzzConfig {
        seed,
        iterations: 500,
        max_steps: 24,
    };
    verify_fuzz(&r, init, fuzz_events, &ctx, cfg)
}
pub fn verify_auth_hybrid(seed: u64) -> Result<VerifyReport, Violation<AuthMachine>> {
    let (r, init, ctx) = setup(5, &["alice", "carol"]);
    let fuzz = FuzzConfig {
        seed,
        iterations: 500,
        max_steps: 24,
    };
    verify_hybrid(
        &r,
        init,
        fuzz_events,
        &ctx,
        HybridConfig {
            bfs: BfsConfig::new(20),
            fuzz,
        },
    )
}
