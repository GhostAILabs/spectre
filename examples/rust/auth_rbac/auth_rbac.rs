//! Authentication, MFA, and RBAC admin-elevation state machine.
//!
//! Models login, failed-attempt lockout, MFA verification, allowlisted admin elevation,
//! and session revocation, and proves no privilege escalation or unauthorized admin effects.

use spectre::verify::{RuleSet, VerifyConfig, VerifyReport, Violation, ensure, verify};
use spectre::{Actor, HasPhase, Machine, Phase};

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Phase)]
#[phase(name = AuthPhase)]
enum AuthStatus {
    #[default]
    Anonymous,
    Authenticated(String, bool),
    AdminSession(String, bool),
    #[terminal]
    Locked,
    #[terminal]
    Revoked,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Role {
    #[default]
    Guest,
    Member,
    Admin,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AuthCtx {
    max_failed_attempts: u8,
    admin_allowlist: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct AuthState {
    status: AuthStatus,
    role: Role,
    failed_attempts: u8,
    max_failed_attempts: u8,
    admin_allowlist: Vec<String>,
}

impl AuthState {
    fn new(ctx: &AuthCtx) -> Self {
        Self {
            max_failed_attempts: ctx.max_failed_attempts,
            admin_allowlist: ctx.admin_allowlist.clone(),
            ..Self::default()
        }
    }
    fn phase(&self) -> AuthPhase {
        self.status.phase()
    }
    fn user(&self) -> Option<&str> {
        match &self.status {
            AuthStatus::Authenticated(u, _) | AuthStatus::AdminSession(u, _) => Some(u),
            _ => None,
        }
    }
    fn mfa_verified(&self) -> bool {
        matches!(
            self.status,
            AuthStatus::Authenticated(_, true) | AuthStatus::AdminSession(_, true)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum AuthEvent {
    Login { user: String },
    FailedAuth,
    VerifyMfa,
    RequestAdmin,
    RunAdminAction { action: String },
    Logout,
    Revoke,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
enum AuthEffect {
    AuditLog(String),
    ExecuteAdminAction { user: String, action: String },
}

struct AuthMachine;

impl AuthMachine {
    fn apply_common(
        s: &AuthState,
        ev: &AuthEvent,
        ctx: &AuthCtx,
    ) -> Option<(AuthState, Vec<AuthEffect>)> {
        let mut next = s.clone();
        let msg = match ev {
            AuthEvent::FailedAuth => {
                next.failed_attempts = next.failed_attempts.saturating_add(1);
                if next.failed_attempts >= ctx.max_failed_attempts {
                    (next.status, next.role) = (AuthStatus::Locked, Role::Guest);
                    "locked after max failed attempts".into()
                } else {
                    format!(
                        "failed auth {}/{}",
                        next.failed_attempts, ctx.max_failed_attempts
                    )
                }
            }
            AuthEvent::Revoke => {
                (next.status, next.role) = (AuthStatus::Revoked, Role::Guest);
                "session revoked".into()
            }
            _ => return None,
        };
        Some((next, vec![AuthEffect::AuditLog(msg)]))
    }

    fn on_anonymous(s: &AuthState, ev: &AuthEvent, ctx: &AuthCtx) -> (AuthState, Vec<AuthEffect>) {
        if let Some(res) = Self::apply_common(s, ev, ctx) {
            return res;
        }
        let mut next = s.clone();
        let msg = match ev {
            AuthEvent::Login { user } if !user.is_empty() => {
                (next.status, next.role, next.failed_attempts) = (
                    AuthStatus::Authenticated(user.clone(), false),
                    Role::Member,
                    0,
                );
                format!("login: {user}")
            }
            AuthEvent::Login { .. } => "login denied: empty user".into(),
            _ => "denied: unauthenticated".into(),
        };
        (next, vec![AuthEffect::AuditLog(msg)])
    }

    fn on_authenticated(
        s: &AuthState,
        ev: &AuthEvent,
        ctx: &AuthCtx,
    ) -> (AuthState, Vec<AuthEffect>) {
        if let Some(res) = Self::apply_common(s, ev, ctx) {
            return res;
        }
        let mut next = s.clone();
        let msg = match (&s.status, ev) {
            (_, AuthEvent::Logout) => {
                (next.status, next.role, next.failed_attempts) =
                    (AuthStatus::Anonymous, Role::Guest, 0);
                "logged out".into()
            }
            (AuthStatus::Authenticated(u, _), AuthEvent::VerifyMfa) => {
                next.status = AuthStatus::Authenticated(u.clone(), true);
                "mfa verified".into()
            }
            (AuthStatus::Authenticated(u, true), AuthEvent::RequestAdmin)
                if ctx.admin_allowlist.iter().any(|a| a == u) =>
            {
                (next.status, next.role) = (AuthStatus::AdminSession(u.clone(), true), Role::Admin);
                format!("admin granted: {u}")
            }
            (_, AuthEvent::RequestAdmin) => "admin escalation denied".into(),
            (_, AuthEvent::RunAdminAction { .. }) => "denied: not admin".into(),
            _ => "ignored: already authenticated".into(),
        };
        (next, vec![AuthEffect::AuditLog(msg)])
    }

    fn on_admin_session(
        s: &AuthState,
        ev: &AuthEvent,
        ctx: &AuthCtx,
    ) -> (AuthState, Vec<AuthEffect>) {
        if let Some(res) = Self::apply_common(s, ev, ctx) {
            return res;
        }
        let (mut next, mut fx) = (s.clone(), Vec::new());
        let msg = match (&s.status, ev) {
            (_, AuthEvent::Logout) => {
                (next.status, next.role, next.failed_attempts) =
                    (AuthStatus::Anonymous, Role::Guest, 0);
                "logged out".into()
            }
            (AuthStatus::AdminSession(u, _), AuthEvent::RunAdminAction { action }) => {
                fx.push(AuthEffect::ExecuteAdminAction {
                    user: u.clone(),
                    action: action.clone(),
                });
                format!("admin action by {u}: {action}")
            }
            _ => "ignored: already admin".into(),
        };
        fx.push(AuthEffect::AuditLog(msg));
        (next, fx)
    }
}

impl Machine for AuthMachine {
    type State = AuthState;
    type Event = AuthEvent;
    type Effect = AuthEffect;
    type Ctx = AuthCtx;
    type Phase = AuthPhase;

    fn transition(s: &AuthState, ev: &AuthEvent, ctx: &AuthCtx) -> (AuthState, Vec<AuthEffect>) {
        spectre::phase_transitions!(Self::phase(s), s, ev, ctx; {
            AuthPhase::Anonymous     => Self::on_anonymous,
            AuthPhase::Authenticated => Self::on_authenticated,
            AuthPhase::AdminSession  => Self::on_admin_session,
            terminal: AuthPhase::Locked | AuthPhase::Revoked,
        })
    }

    fn phase(state: &AuthState) -> AuthPhase {
        state.status.phase()
    }
    fn is_terminal(state: &AuthState) -> bool {
        state.status.is_terminal()
    }
}

fn rule_set(ctx: &AuthCtx) -> RuleSet<AuthMachine> {
    use AuthPhase::{AdminSession, Anonymous, Authenticated};
    let max_failed_attempts = ctx.max_failed_attempts;
    let admin_allowlist = ctx.admin_allowlist.clone();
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
        .pre("ctx_policy_consistent", move |s, _| {
            let ok = s.max_failed_attempts == max_failed_attempts
                && s.admin_allowlist == admin_allowlist;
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

fn bfs_events(_: &AuthState) -> Vec<AuthEvent> {
    evs(&["alice", "bob", ""], &["rotate-keys"])
}

fn fuzz_events(_: &AuthState) -> Vec<AuthEvent> {
    evs(
        &["alice", "bob", "carol", "dave", ""],
        &["rotate-keys", "delete-tenant"],
    )
}

fn setup(max_failed_attempts: u8, admins: &[&str]) -> (RuleSet<AuthMachine>, AuthState, AuthCtx) {
    let ctx = AuthCtx {
        max_failed_attempts,
        admin_allowlist: admins.iter().map(|s| (*s).into()).collect(),
    };
    (rule_set(&ctx), AuthState::new(&ctx), ctx)
}

#[allow(clippy::result_large_err)]
fn verify_auth_bfs() -> Result<VerifyReport<AuthMachine>, Violation<AuthMachine>> {
    let (r, init, ctx) = setup(3, &["alice"]);
    verify(
        &init,
        &ctx,
        &r,
        bfs_events,
        VerifyConfig::exhaustive(10_000),
    )
}

#[allow(clippy::result_large_err)]
fn verify_auth_hybrid(seed: u64) -> Result<VerifyReport<AuthMachine>, Violation<AuthMachine>> {
    let (r, init, ctx) = setup(5, &["alice", "carol"]);
    verify(
        &init,
        &ctx,
        &r,
        fuzz_events,
        VerifyConfig::fuzz(500, 24, seed),
    )
}

fn run_demo(label: &str, ctx: &AuthCtx, user: &str, action: &str) {
    use AuthEvent::{Login, Logout, RequestAdmin, RunAdminAction, VerifyMfa};
    println!("=== {label} ===");
    let mut actor = Actor::<AuthMachine>::standalone(AuthState::new(ctx), ctx.clone());
    for ev in [
        Login { user: user.into() },
        VerifyMfa,
        RequestAdmin,
        RunAdminAction {
            action: action.into(),
        },
        Logout,
    ] {
        let fx = actor.dispatch(&ev);
        let s = actor.state();
        println!(
            "  {ev:?} -> {:?} {:?} mfa={} fx={fx:?}",
            actor.phase(),
            s.role,
            s.mfa_verified()
        );
    }
    println!();
}

fn show(label: &str, res: Result<VerifyReport<AuthMachine>, Violation<AuthMachine>>) {
    let r = res.unwrap_or_else(|v| {
        eprintln!("FAIL: {v}");
        std::process::exit(1);
    });
    println!(
        "=== {label} ===\nPASS: {} states, {} transitions, {} phases, exhaustive={}",
        r.states_explored, r.transitions_checked, r.phases_covered, r.exhaustive
    );
}

fn main() {
    let (_, _, ctx) = setup(3, &["alice"]);
    run_demo(
        "Member login + rejected escalation (bob)",
        &ctx,
        "bob",
        "drop-db",
    );
    run_demo(
        "Valid admin MFA elevation (alice)",
        &ctx,
        "alice",
        "rotate-keys",
    );
    show("Exhaustive BFS Verification", verify_auth_bfs());
    show(
        "Hybrid Verification (BFS + Fuzz)",
        verify_auth_hybrid(0x5EED_0002),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectre::verify::ViolationKind;

    fn go(
        r: &RuleSet<AuthMachine>,
        s: &AuthState,
        ev: AuthEvent,
        c: &AuthCtx,
    ) -> (AuthState, Vec<AuthEffect>) {
        r.check_step(s, &ev, c).unwrap()
    }
    fn login(u: &str) -> AuthEvent {
        AuthEvent::Login { user: u.into() }
    }
    fn act(a: &str) -> AuthEvent {
        AuthEvent::RunAdminAction { action: a.into() }
    }

    #[test]
    fn normal_member_and_admin_flows() {
        use AuthEvent::{Logout, RequestAdmin, VerifyMfa};
        let (r, s, c) = setup(3, &["alice"]);
        let (s, _) = go(&r, &s, login("bob"), &c);
        assert_eq!(
            (s.phase(), s.role),
            (AuthPhase::Authenticated, Role::Member)
        );
        let (s, _) = go(&r, &s, Logout, &c);
        assert_eq!((s.phase(), s.role), (AuthPhase::Anonymous, Role::Guest));

        let (s, _) = go(&r, &s, login("alice"), &c);
        let (s, _) = go(&r, &s, VerifyMfa, &c);
        let (s, _) = go(&r, &s, RequestAdmin, &c);
        assert_eq!((s.phase(), s.role), (AuthPhase::AdminSession, Role::Admin));
        let (s, fx) = go(&r, &s, act("rotate-keys"), &c);
        assert_eq!(s.phase(), AuthPhase::AdminSession);
        assert!(fx.iter().any(|e| matches!(
            e,
            AuthEffect::ExecuteAdminAction { user, action } if user == "alice" && action == "rotate-keys"
        )));
    }

    #[test]
    fn rejects_escalation_and_locks_after_max_failures() {
        use AuthEvent::{FailedAuth, RequestAdmin, VerifyMfa};
        let (r, init, c) = setup(2, &["alice"]);
        let (s, _) = go(&r, &init, login("bob"), &c);
        let (s, _) = go(&r, &s, VerifyMfa, &c);
        let (s, _) = go(&r, &s, RequestAdmin, &c);
        assert_eq!(
            (s.phase(), s.role),
            (AuthPhase::Authenticated, Role::Member)
        );
        let (s, fx) = go(&r, &s, act("drop-db"), &c);
        assert_eq!(s.phase(), AuthPhase::Authenticated);
        assert!(
            !fx.iter()
                .any(|e| matches!(e, AuthEffect::ExecuteAdminAction { .. }))
        );

        let (s, _) = go(&r, &init, login("alice"), &c);
        let (s, _) = go(&r, &s, RequestAdmin, &c);
        assert_eq!(
            (s.phase(), s.role),
            (AuthPhase::Authenticated, Role::Member)
        );
        let (s, _) = go(&r, &s, FailedAuth, &c);
        let (s, _) = go(&r, &s, FailedAuth, &c);
        assert!(s.phase() == AuthPhase::Locked && AuthMachine::is_terminal(&s));
        let (after, fx) = go(&r, &s, login("alice"), &c);
        assert!(after == s && fx.is_empty());
    }

    #[test]
    fn auth_rbac_verified_exhaustively_with_bfs() {
        let r = verify_auth_bfs().expect("BFS must pass");
        assert!(
            r.exhaustive
                && r.phases_covered == 5
                && r.states_explored >= 15
                && r.transitions_checked >= 100
        );
    }

    #[test]
    fn auth_rbac_verified_with_seeded_fuzz_and_auto() {
        let (r, init, ctx) = setup(5, &["alice", "carol"]);
        let fuzz_only = verify(
            &init,
            &ctx,
            &r,
            fuzz_events,
            VerifyConfig::fuzz(500, 24, 0x1234_5678),
        )
        .expect("fuzz must pass");
        assert!(
            !fuzz_only.exhaustive
                && fuzz_only.phases_covered == 5
                && fuzz_only.transitions_checked > 500
        );
        let auto = verify(
            &init,
            &ctx,
            &r,
            fuzz_events,
            VerifyConfig::default().with_max_depth(2),
        )
        .expect("auto fallback must pass");
        assert!(!auto.exhaustive && auto.phases_covered == 5 && auto.transitions_checked > 500);
    }

    #[test]
    fn catches_violated_rule_and_shrinks_counterexample() {
        let (rules, init, ctx) = setup(5, &["alice", "carol"]);
        let broken = rules.post("forbid_all_admin_actions_bug", |_, _, _, fx| {
            let has = fx
                .iter()
                .any(|e| matches!(e, AuthEffect::ExecuteAdminAction { .. }));
            ensure(!has, "admin action unexpectedly executed")
        });
        let cfg = VerifyConfig::fuzz(2_000, 24, 42);
        let v = verify(&init, &ctx, &broken, fuzz_events, cfg).expect_err("must fail");
        assert_eq!(
            (v.kind, v.rule.as_str(), v.trace.len()),
            (
                ViolationKind::PostCondition,
                "forbid_all_admin_actions_bug",
                4
            )
        );
        assert!(broken.check_trace(&init, &v.trace, &ctx).is_err());
        for i in 0..v.trace.len() {
            let mut shorter = v.trace.clone();
            shorter.remove(i);
            assert!(broken.check_trace(&init, &shorter, &ctx).is_ok());
        }
    }
}
