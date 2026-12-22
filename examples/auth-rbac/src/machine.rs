use spectre_core::{HasPhase, Machine};

use crate::types::{AuthCtx, AuthEffect, AuthEvent, AuthPhase, AuthState, AuthStatus, Role};

pub struct AuthMachine;

impl Machine for AuthMachine {
    type State = AuthState;
    type Event = AuthEvent;
    type Effect = AuthEffect;
    type Ctx = AuthCtx;
    type Phase = AuthPhase;

    fn transition(s: &AuthState, ev: &AuthEvent, ctx: &AuthCtx) -> (AuthState, Vec<AuthEffect>) {
        use AuthEffect::{AuditLog, ExecuteAdminAction};
        use AuthEvent::{
            FailedAuth, Login, Logout, RequestAdmin, Revoke, RunAdminAction, VerifyMfa,
        };
        use AuthStatus::{AdminSession, Anonymous, Authenticated, Locked, Revoked};
        if s.status.is_terminal() {
            return (s.clone(), Vec::new());
        }
        let (mut next, mut fx) = (s.clone(), Vec::new());
        let msg = match (&s.status, ev) {
            (_, FailedAuth) => {
                next.failed_attempts = next.failed_attempts.saturating_add(1);
                if next.failed_attempts >= ctx.max_failed_attempts {
                    (next.status, next.role) = (Locked, Role::Guest);
                    "locked after max failed attempts".into()
                } else {
                    format!(
                        "failed auth {}/{}",
                        next.failed_attempts, ctx.max_failed_attempts
                    )
                }
            }
            (_, Revoke) => {
                (next.status, next.role) = (Revoked, Role::Guest);
                "session revoked".into()
            }
            (Authenticated(..) | AdminSession(..), Logout) => {
                (next.status, next.role, next.failed_attempts) = (Anonymous, Role::Guest, 0);
                "logged out".into()
            }
            (Anonymous, Login { user }) if !user.is_empty() => {
                (next.status, next.role, next.failed_attempts) =
                    (Authenticated(user.clone(), false), Role::Member, 0);
                format!("login: {user}")
            }
            (Anonymous, Login { .. }) => "login denied: empty user".into(),
            (Anonymous, _) => "denied: unauthenticated".into(),
            (Authenticated(u, _), VerifyMfa) => {
                next.status = Authenticated(u.clone(), true);
                "mfa verified".into()
            }
            (Authenticated(u, true), RequestAdmin) if ctx.is_admin_allowed(u) => {
                (next.status, next.role) = (AdminSession(u.clone(), true), Role::Admin);
                format!("admin granted: {u}")
            }
            (Authenticated(..), RequestAdmin) => "admin escalation denied".into(),
            (Authenticated(..), RunAdminAction { .. }) => "denied: not admin".into(),
            (Authenticated(..), _) => "ignored: already authenticated".into(),
            (AdminSession(u, _), RunAdminAction { action }) => {
                let (user, act) = (u.clone(), action.clone());
                fx.push(ExecuteAdminAction { user, action: act });
                format!("admin action by {u}: {action}")
            }
            (AdminSession(..), _) => "ignored: already admin".into(),
            (Locked | Revoked, _) => return (next, fx),
        };
        fx.push(AuditLog(msg));
        (next, fx)
    }

    fn phase(state: &Self::State) -> Self::Phase {
        state.status.phase()
    }
    fn is_terminal(state: &Self::State) -> bool {
        state.status.is_terminal()
    }
}
