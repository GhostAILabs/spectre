use spectre_core::Machine;

use crate::types::{AuthCtx, AuthEffect, AuthEvent, AuthPhase, AuthState, Role};

/// Authentication and RBAC session state machine enforcing no privilege escalation.
pub struct AuthMachine;

impl Machine for AuthMachine {
    type State = AuthState;
    type Event = AuthEvent;
    type Effect = AuthEffect;
    type Ctx = AuthCtx;
    type Phase = AuthPhase;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        if Self::is_terminal(state) {
            return (state.clone(), Vec::new());
        }

        match state.phase {
            AuthPhase::Anonymous => step_anonymous(state, event, ctx),
            AuthPhase::Authenticated => step_authenticated(state, event, ctx),
            AuthPhase::AdminSession => step_admin_session(state, event, ctx),
            AuthPhase::Locked | AuthPhase::Revoked => (state.clone(), Vec::new()),
        }
    }

    fn phase(state: &Self::State) -> Self::Phase {
        state.phase
    }

    fn is_terminal(state: &Self::State) -> bool {
        matches!(state.phase, AuthPhase::Locked | AuthPhase::Revoked)
    }
}

fn apply_failed_auth(state: &AuthState, ctx: &AuthCtx) -> (AuthState, Vec<AuthEffect>) {
    let mut next = state.clone();
    next.failed_attempts = next.failed_attempts.saturating_add(1);
    if next.failed_attempts >= ctx.max_failed_attempts {
        next.phase = AuthPhase::Locked;
        next.clear_session();
        (
            next,
            vec![AuthEffect::AuditLog(
                "session locked after max failed attempts".into(),
            )],
        )
    } else {
        let attempts = next.failed_attempts;
        (
            next,
            vec![AuthEffect::AuditLog(format!(
                "failed auth attempt {attempts}/{}",
                ctx.max_failed_attempts
            ))],
        )
    }
}

fn apply_revoke(state: &AuthState) -> (AuthState, Vec<AuthEffect>) {
    let mut next = state.clone();
    next.phase = AuthPhase::Revoked;
    next.clear_session();
    (next, vec![AuthEffect::AuditLog("session revoked".into())])
}

fn apply_logout(state: &AuthState) -> (AuthState, Vec<AuthEffect>) {
    let mut next = state.clone();
    next.phase = AuthPhase::Anonymous;
    next.failed_attempts = 0;
    next.clear_session();
    (next, vec![AuthEffect::AuditLog("logged out".into())])
}

fn step_anonymous(
    state: &AuthState,
    event: &AuthEvent,
    ctx: &AuthCtx,
) -> (AuthState, Vec<AuthEffect>) {
    match event {
        AuthEvent::Login { user } => {
            if user.is_empty() {
                return (
                    state.clone(),
                    vec![AuthEffect::AuditLog("login denied: empty username".into())],
                );
            }
            let mut next = state.clone();
            next.phase = AuthPhase::Authenticated;
            next.user = Some(user.clone());
            next.role = Role::Member;
            next.mfa_verified = false;
            next.failed_attempts = 0;
            (
                next,
                vec![AuthEffect::AuditLog(format!("login succeeded: {user}"))],
            )
        }
        AuthEvent::FailedAuth => apply_failed_auth(state, ctx),
        AuthEvent::Revoke => apply_revoke(state),
        AuthEvent::VerifyMfa
        | AuthEvent::RequestAdmin
        | AuthEvent::RunAdminAction { .. }
        | AuthEvent::Logout => (
            state.clone(),
            vec![AuthEffect::AuditLog("denied: unauthenticated".into())],
        ),
    }
}

fn step_authenticated(
    state: &AuthState,
    event: &AuthEvent,
    ctx: &AuthCtx,
) -> (AuthState, Vec<AuthEffect>) {
    match event {
        AuthEvent::VerifyMfa => {
            let mut next = state.clone();
            next.mfa_verified = true;
            (next, vec![AuthEffect::AuditLog("mfa verified".into())])
        }
        AuthEvent::RequestAdmin => {
            let allowed = state
                .user
                .as_deref()
                .is_some_and(|u| ctx.is_admin_allowed(u));
            if state.mfa_verified && allowed {
                let mut next = state.clone();
                next.phase = AuthPhase::AdminSession;
                next.role = Role::Admin;
                let log = format!(
                    "admin session granted: {}",
                    next.user.as_deref().unwrap_or("unknown")
                );
                (next, vec![AuthEffect::AuditLog(log)])
            } else {
                (
                    state.clone(),
                    vec![AuthEffect::AuditLog("admin escalation denied".into())],
                )
            }
        }
        AuthEvent::FailedAuth => apply_failed_auth(state, ctx),
        AuthEvent::Logout => apply_logout(state),
        AuthEvent::Revoke => apply_revoke(state),
        AuthEvent::RunAdminAction { .. } => (
            state.clone(),
            vec![AuthEffect::AuditLog(
                "admin action denied: not in admin session".into(),
            )],
        ),
        AuthEvent::Login { .. } => (
            state.clone(),
            vec![AuthEffect::AuditLog(
                "ignored: already authenticated".into(),
            )],
        ),
    }
}

fn step_admin_session(
    state: &AuthState,
    event: &AuthEvent,
    ctx: &AuthCtx,
) -> (AuthState, Vec<AuthEffect>) {
    match event {
        AuthEvent::RunAdminAction { action } => {
            let user = state.user.clone().unwrap_or_default();
            (
                state.clone(),
                vec![
                    AuthEffect::ExecuteAdminAction {
                        user: user.clone(),
                        action: action.clone(),
                    },
                    AuthEffect::AuditLog(format!("admin action executed by {user}: {action}")),
                ],
            )
        }
        AuthEvent::FailedAuth => apply_failed_auth(state, ctx),
        AuthEvent::Logout => apply_logout(state),
        AuthEvent::Revoke => apply_revoke(state),
        AuthEvent::Login { .. } | AuthEvent::VerifyMfa | AuthEvent::RequestAdmin => (
            state.clone(),
            vec![AuthEffect::AuditLog(
                "ignored: already in admin session".into(),
            )],
        ),
    }
}
