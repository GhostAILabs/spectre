use spectre_core::{HasPhase, Phase};

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Phase)]
#[phase(name = AuthPhase)]
pub enum AuthStatus {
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
pub enum Role {
    #[default]
    Guest,
    Member,
    Admin,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthCtx {
    pub max_failed_attempts: u8,
    pub admin_allowlist: Vec<String>,
}

impl AuthCtx {
    pub fn is_admin_allowed(&self, user: &str) -> bool {
        self.admin_allowlist.iter().any(|u| u == user)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct AuthState {
    pub status: AuthStatus,
    pub role: Role,
    pub failed_attempts: u8,
    pub max_failed_attempts: u8,
    pub admin_allowlist: Vec<String>,
}

impl AuthState {
    pub fn new(ctx: &AuthCtx) -> Self {
        Self {
            max_failed_attempts: ctx.max_failed_attempts,
            admin_allowlist: ctx.admin_allowlist.clone(),
            ..Self::default()
        }
    }
    pub fn phase(&self) -> AuthPhase {
        self.status.phase()
    }
    pub fn user(&self) -> Option<&str> {
        match &self.status {
            AuthStatus::Authenticated(u, _) | AuthStatus::AdminSession(u, _) => Some(u),
            _ => None,
        }
    }
    pub fn mfa_verified(&self) -> bool {
        matches!(
            self.status,
            AuthStatus::Authenticated(_, true) | AuthStatus::AdminSession(_, true)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AuthEvent {
    Login { user: String },
    FailedAuth,
    VerifyMfa,
    RequestAdmin,
    RunAdminAction { action: String },
    Logout,
    Revoke,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthEffect {
    AuditLog(String),
    ExecuteAdminAction { user: String, action: String },
}
