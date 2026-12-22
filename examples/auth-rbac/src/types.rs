#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthPhase {
    Anonymous,
    Authenticated,
    AdminSession,
    Locked,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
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
    #[must_use]
    pub fn is_admin_allowed(&self, user: &str) -> bool {
        self.admin_allowlist.iter().any(|allowed| allowed == user)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthState {
    pub phase: AuthPhase,
    pub user: Option<String>,
    pub role: Role,
    pub mfa_verified: bool,
    pub failed_attempts: u8,
    pub max_failed_attempts: u8,
    pub admin_allowlist: Vec<String>,
}

impl AuthState {
    #[must_use]
    pub fn new(ctx: &AuthCtx) -> Self {
        Self {
            phase: AuthPhase::Anonymous,
            user: None,
            role: Role::Guest,
            mfa_verified: false,
            failed_attempts: 0,
            max_failed_attempts: ctx.max_failed_attempts,
            admin_allowlist: ctx.admin_allowlist.clone(),
        }
    }

    pub(crate) fn clear_session(&mut self) {
        self.user = None;
        self.role = Role::Guest;
        self.mfa_verified = false;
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
