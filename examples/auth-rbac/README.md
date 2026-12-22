# auth-rbac

An authentication and RBAC session state machine ("No Privilege Escalation") modeled with `spectre-core` and verified with `spectre-verify`.

## What It Models

Tracks a session across `Anonymous`, `Authenticated`, `AdminSession`, `Locked`, and `Revoked` with roles (`Guest`, `Member`, `Admin`), MFA verification, failed-attempt lockout, and an allowlist for admin elevation.

## Security Properties Proven

**Invariants:**
- `admin_session_requires_admin_role_and_mfa` — `AdminSession` requires `Role::Admin`, verified MFA, and a logged-in user
- `locked_after_max_failures` — reaching `max_failed_attempts` forces `Locked` or `Revoked`
- `anonymous_has_no_privilege` — `Anonymous` always has `Role::Guest`, no MFA, and no user

**Pre-conditions:**
- `ctx_policy_consistent` — state policy matches `AuthCtx`

**Post-conditions:**
- `no_unauthorized_admin_effect` — `ExecuteAdminAction` is only emitted from a verified `AdminSession`
- `no_privilege_escalation` — `Role::Admin` is only held by an authenticated, allowlisted user
- `terminal_sessions_stay_dead` — `Locked` and `Revoked` never reactivate or emit `ExecuteAdminAction`

## Run

```bash
cargo run -p auth-rbac
cargo test -p auth-rbac
```
