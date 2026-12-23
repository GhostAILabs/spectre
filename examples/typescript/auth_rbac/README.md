# Authentication and RBAC (TypeScript)

A signed-in user can request admin access after MFA. The session can end through logout, lockout, or revocation.

```mermaid
stateDiagram-v2
    [*] --> Anonymous
    Anonymous --> Authenticated: Login
    Anonymous --> Locked: failure limit reached
    Authenticated --> Locked: failure limit reached
    AdminSession --> Locked: failure limit reached
    Anonymous --> Revoked: Revoke
    Authenticated --> AdminSession: RequestAdmin after MFA and allowlist check
    Authenticated --> Anonymous: Logout
    AdminSession --> Anonymous: Logout
    Authenticated --> Revoked: Revoke
    AdminSession --> Revoked: Revoke
```

## What the model checks

- Anonymous users have the guest role, no identity, and no verified MFA.
- Only allowlisted users can become admins. Admin actions require an existing `AdminSession` with MFA verified.
- The failure limit ends the session. `Locked` and `Revoked` never change or emit effects.

To show how a failure looks, the example also forbids **all** admin actions. `verify` finds a valid counterexample: `Login → VerifyMfa → RequestAdmin → RunAdminAction`.

## Run

From the repository root on Linux:

```bash
cargo build --manifest-path bindings/typescript/Cargo.toml
cp bindings/typescript/target/debug/libspectre_js.so bindings/typescript/spectre_js.node
bun run examples/typescript/auth_rbac/auth_rbac.ts
```
