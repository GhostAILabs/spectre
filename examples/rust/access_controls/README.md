# Access Controls (Rust)

Step-up authentication with expiring grants and failure lockout. A session logs in as read-only or owner, can step up to `Elevated` for a bounded `MAX_TTL` window to reveal secrets, drops privilege on expiry or explicit drop, and transitions to `Locked` on revocation or repeated step-up failures.

```mermaid
stateDiagram-v2
    [*] --> SignedOut
    SignedOut --> ReadOnly: LoginOwner, LoginReadOnly
    SignedOut --> Locked: Revoke
    ReadOnly --> ReadOnly: Read
    ReadOnly --> StepUpPending: RequestStepUp
    ReadOnly --> Locked: Revoke
    StepUpPending --> ReadOnly: DropPrivilege
    StepUpPending --> StepUpPending: StepUpFail
    StepUpPending --> Elevated: StepUpOk
    StepUpPending --> Locked: Revoke, StepUpFail
    Elevated --> ReadOnly: DropPrivilege, Tick
    Elevated --> Elevated: Read, RevealSecret, Tick
    Elevated --> Locked: Revoke
    Locked --> [*]
```

*Generated from [`access_controls.rs`](access_controls.rs) via `PhaseGraph::to_mermaid()`.*

## What the model checks

- Sensitive actions (`SecretRevealed`) require an active, non-expired `Elevated { ttl > 0 }` step-up grant.
- Step-up TTL stays within `1..=MAX_TTL` and failed attempts stay strictly below `MAX_FAILURES` before lockout.
- `Locked` sessions never mutate state or emit actions, and every reachable state can reach `Locked`.
- Starting directly in `ReadOnly { can_step_up: false }` with all events can never escalate to `StepUpPending`/`Elevated` or reveal secrets.

## Verify & Run

From the repository root:

```bash
cargo test -p spectre-examples --bin access-controls
cargo run -p spectre-examples --bin access-controls
```
