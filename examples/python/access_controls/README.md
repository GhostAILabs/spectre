# Access Controls (Python)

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

## What the model checks

- Sensitive actions (`SecretRevealed`) require an active, non-expired `Elevated` step-up grant (`ttl > 0`).
- Step-up TTL stays within `1..=MAX_TTL` and failed attempts stay strictly below `MAX_FAILURES` before lockout.
- `Locked` sessions never mutate state or emit actions, and every reachable state can reach `Locked`.
- Starting directly in `ReadOnly { can_step_up: False }` with all events can never escalate to `StepUpPending`/`Elevated` or reveal secrets.
- Runs the verified machine end-to-end with `MODEL.actor(init, driver)`.

## Run

From the repository root on Linux:

```bash
cargo build --manifest-path bindings/python/Cargo.toml
cp bindings/python/target/debug/lib_native.so bindings/python/python/spectre/_native.so
PYTHONPATH=bindings/python/python python3 examples/python/access_controls/access_controls.py
```
