# Access Controls (Rust)

A session authenticates as `ReadOnly` or `ReadWrite` from `SignedOut`, and can be revoked from any state.

```mermaid
stateDiagram-v2
    [*] --> SignedOut
    SignedOut --> ReadOnly: AuthReadOnly
    SignedOut --> ReadWrite: AuthReadWrite
    SignedOut --> Revoked: Revoke
    ReadOnly --> ReadOnly: Read
    ReadOnly --> Revoked: Revoke
    ReadWrite --> ReadWrite: Read, Write
    ReadWrite --> Revoked: Revoke
    Revoked --> [*]
```

*Generated from [`access_controls.rs`](access_controls.rs) via `PhaseGraph::to_mermaid()`.*

## What the model checks

- A `ReadOnly` session can never escalate to `ReadWrite` or emit a `Write` effect.
- Starting directly in `ReadOnly` can never reach `ReadWrite` along any path.
- `Revoked` sessions never mutate state or emit actions.
- Every reachable state has a path to `Revoked`.

## Verify & Run

From the repository root:

```bash
cargo test -p spectre-examples --bin access-controls
cargo run -p spectre-examples --bin access-controls
```
