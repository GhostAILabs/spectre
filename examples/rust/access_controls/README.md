# Access Controls (Rust)

Minimal role-based access-control state machine. A session starts `SignedOut`, logs in as a read-only `Viewer` or read-write `Editor`, can make a one-way downgrade from `Editor` to `Viewer` via `DropToViewer`, and transitions to the terminal `Revoked` state on `Revoke`.

```mermaid
stateDiagram-v2
    [*] --> SignedOut
    SignedOut --> Viewer: LoginViewer
    SignedOut --> Editor: LoginEditor
    SignedOut --> Revoked: Revoke
    Viewer --> Viewer: Read
    Viewer --> Revoked: Revoke
    Editor --> Viewer: DropToViewer
    Editor --> Editor: Read, Write
    Editor --> Revoked: Revoke
    Revoked --> [*]
```

*Generated from [`access_controls.rs`](access_controls.rs) via `PhaseGraph::to_mermaid()`.*

## What the model checks

- Viewers never escalate to `Editor` or emit `WriteOk` (verified both from `SignedOut` and starting directly in `Viewer`).
- `Revoked` sessions never mutate state or emit actions (`terminal_immutable`).
- Every reachable state can reach `Revoked` (`can_always_reach_terminal`), and all 4 phases are reachable from `SignedOut`.

## Verify & Run

From the repository root:

```bash
cargo test -p spectre-examples --bin access-controls
cargo run -p spectre-examples --bin access-controls
```
