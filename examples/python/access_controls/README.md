# Access Controls (Python)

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

## What the model checks

- Viewers never escalate to `Editor` or emit `WriteOk` (verified both from `SignedOut` and starting directly in `Viewer`).
- `Revoked` sessions never mutate state or emit actions.
- Every reachable state can reach `Revoked` (`can_always_reach_terminal`), and all 4 phases are reachable from `SignedOut`.
- Runs the verified machine end-to-end with `MODEL.actor(init, driver)`.

## Run

From the repository root on Linux:

```bash
cargo build --manifest-path bindings/python/Cargo.toml
cp bindings/python/target/debug/lib_native.so bindings/python/python/spectre/_native.so
PYTHONPATH=bindings/python/python python3 examples/python/access_controls/access_controls.py
```
