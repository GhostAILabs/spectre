# Access Controls (Python)

A session enters through either a read-only entrypoint or a full entrypoint, and can end through logout or revocation.

```mermaid
stateDiagram-v2
    [*] --> Anonymous
    Anonymous --> ReadOnly: LoginReadOnly or LoginFull
    Anonymous --> Revoked: Revoke
    ReadOnly --> ReadWrite: ElevateWrite (full entrypoint only)
    ReadOnly --> Anonymous: Logout
    ReadOnly --> Revoked: Revoke
    ReadWrite --> Anonymous: Logout
    ReadWrite --> Revoked: Revoke
```

## What the model checks

- A read-only entrypoint can never escalate to `ReadWrite` or gain write permissions.
- `AllowWrite` effects are only emitted from an authorized `ReadWrite` session created via a full entrypoint.
- `Revoked` sessions never mutate state or emit actions.
- Runs the verified machine end-to-end with `model.actor(init, driver)`.

## Run

From the repository root on Linux:

```bash
cargo build --manifest-path bindings/python/Cargo.toml
cp bindings/python/target/debug/lib_native.so bindings/python/python/spectre/_native.so
PYTHONPATH=bindings/python/python python3 examples/python/access_controls/access_controls.py
```
