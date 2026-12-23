# Distributed Lock (Python)

Workers share a renewable lease. Expiry invalidates the owner’s token without changing the `Held` phase.

```mermaid
stateDiagram-v2
    [*] --> Unlocked
    Unlocked --> Held: Acquire
    Held --> Held: Renew
    Held --> Held: Acquire after expiry
    Held --> Unlocked: Release
```

## What the model checks

The exhaustive search covers two workers, up to six ticks and up to three lease grants.

- An unexpired lease keeps its owner and token until a matching release or expiry.
- Each grant increases the fencing token. Only the active owner can write with the current token.
- `check_lock_order` accepts a shared acquisition order and detects `Lease → Storage → Lease` when one worker reverses it.

In the runtime demo, `AsyncioDriver` supplies `Tick` events with `on_tick`. After worker 1’s lease expires, the machine rejects its stale write and accepts worker 2’s write with token 2.

## Run

From the repository root on Linux:

```bash
cargo build --manifest-path bindings/python/Cargo.toml
cp bindings/python/target/debug/lib_native.so bindings/python/python/spectre/_native.so
PYTHONPATH=bindings/python/python python3 examples/python/distributed_lock/distributed_lock.py
```
