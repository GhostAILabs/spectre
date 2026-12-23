# Distributed Lock (Rust)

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

In the runtime demo, `TokioDriver` supplies `Tick` events with `on_tick`. After worker 1’s lease expires, the machine rejects its stale write and accepts worker 2’s write with token 2.

## Verify & Run

From the repository root:

```bash
# Verify the machine
cargo test -p spectre-examples --bin distributed-lock

# Run the standalone Actor and TokioDriver demos
cargo run -p spectre-examples --bin distributed-lock
```
