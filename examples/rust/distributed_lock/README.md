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

## What Spectre Proves

- An unexpired lease keeps its owner and token until a matching release or expiry.
- Each grant increases the fencing token. Only the active owner can write with the current token.
- `TokioDriver` uses `on_tick` to expire worker 1’s lease. Its stale write is rejected, and worker 2 writes with token 2.

## Verify & Run

From the repository root:

```bash
# Verify the machine
cargo test -p spectre-examples --bin distributed-lock

# Run the production actor demo
cargo run -p spectre-examples --bin distributed-lock
```
