# Distributed Lock (TypeScript)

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
- `checkLockOrder` accepts a shared acquisition order and detects `Lease → Storage → Lease` when one worker reverses it.

The example also checks a deliberately false ban on all writes. Two events disprove it: `Acquire`, then `Write` with the owner’s current token.

## Run

From the repository root on Linux:

```bash
cargo build --manifest-path bindings/typescript/Cargo.toml
cp bindings/typescript/target/debug/libspectre_js.so bindings/typescript/spectre_js.node
bun run examples/typescript/distributed_lock/distributed_lock.ts
```
