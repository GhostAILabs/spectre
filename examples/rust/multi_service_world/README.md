# Multi-Service World (Rust)

A 2-service distributed contention world (**Service A** and **Service B**) competing for a shared store protected by a lease manager issuing monotonic fencing tokens under process pauses (GC / network partitions), crashes, delayed in-flight writes, and duplicate deliveries.

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Leased: AcquireLease
    Leased --> Idle: Crash, ReleaseLease
    Leased --> Leased: Crash, SyncView
    Leased --> SplitBrainRisk: DelayWrite, Pause
    Leased --> Committed: Crash, ReleaseLease, Write
    Leased --> Converged: ReleaseLease
    SplitBrainRisk --> Idle: Crash
    SplitBrainRisk --> Leased: Crash, DeliverDelayed, Write
    SplitBrainRisk --> SplitBrainRisk: AcquireLease, Crash, DelayWrite, +6 more
    SplitBrainRisk --> Committed: Crash, DeliverDelayed, Write
    SplitBrainRisk --> Converged: DeliverDelayed
    Committed --> Leased: AcquireLease
    Committed --> Committed: Crash, SyncView
    Committed --> Converged: SyncView
    Converged --> Leased: AcquireLease
    Converged --> Committed: Crash
```

*Generated from [`multi_service_world.rs`](multi_service_world.rs) via `PhaseGraph::to_mermaid()`.*

## What the model checks

- **Part 1 (Buggy — no fencing token check):** Exhaustive BFS finds the exact 5-step split-brain / stale-overwrite counterexample:
  1. `AcquireLease(A)` — Service A acquires lease 1 (`token = 1`).
  2. `Pause(A)` — Service A pauses (GC / partition); its lease expires while A retains `token = 1`.
  3. `AcquireLease(B)` — Service B acquires lease 2 (`token = 2`).
  4. `Write(B)` — Service B commits with `token = 2`.
  5. `Write(A)` — Stale Service A wakes up and overwrites Service B's newer write (`store.last_token` drops from `2` to `1`).
- **Part 2 (Fixed — monotonic fencing token + convergence):**
  - **Safety:** `store.last_token` is strictly monotonic, no stale write can overwrite a higher-token commit, `Committed` is only emitted on strictly newer tokens, and `RejectedStale` never mutates the store.
  - **Convergence Reachability / Recoverability (`can_always_reach`):** From every reachable state — despite arbitrary pauses, crashes, lease expirations, delayed/duplicate deliveries, and retries — there is always a finite recovery path where both services' views converge to the same consistent committed store state (no deadlock or irrecoverable split-brain).

## Verify & Run

From the repository root:

```bash
cargo test -p spectre-examples --bin multi-service-world
cargo run -p spectre-examples --bin multi-service-world
```
