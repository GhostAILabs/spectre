# Multi-Service World (Python)

A 2-service distributed contention world (**Service A** and **Service B**) competing for a shared store protected by a lease manager issuing monotonic fencing tokens under process pauses (GC / network partitions), crashes, delayed in-flight writes, and duplicate deliveries.

## What the model checks

- **Part 1 (Buggy — no fencing token check):** Exhaustive BFS finds the exact 5-step split-brain / stale-overwrite counterexample:
  `AcquireLease(A) -> Pause(A) -> AcquireLease(B) -> Write(B) -> Write(A)` (`store.last_token` drops from `2` to `1`).
- **Part 2 (Fixed — monotonic fencing token + convergence):**
  - **Safety:** `store.last_token` is strictly monotonic, no stale write overwrites a higher-token commit, `Committed` is only emitted on strictly newer tokens, and `RejectedStale` never mutates the store.
  - **Convergence Reachability / Recoverability (`can_always_reach`):** From every reachable state — despite arbitrary pauses, crashes, lease expirations, delayed/duplicate deliveries, and retries — there is always a finite recovery path where both services' views converge to the same consistent committed store state (no deadlock or irrecoverable split-brain).
- Runs the verified machine end-to-end with `FENCED_MODEL.actor(driver)`.

## Run

From the repository root on Linux:

```bash
cargo build --manifest-path bindings/python/Cargo.toml
cp bindings/python/target/debug/lib_native.so bindings/python/python/spectre/_native.so
PYTHONPATH=bindings/python/python python3 examples/python/multi_service_world/multi_service_world.py
```
