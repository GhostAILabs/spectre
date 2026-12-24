# Concurrent Payments (Python)

A payment can be cancelled before capture. After capture, partial refunds can repeat until the full amount is refunded.

```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> Cancelled: Cancel
    Draft --> Authorizing: Submit
    Authorizing --> Cancelled: ChargeFailed
    Authorizing --> Cancelling: Cancel
    Authorizing --> Captured: ChargeSucceeded
    Cancelling --> Cancelling: VoidFailed
    Cancelling --> Captured: ChargeSucceeded
    Cancelling --> Cancelled: VoidSucceeded
    Captured --> Refunding: RequestRefund
    Refunding --> Captured: partial refund or failure
    Refunding --> Refunded: remaining balance refunded
```

## What the model checks

### Part 1 — Exhaustive BFS (`spectre.Machine`)
- Only a `Draft` payment can emit `Charge`, and only once.
- Pending and completed refunds together never exceed the captured amount. `Refunded` requires an exact match.
- `Cancelled` and `Refunded` ignore further events and emit no effects.
- Runs the verified machine end-to-end with `MODEL.actor(driver)`.

### Part 2 — Unbounded-Length SMT Inductive Proof (`spectre.SmtProof`)
- Zero-install `BuiltIn` proves $10B per-variable balance bounds by interval refinement (offline-safe).
- `Z3` and `Cvc5` prove the relational conservation invariant `available + reserved + settled == total_deposited` over $10B balances and refute an unguarded `settle_unguarded` transition (runs automatically when `z3`/`cvc5` is available, or enforced with `SPECTRE_REQUIRE_Z3=1` / `SPECTRE_REQUIRE_CVC5=1`).

## Run

From the repository root on Linux:

```bash
cargo build --manifest-path bindings/python/Cargo.toml
cp bindings/python/target/debug/lib_native.so bindings/python/python/spectre/_native.so
PYTHONPATH=bindings/python/python python3 examples/python/concurrent_payments/concurrent_payments.py
```
