# Concurrent Payments (Rust)

Payment and refund state machine built with `Machine` + `Actor`. Emits real `PaymentEffect::Lock(...)` acquisitions (`Account`, `Ledger`, `Audit`) so both protocol invariants and deadlock-free lock ordering are verified against the same state machine.

```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> Authorizing: Submit
    Draft --> Cancelled: Cancel
    Authorizing --> Authorizing: AuthFail
    Authorizing --> Captured: AuthOk
    Authorizing --> Cancelled: AuthFail, Cancel
    Captured --> Captured: Refund
    Captured --> Refunded: Refund
    Refunded --> [*]
    Cancelled --> [*]
```

*Generated from [`concurrent_payments.rs`](concurrent_payments.rs) via `PhaseGraph::to_mermaid()`.*

## What the model checks

- Refunded amount never exceeds the captured amount.
- Authorization attempts never exceed `MAX_RETRIES`.
- Payments are never double-charged.
- Every reachable state can reach `Refunded` or `Cancelled` (`can_always_reach_terminal`), and terminal states are immutable.
- Concurrent workers acquiring locks emitted by `PaymentMachine` strictly follow `Account -> Ledger -> Audit` with zero deadlock cycles (`check_lock_order_report`).

## Verify & Run

From the repository root:

```bash
cargo test -p spectre-examples --bin concurrent-payments
cargo run -p spectre-examples --bin concurrent-payments
```
