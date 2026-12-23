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
- Authorization attempts never exceed `MAX_ATTEMPTS`.
- At most one `Charge` effect is emitted per transition, and only on `Submit` from `Draft` or `AuthFail` retry from `Authorizing`.
- Cancelling an in-flight authorization (`Cancel` in `Authorizing`) emits a compensating `Void` effect for the authorized amount.
- Every reachable state can reach `Refunded` or `Cancelled` (`can_always_reach_terminal`), and terminal states are immutable.
- Lock acquisitions emitted by `PaymentMachine` strictly follow `Account < Ledger < Audit` in the same exhaustive verification pass.

## Verify & Run

From the repository root:

```bash
cargo test -p spectre-examples --bin concurrent-payments
cargo run -p spectre-examples --bin concurrent-payments
```
