# Payment Saga (Rust)

A payment can be cancelled before capture. After capture, partial refunds can repeat until the full amount is refunded.

```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> Cancelled: Cancel
    Draft --> Authorizing: Submit
    Authorizing --> Cancelled: ChargeFailed or Cancel
    Authorizing --> Captured: ChargeSucceeded
    Captured --> Refunding: RequestRefund
    Refunding --> Captured: partial refund or failure
    Refunding --> Refunded: remaining balance refunded
```

## What Spectre Proves

- Only a `Draft` payment can emit `Charge`, and only once.
- Pending and completed refunds together never exceed the captured amount. `Refunded` requires an exact match.
- `Cancelled` and `Refunded` ignore further events and emit no effects.
- The Rust tests reject an 80-cent refund after 40 of 100 cents have been refunded.

## Verify & Run

From the repository root:

```bash
# Verify the machine
cargo test -p spectre-examples --bin payment-saga

# Run the production actor demo
cargo run -p spectre-examples --bin payment-saga
```
