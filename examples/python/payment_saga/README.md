# Payment Saga (Python)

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

## What the model checks

- Only a `Draft` payment can emit `Charge`, and only once.
- Pending and completed refunds together never exceed the captured amount. `Refunded` requires an exact match.
- `Cancelled` and `Refunded` ignore further events and emit no effects.

The example also asks `spectre.verify` to check a deliberately false rule: `Refunded` is unreachable. The counterexample takes four events: `Submit → ChargeSucceeded → RequestRefund(100) → RefundSucceeded`.

## Run

From the repository root on Linux:

```bash
cargo build --manifest-path bindings/python/Cargo.toml
cp bindings/python/target/debug/lib_native.so bindings/python/python/spectre/_native.so
PYTHONPATH=bindings/python/python python3 examples/python/payment_saga/payment_saga.py
```
