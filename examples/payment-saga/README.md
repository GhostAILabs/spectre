# payment-saga

A payment and refund saga state machine ("No Double-Charge, No Over-Refund") modeled with `spectre-core` and verified with `spectre-verify`.

## What It Models

Tracks a payment across `Draft`, `Authorizing`, `Captured`, `Refunding`, `Refunded`, and `Cancelled`, handling duplicate client submits, retried/late gateway webhooks, partial and full refunds, and terminal cancellation.

## Safety Properties Proven

**Invariants:**
- `charges_at_most_once` — `charges_emitted` never exceeds `1`
- `refund_never_exceeds_captured` — `refunded_cents` (including any in-flight refund) never exceeds `captured_cents`
- `refunded_is_exact` — reaching `Refunded` guarantees `refunded_cents == captured_cents`

**Post-conditions:**
- `no_double_charge` — `Effect::Charge` is only emitted once from `Draft` (`charges_emitted == 0`), never after authorization or capture
- `terminal_immutable` — `Refunded` and `Cancelled` never change state or emit effects

## Run

```bash
cargo run -p payment-saga
cargo test -p payment-saga
```
