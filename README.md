# Spectre

A state-machine-driven framework for verifiable programs.

Spectre separates **pure business logic** (states, events, transitions, effects, and guarantees) from I/O, runners, and persistence—so humans stay in control of what a system is allowed to do while tooling and AI can safely handle the surrounding plumbing.

## Status

**v0.1 — Backend Core (`spectre-core`)**

Currently includes the core transition primitive (`Machine` and `Outcome`). Rules, verification (bounded exploration, seeded fuzzing, structural checks), and language bindings will be layered on top in separate crates.

## Workspace

- `crates/spectre-core` — Core `Machine` trait and `Outcome` (`To`, `Stay`, `Reject`) types
- `SPEC.md` — Backend core specification

## Quick Example

```rust
use spectre_core::{Machine, Outcome};

// Pure transition: (&State, &Event, &Ctx) -> Outcome<State, Effect>
Outcome::to(OrderState::Charging { amount_cents, attempt: 1 })
    .emit(OrderEffect::ChargePayment { amount_cents, attempt: 1 })
```

See [`crates/spectre-core/tests/order_machine.rs`](crates/spectre-core/tests/order_machine.rs) for a full example with explicit in-flight states, effect failure handling, retries, and idempotent duplicates.

## Development

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```
