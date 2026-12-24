# Concurrent Payments (Rust)

Payment and refund state machine built with `Machine` + `Actor`, paired with unbounded-length SMT inductive proofs (`BuiltIn`, `Z3`, `Cvc5`). Emits real `PaymentEffect::Lock(...)` acquisitions (`Account`, `Ledger`, `Audit`) so protocol invariants, deadlock-free lock ordering, and $10B ledger conservation are all verified on the same payment domain.

```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> Authorizing: Submit
    Draft --> Cancelled: Cancel
    Authorizing --> Authorizing: AuthFail
    Authorizing --> Cancelling: Cancel
    Authorizing --> Captured: AuthOk
    Authorizing --> Cancelled: AuthFail
    Cancelling --> Cancelling: VoidFailed
    Cancelling --> Captured: AuthOk
    Cancelling --> Cancelled: VoidSucceeded
    Captured --> Captured: Refund
    Captured --> Refunded: Refund
    Refunded --> [*]
    Cancelled --> [*]
```

*Generated from [`concurrent_payments.rs`](concurrent_payments.rs) via `PhaseGraph::to_mermaid()`.*

## What the model checks

### Part 1 — Exhaustive BFS (`Verifier::verify`)
- Refunded amount never exceeds the captured amount.
- Authorization attempts never exceed `MAX_ATTEMPTS`.
- At most one `Charge` effect is emitted per transition, and only on `Submit` from `Draft` or `AuthFail` retry from `Authorizing`.
- Cancelling an in-flight authorization (`Cancel` in `Authorizing`) transitions to non-terminal `Cancelling` and emits a compensating `Void` effect; `VoidSucceeded` finishes in `Cancelled` (no effects), `VoidFailed` retries `Void`, and a late `AuthOk` settles into `Captured`.
- Every reachable state can reach `Refunded` or `Cancelled` (`can_always_reach_terminal`), and terminal states are immutable.
- Lock acquisitions emitted by `PaymentMachine` strictly follow `Account < Ledger < Audit` in the same exhaustive verification pass.

### Part 2 — Unbounded-Length SMT Inductive Proof (`SmtProof`)
- Zero-install `BuiltIn` proves $10B per-variable balance bounds by interval refinement (offline-safe).
- `Z3` and `Cvc5` prove the relational conservation invariant `available + reserved + settled == total_deposited` across $10B balances for unbounded execution lengths, and refute an unguarded `settle_unguarded` transition with a concrete relational counterexample (runs automatically when `z3`/`cvc5` is available, or enforced with `SPECTRE_REQUIRE_Z3=1` / `SPECTRE_REQUIRE_CVC5=1`).

## Verify & Run

From the repository root:

```bash
cargo test -p spectre-examples --features smt --bin concurrent-payments
cargo run -p spectre-examples --features smt --bin concurrent-payments
```
