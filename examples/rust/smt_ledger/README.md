# Escrow & Fraud-Guard Ledger (BFS + Inductive SMT with Z3 & cvc5)

Demonstrates how a production engineering team combines **exhaustive BFS** on a real Spectre `Machine` with **relational SMT proofs unbounded in execution length (all balances up to $10B)** (`smt::backend::Z3` and `smt::backend::Cvc5`) over the same domain. Uses `Z3::ensure_installed()` and `Cvc5::ensure_installed()` so anyone can run it in one command — if `z3` or `cvc5` is not already on `PATH`, Spectre automatically downloads, SHA-256-verifies, and caches the pinned official binaries.

## What the example checks

### Part A — Exhaustive BFS on `EscrowMachine`
- Real `Machine` with phases `Open`, `HoldActive`, `Settled` (`#[terminal]`), and `Frozen` (`#[terminal]`), events `PlaceHold`, `ReleaseHold`, `SettleHold`, `RecordFailedAuth`, `RecordFlaggedTransfer`, `CoolDown`, and effects `PostLedgerEntry` and `FreezeAccount`.
- `Model::new(...).verify(10_000).assert_ok()` proves:
  - Conservation of funds and phase-to-balance alignment across all 4 reachable phases.
  - `Settled` and `Frozen` are immutable terminals (`terminal_immutable()`).
  - Every `PostLedgerEntry` matches a valid hold/release/settle balance delta, and `FreezeAccount` is emitted only when entering `Frozen`.
  - Liveness: every reachable state can always reach a terminal (`can_always_reach_terminal()`).

### Part B — Inductive Symbolic SMT (`Z3` & `Cvc5`)
1. **Ledger Conservation (unbounded in execution length, all balances up to $10B: `available + reserved + settled == total_deposited`):** Proves conservation of money across `deposit`, `place_hold`, `settle_hold`, and `release_hold` for balances and arbitrary transfer amounts up to `$10,000,000,000.00` (`10^12` cents — over `10^24` states, impossible for BFS and inconclusive for per-variable interval refinement, proved by both Z3 and cvc5 in milliseconds).
2. **Linear Fraud-Risk Ceiling (`3 * failed_auths + 5 * flagged_transfers <= 100`):** Proves the weighted linear risk model never breaches `RISK_CEILING` before `FreezeAccount` across `record_failed_auth`, `record_flagged_transfer`, and `cool_down`.
3. **Concrete Relational Counterexample on a Buggy Transition:** Omits the `reserved >= amount` guard on `settle_unguarded` (guarded on interior `available` values so corner sampling alone cannot find it) and prints exact concrete counterexample assignments produced directly by Z3 and cvc5.

## Verify & Run

From the repository root:

```bash
cargo run -p spectre-examples --features smt --bin smt-ledger
cargo test -p spectre-examples --features smt --bin smt-ledger
```
