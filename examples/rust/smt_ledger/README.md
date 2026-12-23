# SMT Ledger & Risk Ceiling (Rust, `smt` + Z3)

Demonstrates when to reach for symbolic SMT induction (`backend::Z3`) over explicit-state BFS or per-variable interval refinement. Uses `Z3::ensure_installed()` so anyone can run it in one command — if `z3` is not already on `PATH`, Spectre automatically downloads, SHA-256-verifies, and caches the pinned official Z3 binary.

## What the model checks

1. **Unbounded Ledger Conservation (`available + reserved + settled == total_deposited`):** Proves conservation of money across `deposit`, `reserve`, `settle`, and `release` for balances and arbitrary transfer amounts up to `$10,000,000,000.00` (`10^12` cents — over `10^24` states, impossible for BFS and inconclusive for per-variable interval refinement, proved by Z3 in milliseconds).
2. **Linear Risk-Score Ceiling (`3 * failed_logins + 5 * flagged_transfers <= 100`):** Proves a weighted linear risk model never breaches its safety ceiling across `record_failed_login`, `record_flagged_transfer`, and `cool_down`.
3. **Concrete Counterexample on a Buggy Transition:** Omits the `reserved >= amount` guard on `settle_unguarded` and prints Z3's exact concrete counterexample assignment showing how the bound breaks.

## Verify & Run

From the repository root:

```bash
cargo run -p spectre-examples --features smt --bin smt-ledger
cargo test -p spectre-examples --features smt --bin smt-ledger
```
