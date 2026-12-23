# Inventory Management (Rust, `smt`)

Symbolic inductive proof of warehouse stock bounds (`0 <= stock <= 1_000_000_000`) using Spectre's zero-dependency `smt` feature. Proves invariants over a billion-unit range by induction without enumerating states, and includes an off-by-one bug proof showing an immediate boundary counterexample.

## What the model checks

- `stock` stays within `0..=1_000_000_000` across `restock`, `ship`, `reserve`, and `clear_warehouse` (proved via `interval-refinement`).
- An intentionally buggy `restock` missing its upper-bound guard is refuted immediately with a concrete counterexample (`stock = 1_000_000_000`).

## Verify & Run

From the repository root:

```bash
cargo test -p spectre-examples --features smt --bin inventory-management
cargo run -p spectre-examples --features smt --bin inventory-management
```
