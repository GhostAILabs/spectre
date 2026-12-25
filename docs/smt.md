# Symbolic proofs with SMT

A warehouse can hold a billion units. Testing only an empty and a full warehouse misses intermediate cases; adding one unit at a time with BFS is expensive. Instead, ask whether **any** valid stock level can become invalid in one step.

Use [BFS](verification.md) for concrete event sequences, effect checks and routes to a target. Use `SmtProof` for inductive state invariants over large integer domains. The two checks answer different questions and can share the same step logic.

## Build the warehouse proof

Enable the Rust `smt` feature and keep the default `derive` feature for these derives. Follow the [warehouse implementation](../examples/rust/inventory_management/inventory_management.rs):

1. Derive `SmtState` on a named-field struct with `stock: smt::U64`. Derive `SmtEvent` on the event enum so extraction can enumerate the variants. For a finite-valued field such as a status, derive `SmtEnum` on a unit enum and store `smt::Enum<Status>`.
2. Implement `Symbolic::step` using symbolic comparisons, arithmetic and `smt::when` (or `when_with` for effects). For `Restock`, guard the increment with `s.stock.lt(MAX_STOCK)`. A concrete branch on a symbolic number can't describe both outcomes.
3. In `Machine::transition`, return `smt::run(Self::step(s, e))`. The actor and BFS run this step concretely. The prover extracts `Symbolic::step`; it won't check extra logic you put only in `transition`.
4. Supply the initial state and the upper bound. The fixed-width `U64` type already contributes its representable range as a proof obligation.

```rust
use spectre::smt::{self, SmtProof, backend::BuiltIn};

let init = WarehouseState { stock: smt::U64::new(0) };
let report = SmtProof::for_machine::<WarehouseMachine>(&init)
    .invariant("capacity", |s| s.stock.le(MAX_STOCK))
    .verify::<BuiltIn>();
report.assert_ok();
```

Run `cargo run -p spectre-examples --all-features --bin inventory-management` from the repository root. The second proof deliberately permits restocking at capacity. The solver can refute it with `stock = 1_000_000_000` without producing a billion-event trace.

In the bindings use `SmtProof.for_machine` ([Python](../examples/python/concurrent_payments/concurrent_payments.py)) or `SmtProof.forMachine` ([TypeScript](../examples/typescript/concurrent_payments/concurrent_payments.ts)). Declare symbolic events separately from concrete BFS samples. Keep data read by symbolic steps in supported types, such as `smt.U64` or `smt.Bool`, not opaque application metadata.

## What induction checks

Let `I` include the declared invariants and type bounds. The proof checks:

- **Base:** Every permitted initial assignment satisfies `I`.
- **Step:** For each guarded transition, if `I` and the guard hold before the step, `I` holds after the update.

Together these cover any finite number of modeled steps. Unlike an explicit search, the step starts from **any** assignment satisfying `I`, even an unreachable one. For example, if settlement only works when reserved funds cover the amount, inspect both the settlement guard and the invariants connecting reserved and available balances.

`assume(name, predicate)` here constrains **state** at initialization and in each transition's pre-state. Unlike an invariant, it need not be preserved by the step. Record why the environment guarantees it and inspect `report.assumptions`. Never assume the very property you want the machine to maintain.

## Choose a backend

| Rust backend in `spectre::smt::backend` | Use it for |
| --- | --- |
| `BuiltIn` | Pure Rust boundary checks and interval refinement. Start here for independent bounds such as stock capacity. |
| `Z3` | External solver for relations such as `available + reserved + settled == total_deposited`. |
| `Cvc5` | Another external SMT solver for the same symbolic obligations. Use it to cross-check a result or try an unresolved query. |

For external runs, provide the executables or install pinned releases with the workspace helper crate `spectre-smt-install`: `spectre_smt_install::ensure_z3(Z3::cached_binary_path()).map(Z3::with_binary)` and `ensure_cvc5(Cvc5::cached_binary_path()).map(Cvc5::with_binary)` (`ensure_installed()` in Python, `ensureInstalled()` in TypeScript). Pass a backend instance and `SmtConfig::default().with_timeout(Duration::from_secs(5))` to Rust's `verify_with` to bound solver time.

## Read the result

| Outcome | Next action |
| --- | --- |
| `Proved` | Review assumptions, event coverage and whether production uses the same step. |
| `Counterexample` | Inspect `format_pretty()`. In Rust, `phase` is an `SmtPhase` (`Base` or `Step(transition)`); the bindings report the same value as `"base"` / `"step:<transition>"`. A base failure concerns initialization. For `is_inductive_step()`, check whether the pre-state is reachable. Fix the transition if so; otherwise strengthen the invariant with a fact you can also prove. |
| `Unknown` | The backend couldn't decide. Try a relational solver, simplify the obligation or adjust the timeout. Fuzzing can find a bug but cannot finish the proof. |
| `Vacuous` | No initial assignment satisfies the initial constraints and assumptions. Remove the contradiction and rerun. |

Only `Proved` passes the SMT report's `assert_ok()` (`assertOk()` in TypeScript).

Previous: [Explicit-state verification](verification.md) | Next: [Systems](systems.md)
