# Inventory Management (Python)

A bounded warehouse inventory machine (`0 <= stock <= 10`) verified with exhaustive BFS, plus an off-by-one guard bug that Spectre refutes with a minimal counterexample. (For unbounded 1-billion-unit inductive proofs, see the [Rust `smt` example](../../rust/inventory_management/README.md).)

```mermaid
stateDiagram-v2
    [*] --> Empty
    Empty --> Closed: CloseWarehouse
    Empty --> InStock: Restock
    Full --> Empty: ClearWarehouse
    Full --> InStock: Reserve, Ship
    InStock --> Empty: ClearWarehouse, Reserve, Ship
    InStock --> Full: Restock
    InStock --> InStock: Reserve, Restock, Ship
    Closed --> [*]
```

## What the model checks

- `stock` stays within `0..=10` across `Restock`, `Ship`, `Reserve`, `ClearWarehouse`, and `CloseWarehouse`.
- `Empty` always has `stock == 0`, `Full` always has `stock == 10`, and `Empty` never emits `Dispatched`.
- `Dispatched` is only emitted on `Ship` when `stock > 0` and decrements `stock` by 1.
- `Closed` is terminal and immutable, and every reachable state can reach `Closed`.
- An intentionally buggy `Restock` guard (`stock <= 10`) is refuted with an 11-step counterexample (`stock == 11`).
- Runs the verified machine end-to-end with `MODEL.actor(driver)`.

## Run

From the repository root on Linux:

```bash
cargo build --manifest-path bindings/python/Cargo.toml
cp bindings/python/target/debug/lib_native.so bindings/python/python/spectre/_native.so
PYTHONPATH=bindings/python/python python3 examples/python/inventory_management/inventory_management.py
```
