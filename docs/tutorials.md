# Five runnable examples

Run commands from the repository root. Choose one language per example. Rust uses the workspace. For Python and TypeScript, build the local bindings first. On Linux:

```sh
cargo build --manifest-path bindings/python/Cargo.toml
cp bindings/python/target/debug/lib_native.so bindings/python/python/spectre/_native.so
export PYTHONPATH="$PWD/bindings/python/python"

(cd bindings/typescript && npm run build)
```

See [getting started](getting-started.md#install) for other installation options. Some examples deliberately verify a broken machine. An expected counterexample is part of a successful test.

## 1. Access controls: check the action, not just the role

[Rust](../examples/rust/access_controls/access_controls.rs) · [Python](../examples/python/access_controls/access_controls.py) · [TypeScript](../examples/typescript/access_controls/access_controls.ts)

```sh
cargo test -p spectre-examples --bin access-controls
python3 examples/python/access_controls/access_controls.py
bun run examples/typescript/access_controls/access_controls.ts
```

1. Find the handlers for `Read` and `Write`. A viewer and an editor can both read. Only an editor should emit `WriteOk`.
2. Follow `LoginViewer → Write`. A faulty handler could approve the write without changing the role. Compare the rule forbidding role escalation with the rule forbidding the effect. Only the latter catches this [two-step mistake](../README.md#simple-example).
3. Check which events the generator still offers after revocation. Removing all of them would make the terminal-state check pass without testing a late request.

## 2. HTTP server: keep the right partial input

[Rust](../examples/rust/http_server/http_server.rs) · [Python](../examples/python/http_server/http_server.py) · [TypeScript](../examples/typescript/http_server/http_server.ts)

```sh
cargo test -p spectre-examples --bin http-server
python3 examples/python/http_server/http_server.py
bun run examples/typescript/http_server/http_server.ts
```

1. Trace a request across multiple reads. A read can end halfway through a header, not just at a line boundary.
2. Find the [state key](verification.md#state-abstraction). It keeps partial-line classifications, header flags and lengths. Keeping only the parser phase could merge two prefixes that handle the same next bytes differently and hide a missing `Host` check.
3. Compare the split-line regression with the fragmented TCP test. The proof uses a four-byte body limit; the running server allows 1,024. The socket test exercises the driver, not every larger body.

For a live server, use `cargo run -p spectre-examples --bin http-server` or append `--serve` to a binding command above.

## 3. Inventory management: break the capacity guard

[Rust](../examples/rust/inventory_management/inventory_management.rs) · [Python](../examples/python/inventory_management/inventory_management.py) · [TypeScript](../examples/typescript/inventory_management/inventory_management.ts)

```sh
cargo run -p spectre-examples --all-features --bin inventory-management
python3 examples/python/inventory_management/inventory_management.py
bun run examples/typescript/inventory_management/inventory_management.ts
```

Compare the correct and buggy restock guards. `stock <= limit` allows one more unit when the warehouse is already full. Rust uses [SMT induction](smt.md) to check a billion-unit limit. Inspect the failing pre-state and the single increment. Python and TypeScript use bounded inventory and exhaustive BFS instead: count the restocks in the failure trace, then find the separate rule checking when dispatch is allowed.

## 4. Concurrent payments: separate protocol and accounting

[Rust](../examples/rust/concurrent_payments/concurrent_payments.rs) · [Python](../examples/python/concurrent_payments/concurrent_payments.py) · [TypeScript](../examples/typescript/concurrent_payments/concurrent_payments.ts)

```sh
cargo test -p spectre-examples --all-features --bin concurrent-payments
python3 examples/python/concurrent_payments/concurrent_payments.py
bun run examples/typescript/concurrent_payments/concurrent_payments.ts
```

1. Follow submission, authorization and cancellation. Compare a repeated submission with a provider failure that permits a retry. The Rust double-charge test injects two charge effects on one step. A correct final balance cannot excuse the extra effect.
2. Inspect the [lock-order check](systems.md#lock-order) separately. Changing the acquisition order can introduce a cycle without changing any amounts.
3. Compare the symbolic balance bounds with conservation across available, reserved and settled funds. `BuiltIn` can prove the bounds but returns `Unknown` on the relation here. With Z3 and cvc5 available, compare the conservation proof with the buggy settlement that permits spending more than was reserved. In Rust, set `SPECTRE_REQUIRE_Z3=1` and `SPECTRE_REQUIRE_CVC5=1` to require both external runs.

## 5. Multi-service world: reject a stale writer

[Rust](../examples/rust/multi_service_world/multi_service_world.rs) · [Python](../examples/python/multi_service_world/multi_service_world.py) · [TypeScript](../examples/typescript/multi_service_world/multi_service_world.ts)

```sh
cargo test -p spectre-examples --bin multi-service-world
python3 examples/python/multi_service_world/multi_service_world.py
bun run examples/typescript/multi_service_world/multi_service_world.ts
```

Read the five-step failure from the store's perspective: A acquires a lease, A pauses, B acquires a newer lease, B writes, then A writes with its old token. The buggy store accepts A's stale value. The fixed store checks fencing tokens at the point of commitment. Check the separate reachability rule: a recovery path to convergence exists, but a scheduler need not take it.

### Compare with System and Network

The world example puts both services, leases, delayed messages and storage in **one explicit machine**. To see [composition](systems.md) instead, run the separate [Rust](../crates/spectre/tests/system.rs), [Python](../bindings/python/tests/test_system.py) or [TypeScript](../bindings/typescript/tests/system.test.ts) system tests:

```sh
cargo test -p spectre-fsm --features verify --test system
python3 -m unittest discover -s bindings/python/tests -p test_system.py
bun test bindings/typescript/tests/system.test.ts
```

Find the clean checkout and then the duplicate debit. Compare the two defenses: a fencing token distinguishes newer writers from stale ones; an idempotency key distinguishes a new request from a repeat.

Previous: [Systems](systems.md) | Next: [Working with coding agents](agents.md)
