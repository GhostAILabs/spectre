# Systems and network faults

An order service sends one debit request. Can the ledger apply it twice? A local rule counting requests won't catch a duplicate introduced **after** the sender emits its effect. Check the ledger in the combined state instead.

## Compose a checkout

`System` is a machine whose state includes named nodes, in-flight messages, node availability and partitioned links. A route converts a node's effect into destination/event pairs. Delivery is a separate step, so another client can act while a debit is in flight.

The [Rust checkout test](../crates/spectre/tests/system.rs) puts two clients, an order service and a ledger in one system. With the default `derive` feature, wrap the three machine types in a single enum:

```rust
#[derive(Machine)]
enum Service {
    Client(ClientMachine),
    Order(OrderMachine),
    Ledger(LedgerMachine),
}
```

1. `System::<Service>::init_state` pairs node IDs with generated `ServiceState` variants. The two clients share a type but have separate IDs and state.
2. `SystemContext::new` takes node context, a `Network` and a routing function. For example, route an order's debit effect to the ledger as a `ServiceEvent::Ledger`.
3. `System::proof(init, ctx, external, rules)` combines external inputs with network events. Check that the ledger never processes more than two debits for the two orders. Run once on `clean()` and again on `Network::new().duplicate(0.1).max_faults(1)`.

The second run finds a third debit. Balance conservation alone wouldn't catch it: a duplicate can subtract funds and increment the debit count consistently. For a stronger contract, track processed order IDs and assert at most one debit **per ID**.

In [Python](../bindings/python/tests/test_system.py) and [TypeScript](../bindings/typescript/tests/system.test.ts), construct `System(network)` or `new System(network)`, then chain `.node(id, machine)`, `.route(sender, fn)` and `.external(id, events)`. Add rules to the system and call `.verify(...)` as on a single machine.

## Fault profiles

Start with `Network::new()` in Rust, `Network()` in Python or `new Network()` in TypeScript. The default is per-link FIFO with no faults, up to eight messages in flight and no cumulative fault limit.

| Setting | Change to the model |
| --- | --- |
| `drop(rate)` | Remove an in-flight message without delivery. |
| `duplicate(rate)` | Add another copy if the queue has capacity. |
| `reorder(true)` | Deliver out of order. The model sorts the message bag to merge equivalent permutations. This is a switch, not a rate. |
| `crash(rate)` | Take a node down; allow it to restart. |
| `partition(rate)` | Block a pair of nodes from communicating in either direction; allow healing. |
| `max_faults(n)` / `maxFaults(n)` | Bound the total drops, duplications, crashes and partitions on a path. Restarts and heals remain possible after the budget runs out. |
| `max_in_flight(n)` / `maxInFlight(n)` | Reject steps whose routed messages would exceed capacity. This excludes behaviors; it doesn't silently drop excess messages. |

Rates are finite numbers from 0 to 1. **BFS** explores enabled alternatives: `0.01` and `1.0` both enable the same fault. **Fuzzing** uses rates as category weights among available events. A passing sample is not an estimate of production reliability.

Use `spectre::util::network` in Rust or `util.network` in the bindings for these [presets](../crates/spectre/src/util/network.rs):

| Preset | Configuration |
| --- | --- |
| `clean()` | Default FIFO network. |
| `flaky()` | Drop 0.05, duplicate 0.02, reorder enabled. |
| `chaos()` | `flaky()` plus crash 0.01 and partition 0.02. |

Model durable and volatile data explicitly. In the Rust test, `SystemContext::with_on_crash` preserves the ledger balance and debit count but clears a cache flag. The binding equivalents are `.node(id, machine, on_crash=fn)` and `.node(id, machine, { onCrash: fn })`. Check that a restarted ledger still recognizes a previously processed order.

## Lock order

Checkout holds `account` while requesting `ledger`; recovery holds `ledger` while requesting `account`. Each path alone may finish. Together their acquisition orders form a cycle.

Rust's `spectre::concurrency::check_lock_order(init, ctx, events, held, requested, max_states)` explores the machine and adds edges from each held lock to each requested lock for a state/event pair. Supply locks held by the **requesting task**, not every lock in the system.

| API | Require both conditions |
| --- | --- |
| Rust `check_lock_order` | `report.is_ok() && report.is_exhaustive()` |
| Python `check_lock_order` | `report.ok and report.is_exhaustive` |
| TypeScript `checkLockOrder` | `report.ok && report.isExhaustive` |

A cycle can combine mutually exclusive paths. Inspect `report.cycle` before claiming a deadlock. Conversely, an acyclic result rules out circular waits only if the search finished and all blocking acquisitions are modeled. Try a consistent `account`-then-`ledger` order and rerun.

## Cross-language systems

With the `interop` feature, a node in `#[derive(Machine)]` can be a `spectre::interop::Remote<V, Ev, Fx>` backed by a live TypeScript, Python, or external `spectre-worker/v1` subprocess:

```rust
type Client = spectre::interop::Remote<ClientView, ClientEvent, ClientEffect>;

#[derive(Machine)]
enum App {
    Backend(BackendMachine),
    Frontend(Client),
}
```

- **Crash hooks:** pass `|s| ... frontend.crash(rs)` to `SystemContext::with_on_crash` to invoke the worker's `onCrash` / `on_crash` handler.
- **Verification-only semantics:** `Remote`'s `Machine::transition` and `crash` panic on transport or decode errors so verification fails closed instead of silently treating a broken worker as a rejected transition. For fallible callers, use `try_step` and `try_crash`.
- **State identity:** `RemoteState<V>` compares and hashes strictly on the worker's canonical `raw_json()`. `V` can project a subset of fields for invariants while unmodeled worker fields remain preserved; keep volatile counters bounded so the state space stays finite.

See [Cross-language workers](interop.md) for the wire protocol and spawn helpers.

Previous: [Symbolic proofs](smt.md) | Next: [Cross-language workers](interop.md)
