# Spectre

Spectre checks state machines in Rust, Python, and TypeScript. Write the decision logic once, verify it against your rules, then run it with real I/O.

**`Machine` + `Driver` = `Actor`.** The `Machine` decides what should happen. The `Driver` supplies events and performs effects. The `Actor` runs the two together. Verification covers the modeled behavior, not the driver's I/O.

## When to use

Use Spectre when the order of events matters. An exhaustive search checks every reachable state and generated transition in a finite model.

**Good for**

- "An order can never be charged twice." — check what happens when a charge succeeds but the client times out.
- "A revoked user can never write." — check writes queued before revocation but committed after it.
- "Two workers never hold the same lock." — check every ordering of acquire and release attempts.

**Not good for**

- "Make this layout feel cleaner." — “cleaner” has no pass/fail criterion.
- "Map these JSON fields to a table." — a stateless mapping needs no transitions.
- "Smooth out the physics curve." — you can’t enumerate every point on a continuous curve.

## Writing a proof

See the [full walkthrough in Rust, Python, and TypeScript](docs/guide.md).

### 1. Define states and transitions

Enable the `verify` feature on `spectre-fsm` and keep the default `derive` feature. Define a job that can retry or finish:

```rust
use spectre::{HasPhase, Machine, Phase};
use spectre::verify::{Model, RuleSet, VerifyConfig, assert_verified};

#[derive(Clone, Debug)]
enum Event { Retry, Finish }

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Phase)]
enum Job { Running(u8), #[terminal] Done }

impl Machine for Job {
    type State = Job;
    type Event = Event;
    type Effect = ();
    type Ctx = ();
    type Phase = JobPhase;

    fn transition(s: &Job, e: &Event, _ctx: &()) -> (Job, Vec<()>) {
        match (*s, e) {
            (Job::Running(attempts), Event::Retry) if attempts < 2 =>
                (Job::Running(attempts + 1), vec![]),
            (_, Event::Finish) => (Job::Done, vec![]),
            _ => (*s, vec![]),
        }
    }

    fn phase(s: &Self::State) -> Self::Phase { s.phase() }
    fn is_terminal(s: &Self::State) -> bool { s.is_terminal() }
}
```

### 2. State the rules

A job can retry at most twice, and once it finishes, it must stay done.

```rust
let rules = RuleSet::<Job>::new()
    .invariant("retry_limit", |s| {
        if matches!(s, Job::Running(3..)) { Err("too many retries") } else { Ok(()) }
    })
    .terminal_immutable();
```

### 3. Exhaustively verify (and inspect counterexamples)

Check both events from every reachable state and fail the test if the search stops early.

```rust
let model = Model::new((), |_| vec![Event::Retry, Event::Finish], rules);
assert_verified!(model.verify(&Job::Running(0), VerifyConfig::exhaustive(100)), exhaustive);
```

Changing the guard to `attempts <= 2` lets a third retry through:

```text
FAIL [invariant] retry_limit: too many retries
  trace (3 steps):
    1. Retry
    2. Retry
    3. Retry
  state: Running(3)
```

See complete runnable examples in [Rust](examples/rust/concurrent_payments/), [Python](examples/python/concurrent_payments/), and [TypeScript](examples/typescript/concurrent_payments/) (or browse [all examples](examples/README.md)).

### Generated phase diagram

Generated from [`concurrent_payments.rs`](examples/rust/concurrent_payments/concurrent_payments.rs) via `PhaseGraph::to_mermaid()`:

```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> Authorizing: Submit
    Draft --> Cancelled: Cancel
    Authorizing --> Authorizing: AuthFail
    Authorizing --> Captured: AuthOk
    Authorizing --> Cancelled: AuthFail, Cancel
    Captured --> Captured: Refund
    Captured --> Refunded: Refund
    Refunded --> [*]
    Cancelled --> [*]
```

## Features

- **Exhaustive & fuzz verification** — Prove invariants, phase rules, and terminal reachability across every reachable state (`verify`, `can_always_reach_terminal`).
- **[State abstraction](docs/guide.md#state-abstraction)** — Verify protocol state while ignoring raw payloads or IDs (`.state_key(...)`, `ignore`).
- **Zero-overhead runtime** — Connect any verified `Machine` to real async or sync I/O (`Driver`, `Actor`).
- **Counterexamples & lints** — Get minimal failing traces, step-by-step replay, and warnings for dead phases or unused rules (`replay`, `Runner`).
- **Deadlock detection** — Catch lock-acquisition cycles before shipping (`check_lock_order`).
- **Symbolic proofs (`smt`)** — Prove integer bounds over huge ranges by induction without enumerating states (`smt` feature).
- **Diagrams** — Render state graphs straight to Mermaid, Graphviz DOT, or LaTeX (`PhaseGraph`).

## Performance

Measured in CI ([`bench.yml`](.github/workflows/bench.yml)) on standard GitHub-hosted runners (`rustc 1.100.1`, release build):

| Workload | Mode | `ubuntu-latest` (2-core Xeon) | `macos-latest` (5-core M2 Pro) |
| --- | --- | ---: | ---: |
| `large_100k` (105k states) | Exhaustive BFS | 9.58M trans/s (44 ms) | 11.36M trans/s (37 ms) |
| `large_100k_parallel` | Parallel BFS | 11.12M trans/s (38 ms) | 22.76M trans/s (18 ms) |
| `fuzz_stress` | Deterministic fuzzing | 36.84M trans/s | 47.67M trans/s |
| `fuzz_stress_parallel` | Parallel fuzzing | 39.00M trans/s | 39.22M trans/s |
| `order_cap_1e9` (valid) | SMT proof | 4,169 proofs/s (240 µs) | 4,582 proofs/s (218 µs) |

Reproduce locally with `cargo run --release -p spectre-bench --bin bench --features smt`. Rust builds omit the verifier unless you enable `verify` or a feature that requires it.

## Language Support

All three languages use the same compiled Rust verifier core.

| Language | Package | Integration |
| --- | --- | --- |
| Rust | `spectre-fsm` | Native core |
| [Python](bindings/python/README.md) | `spectre-fsm` | In-process PyO3 binding |
| [TypeScript / Node / Bun](bindings/typescript/README.md) | `spectre-fsm` | In-process native binding |

## Docs & Examples

**Guides**

- [Writing proofs](docs/guide.md)
- Verification spec: [Primitives](docs/spec/primitives.md) · [Utilities and diagnostics](docs/spec/utilities.md) · [Guarantees and limits](docs/spec/guarantees.md)
- [Working with coding agents](docs/agents.md)

**Examples**

| Example | Rust | Python | TypeScript |
| --- | --- | --- | --- |
| Concurrent Payments | [Rust](examples/rust/concurrent_payments/concurrent_payments.rs) | [Python](examples/python/concurrent_payments/concurrent_payments.py) | [TypeScript](examples/typescript/concurrent_payments/concurrent_payments.ts) |
| Access Controls | [Rust](examples/rust/access_controls/access_controls.rs) | [Python](examples/python/access_controls/access_controls.py) | [TypeScript](examples/typescript/access_controls/access_controls.ts) |
| Inventory Management (`smt` feature) | [Rust](examples/rust/inventory_management/inventory_management.rs) | — | — |
| HTTP Server | [Rust](examples/rust/http_server/http_server.rs) | — | — |

[Browse all examples](examples/README.md)

[Apache-2.0 license](LICENSE)
