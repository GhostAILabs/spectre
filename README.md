# Spectre

[![CI](https://github.com/GhostAILabs/spectre/actions/workflows/ci.yml/badge.svg)](https://github.com/GhostAILabs/spectre/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/spectre-fsm.svg?include_prereleases)](https://crates.io/crates/spectre-fsm) [![PyPI](https://img.shields.io/pypi/v/spectre-fsm.svg?include_prereleases)](https://pypi.org/project/spectre-fsm/) [![npm](https://img.shields.io/npm/v/spectre-fsm/alpha.svg)](https://www.npmjs.com/package/spectre-fsm) [![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Spectre tests the same state machine you run in production. Give it a starting state, possible events and rules to check. The Rust verifier explores reachable states and shows the sequence of events that breaks a rule.

[Write your first proof](docs/guide.md) · [Python](bindings/python/README.md) · [TypeScript](bindings/typescript/README.md) · [All docs](docs/README.md)

```toml
[dependencies]
spectre-fsm = { version = "0.0.1-alpha.3", features = ["verify"] } # MSRV 1.85; omit features for runtime-only
```

Install **`spectre-fsm`** on crates.io, PyPI or npm. The `spectre` packages are unrelated. Prebuilt Python wheels and Node addons ship for Linux (x64 & arm64, glibc & Alpine/musl), macOS (arm64), and Windows (x64). On other platforms, build the bindings from source or use the pure JavaScript runtime without native verification.

## [Core primitives](docs/spec/primitives.md#core-primitives)

- **Runtime:** `Machine` computes the next state and effects without I/O. `Driver` supplies events and handles effects. `Actor` pairs the machine with an optional driver. `System` + `Network` compose multiple named machines over a deterministic network (FIFO or unreliable, with optional drops, duplicates, reordering, crashes, and partitions). Step synchronously and inspect `StepOutcome.accepted`, or attach a driver and await the actor.
- **Explicit-state verification:** Rust's `spectre::verify::Proof` and the bindings' `machine.verify()` check concrete states and steps.
- **Symbolic verification:** `SmtProof::for_machine` (`SmtProof.for_machine` in Python, `SmtProof.forMachine` in TypeScript) derives inductive proofs directly from your dual-mode `Machine` (`smt::*` types) with no duplicated transition logic. The Rust `smt` feature includes `verify`.

## The job that retried three times

A worker allows two retries. The first two work, so the happy-path test passes. What happens if the queue delivers one more `Retry`? Spectre prints the sequence that breaks the rule:

```text
FAIL [invariant] retry_limit: too many retries
  init: Running(0) [phase: Running]
  1. Retry -> Running(1) [phase: Running]
  2. Retry -> Running(2) [phase: Running]
  3. Retry -> Running(3) [phase: Running]  <-- violated `retry_limit`
```

The counter records retries **already taken**. Fix the guard:

```diff
- (Job::Running(attempts), Event::Retry) if attempts <= 2 =>
+ (Job::Running(attempts), Event::Retry) if attempts < 2 =>
```

Save as `tests/retry.rs` and run `cargo test --test retry`:

```rust
use spectre::{Machine, Phase};
use spectre::verify::{RuleSet, Proof, VerifyResultExt};

#[derive(Clone, Debug)]
enum Event { Retry, Finish }

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Phase)]
enum Job { Running(u8), #[terminal] Done }

impl Machine for Job {
    type State = Job;
    type Event = Event;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &Job, e: &Event, _ctx: &()) -> Option<(Job, Vec<()>)> {
        match (*s, e) {
            (Job::Running(attempts), Event::Retry) if attempts < 2 =>
                Some((Job::Running(attempts + 1), vec![])),
            (_, Event::Finish) => Some((Job::Done, vec![])),
            _ => None,
        }
    }
}

#[test]
fn retries_are_bounded() {
    let rules = RuleSet::<Job>::new()
        .invariant("retry_limit", |s| {
            if matches!(s, Job::Running(3..)) { Err("too many retries") } else { Ok(()) }
        })
        .terminal_immutable();
    let proof = Proof::new(Job::Running(0), |_| vec![Event::Retry, Event::Finish], rules);
    let report = proof.verify(100).assert_ok();
    assert!(report.exhaustive);
}
```

**Pass: 4 reachable states, 6 accepted transitions.** Spectre checks both events in every state, including `Done`. The machine rejects a third retry and never reopens a finished job. `.assert_ok()` fails on a broken rule, an incomplete search or any lint warning.

In production, a `Driver` supplies events and performs effects. An `Actor` runs it with the same `Machine`. Test the driver's I/O separately: verification checks which effects the machine requests, not whether the driver delivers them.

## Languages & Capabilities

| Capability | Rust | Python | TypeScript |
| --- | --- | --- | --- |
| Exhaustive BFS & minimal counterexample shrinking | ✅ | ✅ | ✅ |
| Multi-machine `System` + `Network` fault injection | ✅ | ✅ | ✅ |
| Invariants, pre/postconditions, effect rules & liveness | ✅ | ✅ | ✅ |
| Runtime `Actor` + `Driver` & lock-order verification | ✅ | ✅ | ✅ |
| SMT inductive proofs (`BuiltIn`, `Z3`, `Cvc5`) | ✅ (`features = ["smt"]`) | ✅ | ✅ |
| Prebuilt distribution | crates.io source | Linux (x64/arm64, glibc & musl), macOS arm64 & Windows x64 wheels | Linux (x64/arm64, glibc & musl), macOS arm64 & Windows x64 `.node` addons |

## Examples

| Example | Rust | Python | TypeScript |
| --- | --- | --- | --- |
| Multi-Service World | [Rust](examples/rust/multi_service_world/multi_service_world.rs) | [Python](examples/python/multi_service_world/multi_service_world.py) | [TypeScript](examples/typescript/multi_service_world/multi_service_world.ts) |
| Concurrent Payments (BFS + SMT) | [Rust (`smt`)](examples/rust/concurrent_payments/concurrent_payments.rs) | [Python](examples/python/concurrent_payments/concurrent_payments.py) | [TypeScript](examples/typescript/concurrent_payments/concurrent_payments.ts) |
| Access Controls | [Rust](examples/rust/access_controls/access_controls.rs) | [Python](examples/python/access_controls/access_controls.py) | [TypeScript](examples/typescript/access_controls/access_controls.ts) |
| HTTP Server | [Rust](examples/rust/http_server/http_server.rs) | [Python](examples/python/http_server/http_server.py) | [TypeScript](examples/typescript/http_server/http_server.ts) |
| Inventory Management | [Rust (`smt`)](examples/rust/inventory_management/inventory_management.rs) | [Python](examples/python/inventory_management/inventory_management.py) | [TypeScript](examples/typescript/inventory_management/inventory_management.ts) |

**Exhaustive BFS + Symbolic SMT (Rust, Python & TypeScript):** Explicit-state BFS (`verify`) checks protocol control flow, effect contracts, terminal immutability, lock order, and liveness across concrete reachable states. When a domain involves large numeric state spaces (such as ledger balances up to $10B), derive an inductive proof directly from the same machine with `SmtProof::for_machine` (Rust `features = ["smt"]`, `SmtProof.for_machine` in Python, `SmtProof.forMachine` in TypeScript) for unbounded execution lengths: `BuiltIn` proves per-variable bounds with zero dependencies, while `Z3` and `Cvc5` prove relational invariants such as `available + reserved + settled == total_deposited` (with SHA-256-verified `ensure_installed()` / `ensureInstalled()` auto-install, or implement `SmtBackend` in Rust for another SMT-LIB2 solver).

`PhaseGraph::to_mermaid()` turns the Rust payments example into this diagram:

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

## Performance

[GitHub-hosted runners](.github/workflows/bench.yml), `rustc 1.100.1`, release build:

| Workload | Mode | `ubuntu-latest` (2-core Xeon) | `macos-latest` (5-core M2 Pro) |
| --- | --- | ---: | ---: |
| `large_100k` (105k states) | Exhaustive BFS | 9.58M trans/s (44 ms) | 11.36M trans/s (37 ms) |
| `large_100k_parallel` | Parallel BFS | 11.12M trans/s (38 ms) | 22.76M trans/s (18 ms) |
| `fuzz_stress` | Deterministic fuzzing | 36.84M trans/s | 47.67M trans/s |
| `fuzz_stress_parallel` | Parallel fuzzing | 39.00M trans/s | 39.22M trans/s |
| `order_cap_1e9` (valid) | SMT proof | 4,169 proofs/s (240 µs) | 4,582 proofs/s (218 µs) |

Parallel BFS speedups depend on the workload and available cores. For small searches, coordinating workers can cost more than it saves. Compare both modes on your machine.

Reproduce with `cargo run --release -p spectre-bench --bin bench --features smt`.

[Apache-2.0 license](LICENSE)
