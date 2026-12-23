# Spectre

**Exhaustively test the state machine you actually ship, without writing a separate specification.** Spectre checks Rust, Python and TypeScript machines with the same Rust verifier.

[Browse the documentation](docs/README.md)

```toml
[dependencies]
spectre-fsm = "0.0.1-alpha.1" # MSRV 1.85; add features = ["verify"] for the verifier
```

> **Packages & platforms:** Install as `spectre-fsm` on crates.io, PyPI, and npm (distinct from unrelated `spectre` packages).
> Rust builds everywhere; prebuilt Python/TS alpha wheels and native addons currently target Linux x64, with source builds and a pure-JS runtime available.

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

Here's the fixed machine and its test. Enable `verify` on `spectre-fsm` and keep the default `derive` feature.

```rust
use spectre::{Machine, Phase};
use spectre::verify::{Model, RuleSet, VerifyResultExt};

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
    let model = Model::new(Job::Running(0), |_| vec![Event::Retry, Event::Finish], rules);
    let report = model.verify(100).assert_ok();
    assert!(report.exhaustive);
}
```

**Pass: 4 reachable states, 6 transitions.** Both events were checked in every state, even `Done`. Rejected events return `None` with zero state cloning; no third retry, no reopening a finished job. `.assert_ok()` fails on a broken rule, an incomplete search or any lint warning.

In production, a `Driver` supplies events and performs effects. An `Actor` runs it with the same `Machine`. [Write your first proof](docs/guide.md) and test the driver's I/O separately.

## Examples

| Example | Rust | Python | TypeScript |
| --- | --- | --- | --- |
| Concurrent Payments | [Rust](examples/rust/concurrent_payments/concurrent_payments.rs) | [Python](examples/python/concurrent_payments/concurrent_payments.py) | [TypeScript](examples/typescript/concurrent_payments/concurrent_payments.ts) |
| Access Controls | [Rust](examples/rust/access_controls/access_controls.rs) | [Python](examples/python/access_controls/access_controls.py) | [TypeScript](examples/typescript/access_controls/access_controls.ts) |
| HTTP Server | [Rust](examples/rust/http_server/http_server.rs) | [Python](examples/python/http_server/README.md) | [TypeScript](examples/typescript/http_server/README.md) |
| Inventory Management (`smt`) | [Rust](examples/rust/inventory_management/inventory_management.rs) | — | — |

> **Symbolic proofs (`smt` feature):** The built-in SMT prover handles interval/non-relational bounds with zero external dependencies; relational invariants (e.g. `x == y`) use an external SMT-LIB2 solver (`z3` or `cvc5`).

`PhaseGraph::to_mermaid()` turns the Rust payments example into this diagram:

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

## Performance

[GitHub-hosted runners](.github/workflows/bench.yml), `rustc 1.100.1`, release build:

| Workload | Mode | `ubuntu-latest` (2-core Xeon) | `macos-latest` (5-core M2 Pro) |
| --- | --- | ---: | ---: |
| `large_100k` (105k states) | Exhaustive BFS | 9.58M trans/s (44 ms) | 11.36M trans/s (37 ms) |
| `large_100k_parallel` | Parallel BFS | 11.12M trans/s (38 ms) | 22.76M trans/s (18 ms) |
| `fuzz_stress` | Deterministic fuzzing | 36.84M trans/s | 47.67M trans/s |
| `fuzz_stress_parallel` | Parallel fuzzing | 39.00M trans/s | 39.22M trans/s |
| `order_cap_1e9` (valid) | SMT proof | 4,169 proofs/s (240 µs) | 4,582 proofs/s (218 µs) |

Reproduce with `cargo run --release -p spectre-bench --bin bench --features smt`.

[Apache-2.0 license](LICENSE)
