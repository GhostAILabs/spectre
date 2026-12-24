# Spectre

[![CI](https://github.com/GhostAILabs/spectre/actions/workflows/ci.yml/badge.svg)](https://github.com/GhostAILabs/spectre/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/spectre-fsm.svg?include_prereleases)](https://crates.io/crates/spectre-fsm) [![PyPI](https://img.shields.io/pypi/v/spectre-fsm.svg?include_prereleases)](https://pypi.org/project/spectre-fsm/) [![npm](https://img.shields.io/npm/v/spectre-fsm/alpha.svg)](https://www.npmjs.com/package/spectre-fsm) [![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A state-machine library for writing production services and testing them with techniques inspired by formal verification.

| Spectre is | Spectre isn't |
| --- | --- |
| A library for testing the same state machine you run in production. | A separate modeling language or a distributed actor framework. |
| A tool that tries different scenarios and shows you what went wrong, step by step. | A replacement for unit, integration, or end-to-end tests. |
| A tool for proving properties of your state machine. | A general-purpose theorem prover. |

[Install](#install) · [Guide](docs/guide.md) · [Examples](#more-examples) · [Docs](docs/README.md)

<a id="the-job-that-retried-three-times"></a>

## Example

**Can a job retry more than twice?** Test the same `Job` you run in production. Specify the rule and possible events, not the sequence.

```rust
let rules = RuleSet::<Job>::new().invariant("retry_limit", |s| {
    if matches!(s, Job::Running(3..)) { Err("too many retries") } else { Ok(()) }
});
let proof = Proof::new(Job::Running(0), |_| vec![Event::Retry, Event::Finish], rules);
proof.verify(100).assert_ok();
```

**The bug.** The worker accepts a third `Retry`:

```text
verification failed with violation:
FAIL [invariant] retry_limit: too many retries
  init: Running(0) [phase: Running]
  1. Retry -> Running(1) [phase: Running]
  2. Retry -> Running(2) [phase: Running]
  3. Retry -> Running(3) [phase: Running]  <-- violated `retry_limit`
  note: 4 states explored, bounded
```

**The fix.** Look one step before the arrow. At `Running(2)`, both retries are already used:

```diff
- (Job::Running(attempts), Event::Retry) if attempts <= 2 =>
+ (Job::Running(attempts), Event::Retry) if attempts < 2 =>
```

**After the fix:** 4 reachable states, 6 accepted transitions, no violations.

<details>
<summary>Run the full Rust test</summary>

[Install Spectre](#install), save this as `tests/retry.rs`, and run `cargo test --test retry`. Change `< 2` to `<= 2` to reproduce the failure. The full test also checks that finished jobs stay finished.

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

</details>

<details>
<summary>Another counterexample: a late retry reopens a finished job</summary>

Start with the fixed test. Add this arm before `_ => None` to simulate a worker that restarts a completed job:

```rust
(Job::Done, Event::Retry) => Some((Job::Running(0), vec![])),
```

Run `cargo test --test retry` again:

```text
verification failed with violation:
FAIL [post] terminal_immutable: terminal state mutated or emitted effects
  init: Running(0) [phase: Running]
  1. Finish -> Done [phase: Done]
  2. Retry -> Running(0) [phase: Running]  <-- violated `terminal_immutable`
    diff: prev = Done -> next = Running(0)
  note: 3 states explored, bounded
```

`Running(0)` is a valid starting state, so the retry limit still holds. The problem is **how the job got there**. The `diff` shows that `Retry` took it out of `Done`. Remove the new arm so a late `Retry` falls through to `_ => None`.

</details>

## Install

| Language | Command |
| --- | --- |
| [Rust](docs/guide.md#rust-payment-test) (1.85+) | `cargo add spectre-fsm@0.0.1-alpha.3 --features verify` |
| [Python](bindings/python/README.md) | `python -m pip install spectre-fsm==0.0.1a3` |
| [TypeScript](bindings/typescript/README.md) | `npm install spectre-fsm@alpha` |

## Core primitives

| Task | API |
| --- | --- |
| Define transitions | `Machine` returns the next state and effects without I/O. |
| Run a service | Call `step` on an `Actor` or attach a `Driver` for I/O and `.await` the actor. |
| Check rules | `Proof` checks invariants, postconditions, and effects with BFS, parallel BFS, or deterministic fuzzing. Use BFS for liveness (`can_always_reach`). |
| Test multiple services | `System` connects machines over a `Network` that can drop, duplicate, or reorder messages, crash nodes, or partition links. |
| Prove numeric bounds | `SmtProof::for_machine` uses the same transitions with dual-mode `smt::*` types and `BuiltIn`, `Z3`, or `Cvc5`. |

<details>
<summary>Rust features and network settings</summary>

- Omit `--features verify` if you only need to run the state machine. Use `--features smt` for both verification and symbolic proofs.
- Use `#[derive(Machine)]` on an enum to combine different machine types in one `System`.
- Start with `util::network::{clean, flaky, chaos}` or set drop, duplicate, crash, and partition rates in `0.0..=1.0`. Reordering is a toggle. Positive rates enable faults in BFS and weight them in fuzzing.

</details>

[Verification guarantees](docs/spec/guarantees.md) · [API reference](docs/spec/primitives.md#core-primitives)

## More Examples

| Example | Rust | Python | TypeScript |
| --- | --- | --- | --- |
| Multi-Service World | [Rust](examples/rust/multi_service_world/multi_service_world.rs) | [Python](examples/python/multi_service_world/multi_service_world.py) | [TypeScript](examples/typescript/multi_service_world/multi_service_world.ts) |
| Concurrent Payments (BFS + SMT) | [Rust (`smt`)](examples/rust/concurrent_payments/concurrent_payments.rs) | [Python](examples/python/concurrent_payments/concurrent_payments.py) | [TypeScript](examples/typescript/concurrent_payments/concurrent_payments.ts) |
| Access Controls | [Rust](examples/rust/access_controls/access_controls.rs) | [Python](examples/python/access_controls/access_controls.py) | [TypeScript](examples/typescript/access_controls/access_controls.ts) |
| HTTP Server | [Rust](examples/rust/http_server/http_server.rs) | [Python](examples/python/http_server/http_server.py) | [TypeScript](examples/typescript/http_server/http_server.ts) |
| Inventory Management | [Rust (`smt`)](examples/rust/inventory_management/inventory_management.rs) | [Python](examples/python/inventory_management/inventory_management.py) | [TypeScript](examples/typescript/inventory_management/inventory_management.ts) |

[Apache-2.0 license](LICENSE)

<!-- Generated fixture for readme_mermaid_matches_phase_graph. Only the payments example displays the graph. -->
<div data-phase-graph="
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
"></div>
