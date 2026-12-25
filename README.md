# Spectre

[![CI](https://github.com/GhostAILabs/spectre/actions/workflows/ci.yml/badge.svg)](https://github.com/GhostAILabs/spectre/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/spectre-fsm.svg?include_prereleases)](https://crates.io/crates/spectre-fsm) [![PyPI](https://img.shields.io/pypi/v/spectre-fsm.svg?include_prereleases)](https://pypi.org/project/spectre-fsm/) [![npm](https://img.shields.io/npm/v/spectre-fsm/alpha.svg)](https://www.npmjs.com/package/spectre-fsm) [![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A state-machine library for writing production services and testing them with techniques inspired by formal verification.

| Spectre is | Spectre isn't |
| --- | --- |
| A library for testing the same state machine you run in production. | A separate modeling language or a distributed actor framework. |
| A verifier that traces failures back to the events that caused them. | A replacement for unit, integration, or end-to-end tests. |
| A tool for proving properties of your state machine. | A general-purpose theorem prover. |

[Install](#install) · [Guide](docs/guide.md) · [Examples](#more-examples) · [Docs](docs/README.md)

<a id="the-job-that-retried-three-times"></a>

## Simple Example

In the [access-control example](examples/rust/access_controls/access_controls.rs), viewers and editors can both read, but only editors can write. Our goal is to prove that **a viewer can never get a write approved**.

The machine signals approval with `WriteOk`. We forbid that effect for viewers and let Spectre explore the possible events from `SignedOut`:

```rust
let rules = RuleSet::<AccessControlMachine>::new()
    .forbid_effect_in(SessionPhase::Viewer, "viewers never emit WriteOk", |fx| {
        *fx == SessionEffect::WriteOk
    });
Proof::new(SessionState::SignedOut, events, rules).verify(10_000).assert_ok();
```

Suppose we write the `Read` and `Write` handlers like this:

```rust
use SessionState::{Viewer, Editor};
use SessionEvent::{Read, Write};
use SessionEffect::{ReadOk, WriteOk};

match (s, ev) {
    (Viewer | Editor, Read)  => Some((*s, vec![ReadOk])),
    (Viewer | Editor, Write) => Some((*s, vec![WriteOk])),
    // ...
}
```

Spectre finds a counterexample in two steps:

```text
verification failed with violation:
FAIL [post] viewers never emit WriteOk: viewers never emit WriteOk
  init: SignedOut [phase: SignedOut]
  1. LoginViewer -> Viewer [phase: Viewer]
  2. Write -> Viewer [phase: Viewer]  <-- violated `viewers never emit WriteOk`
    diff: prev = Viewer -> next = Viewer
  note: 2 states explored, bounded
```

The `diff` shows `Viewer` before and after `Write`. The user never became an editor. We gave both roles permission to write, so we remove `Viewer` from the `Write` arm:

```diff
- (Viewer | Editor, Write) => Some((*s, vec![WriteOk])),
+ (Editor, Write) => Some((*s, vec![WriteOk])),
```

**The test now passes.** Run it from the repository root:

```console
$ cargo test -p spectre-examples --bin access-controls verify_access_controls
test tests::verify_access_controls ... ok
```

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

<!-- crates/spectre/tests/readme_quickstart.rs still checks these two lines from the old retry example.
Remove when that test covers the access-control example instead.
let proof = Proof::new(Job::Running(0), |_| vec![Event::Retry, Event::Finish], rules);
let report = proof.verify(100).assert_ok();
-->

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
