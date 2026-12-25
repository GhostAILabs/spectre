# Spectre

[![CI](https://github.com/GhostAILabs/spectre/actions/workflows/ci.yml/badge.svg)](https://github.com/GhostAILabs/spectre/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/spectre-fsm.svg?include_prereleases)](https://crates.io/crates/spectre-fsm) [![PyPI](https://img.shields.io/pypi/v/spectre-fsm.svg?include_prereleases)](https://pypi.org/project/spectre-fsm/) [![npm](https://img.shields.io/npm/v/spectre-fsm/alpha.svg)](https://www.npmjs.com/package/spectre-fsm) [![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A state-machine library for writing production services and verifying the same code you ship.

Define the guarantees you care about and let agents iterate on the implementation.

| Spectre is | Spectre isn't |
| --- | --- |
| One state machine shared by production and verification. | A separate model that can drift from the implementation. |
| A verifier that traces failures back to the events that caused them. | A replacement for unit, integration, or end-to-end tests. |
| A tool for proving properties of your state machine. | A general-purpose theorem prover. |

[Install](#install) · [Getting started](docs/getting-started.md) · [Examples](#more-examples) · [Docs](docs/README.md)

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

These commands install published alphas. **For the APIs and examples on `main`, use the [checkout instructions](docs/getting-started.md#install)**. Published versions may not yet include the same exports.

| Language | Command |
| --- | --- |
| [Rust](docs/getting-started.md#rust) (1.85+) | `cargo add spectre-fsm@0.0.1-alpha.3 --features verify` |
| [Python](bindings/python/README.md) | `python -m pip install spectre-fsm==0.0.1a3` |
| [TypeScript](bindings/typescript/README.md) | `npm install spectre-fsm@alpha` |

## Core primitives

### Write your service

| Primitive | Responsibility |
| --- | --- |
| `Machine` | Defines how events change state and which effects to request. |
| `Driver` | Supplies events and performs I/O. |
| `Actor` | Runs the machine one event at a time or asynchronously with a driver. |

### Test your service

| Primitive | Responsibility |
| --- | --- |
| `RuleSet` | Defines what must always hold, what must never happen, and which states must remain reachable. |
| `Proof` | Explores possible event sequences and reports counterexamples. |
| `SmtProof` | Proves properties of the same machine without enumerating every state. |

### Test multiple services together

| Primitive | Responsibility |
| --- | --- |
| `System` | Composes multiple machines into a single testable system. |
| `Network` | Simulates message delivery, loss, duplication, reordering, crashes, and partitions. |

[Verification guarantees](docs/concepts.md#what-a-passing-check-guarantees) · [Rule reference](docs/verification.md#rule-callbacks) · [Tutorials](docs/tutorials.md)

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
