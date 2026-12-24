# Spectre

Spectre is a state-machine library for writing production services and testing them with techniques inspired by formal verification.

**Spectre is:**

- A way to write one state machine and run it in both production and tests.
- A verifier that shows which sequence of events breaks a rule.
- A way to prove that a rule holds for that same machine, such as “the balance never goes negative.”

**Spectre is not:**

- A general-purpose theorem prover.
- A replacement for unit, integration, or end-to-end tests.

[Write your first proof](docs/guide.md) · [All docs](docs/README.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## Install

The package is **`spectre-fsm`** on all three registries. The `spectre` packages are unrelated.

**Rust** (1.85 or later) — add to `Cargo.toml`:

```toml
[dependencies]
spectre-fsm = { version = "0.0.1-alpha.3", features = ["verify"] }
```

Omit `features` for the runtime alone. Use `features = ["smt"]` for symbolic proofs and verification.

**[Python](bindings/python/README.md)**

```sh
python -m pip install spectre-fsm==0.0.1a3
```

**[TypeScript](bindings/typescript/README.md)**

```sh
npm install spectre-fsm@alpha
```

Prebuilt wheels and Node addons target Linux (x64 and arm64, glibc and musl), macOS (arm64), and Windows (x64). Elsewhere, build the bindings from source or use the pure JavaScript runtime without native verification.

## Core primitives

| Primitive | What it does |
| --- | --- |
| `Machine` | Computes the next state and requested effects without I/O. In Rust, use `#[derive(Machine)]` on an enum to compose different machine types in one system. |
| `Driver` | Supplies events and performs the requested effects. |
| `Actor` | Call `step` for one synchronous event or attach a driver and use `.await` to run asynchronously. |
| `Proof` | Explore with BFS, parallel BFS, or deterministic fuzzing. Check invariants, postconditions, and effect rules. Check liveness with BFS: can every reachable state still reach the target (`can_always_reach`)? |
| `SmtProof` | `SmtProof::for_machine` derives an inductive proof from transitions written with dual-mode `smt::*` types. Use `BuiltIn` for per-variable bounds or `Z3` and `Cvc5` for relations between variables. |
| `System` + `Network` | Connect named machines. Set drop, duplicate, crash, and partition rates in `0.0..=1.0` and toggle reordering. Rust presets: `util::network::{clean, flaky, chaos}`. |

In BFS, any positive fault rate enables that fault. In fuzzing, rates weight how often faults are sampled. A passing fuzz run does not establish that every reachable state is safe.

See the [primitive reference](docs/spec/primitives.md#core-primitives) and [verification guarantees](docs/spec/guarantees.md).

<a id="the-job-that-retried-three-times"></a>

## Example

### 1. The bug

A worker allows two retries. Does it reject a third? To reproduce the bug, change `attempts < 2` to `attempts <= 2` in the [runnable test](#3-full-runnable-test) and run `cargo test --test retry`. Here’s what `.assert_ok()` reports:

```text
verification failed with violation:
FAIL [invariant] retry_limit: too many retries
  init: Running(0) [phase: Running]
  1. Retry -> Running(1) [phase: Running]
  2. Retry -> Running(2) [phase: Running]
  3. Retry -> Running(3) [phase: Running]  <-- violated `retry_limit`
  note: 4 states explored, bounded
```

The arrow marks the first violation. Look one line up: the worker was in `Running(2)` when it accepted another `Retry`. That narrows the bug to the guard at `attempts == 2`.

### 2. The fix

Reject `Retry` at the limit, before incrementing the counter:

```diff
- (Job::Running(attempts), Event::Retry) if attempts <= 2 =>
+ (Job::Running(attempts), Event::Retry) if attempts < 2 =>
```

### 3. Full runnable test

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

**Pass: 4 reachable states, 6 accepted transitions.** Spectre checks both events in every state, including `Done`. The machine rejects a third retry and never reopens a finished job. `.assert_ok()` fails on a broken rule, an incomplete search, or a lint warning.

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
