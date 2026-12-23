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

See complete runnable examples in [Rust](examples/rust/payment_saga/), [Python](examples/python/payment_saga/), and [TypeScript](examples/typescript/payment_saga/) (or browse [all examples](examples/)).

## Features

- **Verification** — Explore a finite model with breadth-first search (BFS) or sample longer traces with seeded fuzzing. Scope rules to phases and transitions. Use `can_always_reach_terminal` to check that every reachable state has a path to a terminal state.
- **[State abstraction](docs/guide.md#state-abstraction)** — Group equivalent states with `.state_key(...)` in Rust, `state_key` in Python, or `stateKey` in TypeScript. Python and TypeScript also accept `ignore` for fields such as a request ID that never affects behavior or rules.
- **Runtime** — In Rust, implement `Driver<M>` and await `Actor::new(init, ctx, driver)`, or step synchronously with `Actor::standalone(init, ctx)`. In Python and TypeScript, use `await model.actor(init, driver)`.
- **Diagnostics** — Replay a failing trace, inspect effects one step at a time with `Runner`, and check warnings for missed phases, dead ends, and unused rules.
- **Lock ordering** — Use `check_lock_order` to find acquisition cycles that could cause deadlocks.
- **Symbolic proofs** — Enable Rust’s `smt` feature to prove integer bounds by induction without enumerating every value.
- **Diagrams** — Export a Rust `PhaseGraph` to Mermaid, Graphviz DOT, or LaTeX.

## Performance

Throughput from one release build of `v0.0.1-alpha.1`:

| Workload | Mode | Throughput |
| --- | --- | ---: |
| `large_100k` | Exhaustive BFS | 10,160,356 transitions/s |
| `large_100k_parallel` | Parallel BFS | 6,956,372 transitions/s |
| `fuzz_stress` | Deterministic fuzzing | 28,144,165 transitions/s |
| `fuzz_stress_parallel` | Parallel fuzzing | 38,107,101 transitions/s |
| `order_cap_1e9` (valid) | SMT proof | 3,613 proofs/s |

Reproduce with `cargo run --release -p spectre-bench --bin bench --features smt`. Rust builds omit the verifier unless you enable `verify` or a feature that requires it.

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
- [Working with coding agents](docs/agents.md)

**Examples**

| Example | Rust | Python | TypeScript |
| --- | --- | --- | --- |
| Payment Saga | [Rust](examples/rust/payment_saga/payment_saga.rs) | [Python](examples/python/payment_saga/payment_saga.py) | [TypeScript](examples/typescript/payment_saga/payment_saga.ts) |
| Auth & RBAC | [Rust](examples/rust/auth_rbac/auth_rbac.rs) | [Python](examples/python/auth_rbac/auth_rbac.py) | [TypeScript](examples/typescript/auth_rbac/auth_rbac.ts) |
| Distributed Lock | [Rust](examples/rust/distributed_lock/distributed_lock.rs) | [Python](examples/python/distributed_lock/distributed_lock.py) | [TypeScript](examples/typescript/distributed_lock/distributed_lock.ts) |
| HTTP Server | [Rust](examples/rust/http_server/http_server.rs) | — | — |
| SMT Order Cap (`smt` feature) | [Rust](examples/rust/smt_order_cap/smt_order_cap.rs) | — | — |

[Browse all examples](examples/)

[Apache-2.0 license](LICENSE)
