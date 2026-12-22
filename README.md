# Spectre

Spectre is a state machine library designed for keeping agent-driven development tractable.

Spectre exposes state machine utilities for production code with formal verification guarantees. Instead of writing complex implementation details, just prove the key behaviors of your system!

## When to use

Use Spectre when a rule must hold without exception. As agents write more code, line-by-line review can miss edge cases, but Spectre can check the rule across every reachable path and interleaving in a finite model. Skip it for subjective goals and stateless glue, or when continuous or unbounded inputs make exhaustive checks impractical.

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

Derive `Phase` for the job states and write a pure `transition` function that returns the next state and any effects.

```rust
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

- **Verification** — exhaustive BFS and coverage-guided fuzzing, single-threaded or parallel (`verify_parallel`), with automatic trace shrinking.
- **Debugging** — step through checked transitions with `Runner` and reproduce counterexamples with `replay()`.
- **Concurrency** — detect circular lock-order deadlocks with `check_lock_order` and check whether exploration was exhaustive.
- **Production runtime** — zero-dependency `Driver` (plus optional `TokioDriver` and Python `AsyncioDriver`); leave the `verify` feature off in release builds.
- **Diagrams** — export reachable phase graphs to Mermaid, Graphviz DOT, or LaTeX via `PhaseGraph`.

## Language Support

All three languages use the same compiled Rust verifier core.

| Language | Package | Integration |
| --- | --- | --- |
| Rust | `spectre-fsm` | Native core |
| [Python](bindings/python/README.md) | `spectre-fsm` | In-process PyO3 binding |
| [TypeScript / Node / Bun](bindings/typescript/README.md) | `spectre-fsm` | In-process native binding |

## Docs & Examples

- [Writing proofs](docs/guide.md) · [Working with coding agents](docs/agents.md)
- [Payment saga](examples/rust/payment_saga/payment_saga.rs) · [Authentication and RBAC](examples/rust/auth_rbac/auth_rbac.rs)
- [Distributed lock](examples/rust/distributed_lock/distributed_lock.rs) · [HTTP server](examples/rust/http_server/http_server.rs)
- [Apache-2.0 license](LICENSE)
