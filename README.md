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

- **Verification** — Run exhaustive breadth-first search (BFS) or deterministic fuzzing on one thread or in parallel (`verify_parallel`). Scope rules with `in_phase`, `on_enter`, `on_exit`, and `on_transition`. Check that every reachable state has a path to a terminal state with `can_always_reach_terminal`. Spectre automatically shrinks failing traces.
- **Diagnostics & lints** — All Rust reports support `format_pretty()`, `format_compact()`, and `format_json()`. Inspect state diffs for each `TraceStep`, step through transitions with `Runner`, or reproduce failures with `replay()`. Get advisory warnings for missed phases (`require_phases(Phase::ALL)`), dead ends (`warn_dead_ends`), or custom checks (`lint`).
- **Symbolic proofs / SMT** (Rust, `smt` feature) — Prove bounds such as `0 <= orders <= 1_000_000_000` by induction without enumerating every value. The pure-Rust solver checks boundaries and refines intervals. It can send unresolved queries to `z3` or `cvc5` via SMT-LIB2. Set the time limit with `SmtConfig::timeout_ms`.
- **Concurrency** — Detect circular lock-order deadlocks with `check_lock_order`. `LockOrderReport` tells you whether the search was exhaustive.
- **Production runtime (`Machine` + `Driver` = `Actor`) & diagrams** — Pair any verified `Machine` with an unverified `Driver` into a zero-dependency `Actor` (`IntoFuture` in Rust, `await actor` in Python and TypeScript) with zero hidden spawning, plus `ReconcileDriver`, `TokioDriver`, `AsyncioDriver`, and `AsyncDriver`. Disable `verify` to remove all verification overhead. Export a `PhaseGraph` to Mermaid, Graphviz DOT, or LaTeX.

## Performance

Throughput from one release build of `v0.0.1-alpha.1`:

| Workload | Mode | Throughput |
| --- | --- | ---: |
| `large_100k` | Exhaustive BFS | 10,160,356 transitions/s |
| `large_100k_parallel` | Parallel BFS | 6,956,372 transitions/s |
| `fuzz_stress` | Deterministic fuzzing | 28,144,165 transitions/s |
| `fuzz_stress_parallel` | Parallel fuzzing | 38,107,101 transitions/s |
| `order_cap_1e9` (valid) | SMT proof | 3,613 proofs/s |

Reproduce with `cargo run --release -p spectre-bench --bin bench --features smt`. Production builds with `default-features = false` and `verify` off compile out the verifier entirely, with zero runtime overhead.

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
