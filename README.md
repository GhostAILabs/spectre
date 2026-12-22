# Spectre

Spectre is a state machine library designed for keeping agent-driven development tractable.

Spectre exposes state machine utilities for production code with formal verification guarantees. Instead of writing complex implementation details, just prove the key behaviors of your system!

## Why?

With Spectre, adding a retry means spelling out which states allow it, not just wrapping a call in a loop.
That costs you some flexibility, but now you can prove that a payment workflow never retries a charge after it succeeds.

The same tradeoff pays off at protocol boundaries: a revoked user can't write, and two workers can't hold the same lock.

Model the decision to allow a write, not how a CRUD handler maps fields. That glue changes often,
and UI rendering or continuous calculations may have no discrete phases worth modeling at all.

## Quickstart

A job can retry twice. Once it finishes, it stays done.

Enable `verify` and add `tests/job.rs`:

```rust
use spectre::{HasPhase, Machine, Phase};
use spectre::verify::{Model, RuleSet, VerifyConfig, assert_verified};
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Phase)]
enum Job { Running(u8), #[terminal] Done }
#[derive(Clone, Debug)] enum Event { Retry, Finish }

impl Machine for Job {
    type State = Self; type Event = Event; type Phase = JobPhase;
    type Effect = (); type Ctx = ();
    fn phase(s: &Self) -> Self::Phase { s.phase() }
    fn is_terminal(s: &Self) -> bool { s.is_terminal() }
    fn transition(s: &Self, e: &Event, _: &()) -> (Self, Vec<()>) {
        match (*s, e) {
            (Job::Running(n), Event::Retry) if n < 2 => (Job::Running(n + 1), vec![]),
            (_, Event::Finish) => (Job::Done, vec![]),
            _ => (*s, vec![]),
        }
    }
}

#[test]
fn check_retries() {
    let rules = RuleSet::<Job>::new()
        .invariant("retry_limit", |s| {
            if matches!(s, Job::Running(3..)) { Err("too many retries") } else { Ok(()) }
        })
        .terminal_immutable();
    let model = Model::new((), |_| vec![Event::Retry, Event::Finish], rules);
    assert_verified!(model.verify(&Job::Running(0), VerifyConfig::exhaustive(100)), exhaustive);
}
```

Change `n < 2` to `n <= 2` and Spectre finds a third retry:

```text
FAIL [invariant] retry_limit: too many retries
  trace (3 steps):
    1. Retry
    2. Retry
    3. Retry
  state: Running(3)
```

### Capabilities

- Run exhaustive breadth-first search or coverage-guided fuzzing on one thread or with `verify_parallel`.
- Automatically shrink failures by removing events until no single event can be dropped while reproducing the same violation.
- Step through checked transitions with `Runner` or reproduce a counterexample with `replay()`.
- Detect lock-order cycles with `check_lock_order` and see whether the search was truncated.
- Export phase diagrams to Mermaid, Graphviz DOT, or LaTeX with `PhaseGraph`.
- Leave the `verify` feature off to ship production builds with no verification code.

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
