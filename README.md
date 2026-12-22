# Spectre

Spectre is a state machine library designed for keeping agent-driven development tractable.

Spectre exposes state machine utilities for production code with formal verification guarantees. Instead of writing complex implementation details, just prove the key behaviors of your system!

## Why?

Coding agents can generate code faster than you can review it line by line. Model the decisions that matter as explicit state machines, and Spectre checks invariants, transitions, and edge cases automatically. You can check the behavior you rely on without auditing every implementation detail.

- Payment sagas, refunds, and idempotent retries
- Authentication, sessions, and role-based access control (RBAC)
- Distributed locks, leases, and lock ordering
- Network protocols, parsers, and Sans-I/O drivers
- Multi-step jobs and workflow orchestration

## Quickstart

A job can retry twice. Once it finishes, neither a retry nor a duplicate completion should change it.

Enable the `verify` feature for tests and put this Rust example in `tests/job.rs`:

```rust
use spectre::{Machine, Phase};
use spectre::verify::{Model, RuleSet, VerifyConfig, assert_verified};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Phase)]
#[phase(name = JobPhase)]
enum Job {
    Running(u8),
    #[terminal]
    Done,
}

#[derive(Clone, Debug)]
enum Event { Retry, Finish }

impl Machine for Job {
    type State = Job;
    type Event = Event;
    type Effect = ();
    type Ctx = ();
    type Phase = JobPhase;

    fn transition(state: &Job, event: &Event, _: &()) -> (Job, Vec<()>) {
        let next = match (*state, event) {
            (Job::Running(n), Event::Retry) if n < 2 => Job::Running(n + 1),
            (Job::Running(_), Event::Finish) => Job::Done,
            _ => *state,
        };
        (next, vec![])
    }

    fn phase(state: &Job) -> JobPhase { spectre::HasPhase::phase(state) }
    fn is_terminal(state: &Job) -> bool { spectre::HasPhase::is_terminal(state) }
}

#[test]
fn check_retries() {
    let rules = RuleSet::<Job>::new()
        .invariant("retry_limit", |job| match job {
            Job::Running(n) if *n > 2 => Err("too many retries"),
            _ => Ok(()),
        })
        .terminal_immutable();
    let model = Model::new((), |_| vec![Event::Retry, Event::Finish], rules);
    let result = model.verify(&Job::Running(0), VerifyConfig::exhaustive(100));
    assert_verified!(result, exhaustive);
}
```

The assertion requires the search to finish, not just reach the 100-state cap without finding a failure. It covers the states reachable from `Running(0)` using the events you supplied.

Change `n < 2` to `n <= 2` and Spectre reports this shrunk counterexample:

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
- [Payment saga](examples/payment_saga/) · [Authentication and RBAC](examples/auth_rbac/)
- [Distributed lock](examples/distributed_lock/) · [HTTP server](examples/http_server/)
- [Apache-2.0 license](LICENSE)
