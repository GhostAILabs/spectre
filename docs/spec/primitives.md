# Core primitives

## Runtime

| Name | Responsibility |
| --- | --- |
| `Machine` | Compute `(state, event, ctx) → (next_state, effects)` deterministically, or reject with `None` / `null`. No I/O. Rust's `HasPhase` supplies `phase` and `is_terminal` on the state; the bindings use `phase` and `terminal` callbacks. |
| `Driver` | Own all I/O. Supply inbound events via `next_event(state)` (`nextEvent` in TypeScript), perform outbound effects via `handle(effect)` and return follow-up events. |
| `Actor` | Hold the current state and connect a machine to an optional driver. Step synchronously without a driver, or await the same actor type with a driver. Rust provides `IntoFuture` for `Actor<M, D>` when `D: Driver<M>`; Python and TypeScript use `await actor`. |
| `System` & `Network` | Compose multiple named `Machine` nodes over a pure, deterministic in-flight message network with configurable faults (`fifo`, `unreliable`, `drop`, `duplicate`, `reorder`, `crash`/`restart` with optional `on_crash`, and `partition`/`heal`). `System` is itself a `Machine`, so `Actor`, `Proof`, `RuleSet`, and `PhaseGraph` work unchanged. |

`actor.step(&event)` in Rust or `actor.step(event)` in the bindings returns a `StepOutcome`. Read `accepted`, not state equality: a self-loop can be accepted even without effects. Rejection leaves state unchanged and emits no effects.

## Verification engines

- **Explicit-state verifier:** `spectre::verify::Proof` in Rust, `machine.verify()` in Python and TypeScript. Check concrete steps and paths using the rules below.
- **Symbolic SMT prover:** `SmtProof` checks initial constraints and preservation of invariants under symbolic transitions with `BuiltIn`, `Z3` or `Cvc5`. Use `SmtProof::for_machine` (`SmtProof.for_machine` / `SmtProof.forMachine`) with dual-mode `smt.*` types to derive the symbolic proof directly from your production `Machine`. See [proof obligations](guarantees.md#symbolic-integer-proofs-rust-python--typescript) and the [SMT guide](../guide.md#symbolic-proofs-with-smt).

## Layer 0: verification primitives

Use `invariant` for facts you can check from a snapshot. Use `post` when you need to know what changed or what the machine asked the driver to do. For example, a refund limit belongs in an invariant; “a duplicate request emits no second refund” needs a postcondition.

Rust `RuleSet` methods and Python/TypeScript `Machine` methods below chain with `(name, callback)` and return the updated rule set or machine.

| Rust | Python | TypeScript | Callback and meaning |
| --- | --- | --- | --- |
| `assume` | `.assume()` | `.assume()` | `pred(state, event)` restricts the explored input space: returning false skips `(state, event)` without reporting a violation or running `pre`/`post`/`post_accepted`. Recorded in `report.assumptions`. |
| `invariant` | `.invariant()` | `.invariant()` | `check(state)` must pass for every initial state and every checked successor. |
| `pre` | `.pre()` | `.pre()` | `check(state, event)` must pass before the transition runs. Failure reports a violation; it does **not** filter out the event. |
| `post` | `.post()` | `.post()` | `check(prev, event, next, effects)` must pass after the transition, even on rejection. |
| `post_accepted` | `.post_accepted()` | `.postAccepted()` | Same arguments as `post`, but only for accepted steps, including accepted self-loops. |
| `can_always_reach` | `.can_always_reach()` | `.canAlwaysReach()` | `target(state)` marks acceptable destinations. Every reachable state must have a path to one. |
| `count_transitions` | `.count_transitions()` | `.countTransitions()` | `pred(prev, event, next, effects)` adds one to `report.counters[name]` when true. |
| `track_max` | `.track_max()` | `.trackMax()` | `metric(state)` supplies a nonnegative integer (`u64` in Rust). `report.maxima[name]` holds the largest observed value. |
| `lint` | `.lint()` | `.lint()` | `check(report)` runs on a passing report after statistics are available. A warning goes into `report.lints`, not a violation. |

## What runs on a step

Rust first checks registered `assume` predicates; if any assumption returns false, the `(state, event)` pair is skipped (not explored as an outgoing transition for `can_always_reach`, `warn_dead_ends`, or `warn_vacuous_rules`, and not passed to `pre`, `post`, or `post_accepted`). Otherwise Rust checks `pre`, runs `Machine::transition` (returning `Option<(NextState, Vec<Effect>)>`), checks `post` (even when `transition` returns `None`, using `(state, event, state, &[])`), and includes `post_accepted` checks and successor invariants only for `Some`. Checks stop at the first failure. The safety callbacks take references (effects are a slice) and return a `RuleOutcome`:

- `bool`: `true` passes; `false` uses the rule name as the failure message.
- `Result<(), E>` where `E: Into<String>`: `Ok(())` passes; `Err(e)` supplies the message.

A Rust `lint` instead returns `Result<(), String>`. Use it to flag a suspicious zero count, not to enforce a safety property.

## Why checking each state once works

Breadth-first search (BFS) starts with `init` or the supplied seeds. For each queued state it tries every event from `events(state)`. It checks the step **before** deciding whether the successor needs queuing. Two events reaching the same state can emit different effects, and both get checked.

Suppose a reachable state was missed. On a path to it, the first missed state must follow a visited state by an enabled event. Exhaustive BFS tried that event, so it could not have missed the successor. Repeating a state adds no new choices when the model is deterministic and the state captures everything that matters. Thus passing checks cover every state and step on every modeled path, even paths that loop forever. See [limits and state keys](guarantees.md).

## Why reachability runs backward

For each target predicate, start with all matching states and follow edges backward. A target already qualifies in zero steps. Each predecessor can take one step to a state with a known route. Conversely, every route to a target can be followed backward this way. Any unmarked state has no route; the violation trace leads **to that state**.

This checks possibility, not inevitability. If `Retry` loops and `Cancel` exits, cancellation remains possible even if a scheduler picks `Retry` forever. Incomplete exploration skips this check with a warning: a missing edge could be the only exit.

## What shrinking preserves

For a safety failure, `shrink_trace_with_events(rules, init, trace, ctx, events)` tries deleting chunks, then individual events. Deleting an earlier request might disable a later reply. The shrinker therefore rebuilds each accepted candidate with enabled events: intermediate steps must reach the same candidate successor, and the last step must fail the same rule name and violation kind. Equivalent events may replace the originals.

Starting from a verifier-generated failure, the result is replayable with the same seed, context and deterministic model. **Minimal here means locally reduced by deletion**, not the shortest possible failing execution. The helper assumes the original trace is enabled; it can return it unchanged. Liveness failures bypass shrinking because replay alone cannot show that no exit exists.

## Why parallel statistics agree

Each worker starts at zero. It adds one per matching step and takes the maximum per metric. Merging uses the same operations: `+` for counts and `max` for peaks. Both have identity zero on nonnegative integers and can be regrouped and reordered without changing the answer (assuming counts fit in `u64`). Single-threaded and parallel BFS therefore agree for the same explored graph and pure callbacks.

A count measures checked transitions, not distinct destinations or occurrences along every possible history. Fuzzing can count repeated visits. In automatic mode, when fuzzing follows incomplete BFS, the combined report keeps BFS counters and takes maxima across both runs.

[Derived utilities](utilities.md) · [Guarantees and limits](guarantees.md)
