# Layer 0: verification primitives

Use `invariant` for facts you can check from a snapshot. Use `post` when you need to know what changed or what the machine asked the driver to do. For example, a refund limit belongs in an invariant; “a duplicate request emits no second refund” needs a postcondition.

Rust `RuleSet` methods take `(name, callback)` and return the updated rule set. In Python and TypeScript, names without `()` below are options accepting named callbacks; the other three are model methods taking `(name, callback)`.

| Rust | Python | TypeScript | Callback and meaning |
| --- | --- | --- | --- |
| `invariant` | `invariants` | `invariants` | `check(state)` must pass for every initial state and every checked successor. |
| `pre` | `pre` | `pre` | `check(state, event)` must pass before the transition runs. Failure reports a violation; it does **not** filter out the event. |
| `post` | `post` | `post` | `check(prev, event, next, effects)` must pass after the transition, even for a self-loop. |
| `can_always_reach` | `can_always_reach()` | `canAlwaysReach()` | `target(state)` marks acceptable destinations. Every reachable state must have a path to one. |
| `count_transitions` | `count_transitions()` | `countTransitions()` | `pred(prev, event, next, effects)` adds one to `report.counters[name]` when true. |
| `track_max` | `track_max()` | `trackMax()` | `metric(state)` supplies a nonnegative integer (`u64` in Rust). `report.maxima[name]` holds the largest observed value. |
| `lint` | `lints` | `lints` | `check(report)` runs on a passing report after statistics are available. A warning goes into `report.lints`, not a violation. |

## What runs on a step

Rust checks `pre`, runs `Machine::transition` (returning `Option<(NextState, Vec<Effect>)>`), checks `post` (even when `transition` returns `None`, using `(state, event, state, &[])`), then checks the next state's invariants when `Some`. Checks stop at the first failure. The three safety callbacks take references (effects are a slice) and return a `RuleOutcome`:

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
