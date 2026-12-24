# What a passing check means

For explicit-state verification, check **`report.exhaustive`** and read **`report.lints`**. A successful return alone does not tell you whether the search finished or a reachability check was skipped.

| Check | What a pass establishes | What it leaves open |
| --- | --- | --- |
| Exhaustive BFS | Every reachable state and generated step passed the safety rules. Each requested reachability target is reachable from every state, given a sound state key. | Inputs, seeds, driver behavior or interleavings missing from the model. |
| BFS cut short by a state or depth limit | The checked states and steps passed. A failing safety trace is a concrete counterexample. | Unexplored steps, including exits from apparent traps. |
| Random-walk fuzzing | The sampled steps passed. A failing safety trace is a concrete counterexample. | Absence of bugs, even after many runs. |
| `spectre::smt` with `SmtOutcome::Proved` | The symbolic initial states and transitions establish and preserve the stated bounds and invariants. | Equivalence to the concrete machine (use `SmtProof::check_conformance` to check concrete refinement), progress and scheduling. |
| Exhaustive `check_lock_order` | The modeled acquisition graph has no directed cycle. | Waits outside that graph, starvation or failure to release a lock. |

## When BFS is complete

With finitely many reachable states and finite event lists, BFS can empty its queue because it expands each distinct state once. A configured limit need not invalidate a proof: what matters is whether it prevented exploration. Automatic mode can follow incomplete BFS with fuzzing, but the combined result remains non-exhaustive.

Use deterministic transitions, rules and event generation with fixed context. Include every event the environment can deliver, including duplicates, timeouts and late replies. A safety trace shows what the **model** allows; if you generate impossible inputs, it may not describe a production bug.

## The `state_key` contract

Rust's `proof.state_key(...)` changes which BFS states count as already visited. The first state for a key represents all others when generating future steps. Rules still see concrete states. `exhaustive` now describes the keyed graph.

Before merging two states, ask: **could any future input distinguish them in a way that matters?** They must agree on enabled events, rule outcomes, target membership and relevant observations. Corresponding steps must produce equivalent effects and the same successor keys. Omit a logging ID only if nothing checked reads it. Do not omit a retry count that changes when cancellation becomes available.

- **`track_max`** samples concrete seeds and checked successors before key deduplication. A colliding successor can raise the maximum, but its unexplored descendants cannot. If a counter goes `0 → 1 → 2` and all three share a key, BFS can observe `1` and miss `2`. Preserve the metric in the key if you need an exact peak.
- **`can_always_reach`** uses the representative's target membership and edges. If an observed collision disagrees on a target, the engine records a warning on a passing report. Refine the key and rerun. A violation can return before warnings are assembled, and agreement on the target today does not guarantee equivalent exits tomorrow.

## A route is not a deadline

`can_always_reach` asks whether **some** finite path to the target exists from each reachable state. It assumes no fairness and cannot force a scheduler to take an exit. Incomplete BFS and fuzzing skip the check with an advisory warning. On exhaustive failure, replay gets you to the trapped state; the [reverse search](primitives.md#why-reachability-runs-backward) establishes why it is trapped.

## Symbolic integer proofs (Rust, Python & TypeScript)

Use `spectre::smt::SmtProof` for huge or unbounded integer domains with `smt::backend::BuiltIn` (zero-dependency pure Rust), `smt::backend::Z3` or `smt::backend::Cvc5`. Write `I` for the declared bounds and invariants together. `SmtProof::verify::<B>()` checks two obligations without enumerating the reachable graph:

1. **`Init ⇒ I`**: every allowed initial assignment satisfies `I`.
2. **`I && Step ⇒ I′`**: for each guarded transition, every assignment satisfying `I` and the guard still satisfies `I` after the updates.

The first establishes the starting point; the second lets you repeat the argument for any number of steps. The invariant must be **inductive**: the step check starts from *any* assignment satisfying `I`, even one your machine cannot reach. A step counterexample can mean you need a stronger invariant, not that you have a replayable bug. Check the assignment against the concrete model.

To close the gap between the symbolic model and your concrete `Machine`, run `SmtProof::check_conformance` (Python: `SmtProof.check_conformance`, TypeScript: `smtProof.checkConformance`). It explores reachable concrete states via BFS up to `max_states` and checks that the initial state satisfies bounds/`init`/`assume`/`invariant` and that every mapped accepted concrete transition satisfies parameter bounds, the SMT guard, every symbolic update, the frame condition on unmentioned state variables, and post-state bounds. `ConformanceReport::assert_ok()` fails closed on any mismatch, zero checked transitions, or non-exhaustive truncation (use `assert_ok_bounded()` when intentionally checking a bounded prefix). Passing conformance establishes concrete refinement over the explored finite state space (`exhaustive: true` when BFS finishes below `max_states`).

Nonlinear arithmetic and many branches can make solver runtime blow up. Set `SmtConfig::timeout_ms` for the external solver. Treat `SmtOutcome::Unknown` as unresolved. Try `VerifyConfig::fuzz(iterations, max_steps, rng_seed)` on the concrete machine to look for a bug, not to finish the proof.

## Runtime persistence & cancellation (`Actor`)

Verification checks the pure transition function, not I/O delivery. At runtime, `Actor` provides two in-process coordination primitives across Rust, Python and TypeScript:

- **`Driver::on_commit` / `onCommit` (pre-publication persistence hook):** runs after an accepted transition and **before** `Actor` mutates its in-memory state or queues effects. If `on_commit` fails or is cancelled, the actor remains in its pre-transition state with zero queued effects and retains the triggering event in `pending_events` for retry. Make `on_commit` idempotent (e.g. keyed by transition or event ID) in case `run()` is cancelled while `on_commit` is in flight and the retained event is retried. Process-crash durability still requires persisting state and effects to durable storage inside `on_commit`.
- **`Actor::pending_effects` & `Actor::pending_events` / `pendingEffects` & `pendingEvents` (in-process continuation queues):** once `on_commit` succeeds, emitted effects are queued and popped one at a time right before `handle` executes, and any follow-up events returned by `handle` are appended to `pending_events`. If `run()` returns an error or is cancelled mid-batch, any unstarted effects and already-received follow-up events remain in these in-process queues and are drained first on the next `run()` call. The single in-flight effect being awaited at cancellation is owned by `handle` and must be idempotent or reconciled via the driver's durable store.

## Lock order

A circular lock wait would require a chain of held-to-requested edges leading back to the first lock. An acyclic graph rules that out **if exploration finished and every possible blocking acquisition is modeled**. A cycle flags a potential ordering problem, not necessarily a feasible deadlock: its edges may come from mutually exclusive paths. A capped search can miss edges, so check `graph.is_exhaustive()` or the [lock-order report](utilities.md#lock-order).
