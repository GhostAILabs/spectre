# Concepts

## One decision, two ways to run it

Suppose a payment provider times out. Should the server send another charge? Give that decision to the machine, not the HTTP client. A timeout and a definitive decline need different events if they justify different actions.

| Role | Payment example | Contract |
| --- | --- | --- |
| `Machine` | Move from `Draft` to `Authorizing` and request `Charge(100)`. | Compute the next state and effects from state, event and context. No I/O, clock reads or hidden randomness. |
| `Driver` | Call the provider with an idempotency key and return its reply. | Supply events through `next_event` (`nextEvent`), execute effects through `handle` and return follow-up events. |
| `Actor` | Remember that authorization is pending when a duplicate submission arrives. | Hold the state and process one event at a time. Use `step` for a script or await an actor with a driver. |

The verifier replaces the driver with an event generator. It can try both a late success and a retry from the same state. The actor follows one execution. In every language the actor only runs transitions; it doesn't check rules. In Python and TypeScript, `machine.actor(check_rules=True)` (`{ checkRules: true }`) opts in to checking safety rules, not reachability, on every step.

**State is more than phase.** Two `Captured` payments can have different remaining balances. For asynchronous refunds, store pending and completed amounts. Reserve the money before emitting `Refund`; a timeout alone isn't evidence that it's safe to release the reservation. In Rust, `HasPhase` supplies `phase` and `is_terminal`; the bindings accept `phase` and `terminal` callbacks.

**Acceptance is more than a state change.** Returning `None` (Rust or Python) or `null` (TypeScript) rejects an input: unchanged state, no effects. An accepted read can keep the same state and emit a response. Even a step with no observable change can be accepted. Inspect `step`'s `accepted` field rather than comparing states.

For standalone synchronous stepping, prefer `actor.step_with(&event, |fx| ...)` (Rust), `actor.stepWith(event, (fx) => ...)` (TypeScript), or `actor.step_with(event, handle)` / `driver.step_with(event, handle)` (Python) so every emitted effect is handled in order. When calling `Actor::step` directly in Rust, `StepOutcome` is `#[must_use]` and its `effects` field is a `PendingEffects<M::Effect>` drop guard that panics if dropped non-empty without consuming (`into_vec()`, `drain()`, `handle_each(...)`, `IntoIterator`) or explicitly ignoring (`.ignore()` / `StepOutcome::ignore_effects()`). This drop guard is **debug-only (`#[cfg(debug_assertions)]`) and Rust-only** — release Rust builds and TypeScript/Python bindings do not panic on dropped effects.

## Where to put a guarantee

| Layer | What it provides | Example |
| --- | --- | --- |
| [Core (Layer 0)](../crates/spectre/src/core/) | Runtime contracts, `System` and `Network`, verification primitives, search and symbolic proof engines. | `post` inspects a transition and its effects. |
| [Util (Layer 1)](../crates/spectre/src/util/) | Derived rules, diagnostics, phase graphs, driver adapters, network presets, lock-order analysis and optional `interop` worker RPC. | `no_effects_in` installs a `post` guarded by the source phase. |

The optional [spectre-macros](../crates/spectre-macros/) crate is Layer 1 Rust shorthand. The default `derive` feature enables derives such as `Phase` and `Machine`; the latter dispatches between node types in a [system](systems.md). Derives don't add proof obligations. Use `--no-default-features` to implement traits by hand. Enable `verify` for explicit checks or `smt` for symbolic proofs (it enables `verify` too). See the [feature definitions](../crates/spectre/Cargo.toml).

## What a passing check guarantees

| Result | What follows | What remains open |
| --- | --- | --- |
| [Exhaustive BFS](verification.md) with a sound state key | Safety rules hold for every modeled reachable state and generated, permitted step. Requested reachability targets have routes from every reachable state. | Omitted seeds, events, interleavings and behavior excluded by assumptions. Fairness and temporal properties: a scheduler need not take an available route. |
| Bounded BFS or fuzzing without a violation | The steps examined passed. | Unexplored paths, graph-wide reachability, fairness and temporal properties. |
| [SMT](smt.md) `Proved` | Initial conditions establish the invariants and symbolic steps preserve them under the assumptions. | Progress, fairness, temporal properties, unmodeled behavior and any discrepancy between the symbolic and concrete steps. |
| [Exhaustive acyclic lock order](systems.md#lock-order) | Modeled lock acquisitions cannot form a circular wait. | Other waits, starvation and failure to release a lock. |

**No fairness, no temporal properties.** Every row above is a safety or graph-reachability result. Spectre has no fairness assumptions and does not check temporal properties such as "every request is eventually served" (`AF`) or "this happens infinitely often". `can_always_reach` proves that an exit exists from every reachable state (`AG EF`), not that any execution takes it: a scheduler that picks `Retry` forever satisfies it. To rule out starvation, turn it into a safety property with a [bounded-wait counter](verification.md#bounded-starvation).

These conclusions depend on deterministic callbacks, fixed context and state that carries every fact the next decision needs. A proof that the machine requests one charge says nothing about how many times the driver submits it.

## Commit and recovery

For a driver-managed run, separate two failure windows:

1. **Before publication.** On an accepted step, `on_commit(next, effects)` (`onCommit`) can persist the new state and outgoing work together. If the hook fails, the actor retains the triggering event without advancing state or queuing the new effects. Make the hook idempotent: storage may have committed even if the caller never saw success.
2. **After publication.** The actor advances and queues effects. It removes each effect before awaiting `handle`. A failed call can leave the provider's outcome unknown. Reconcile that effect separately; the next run resumes unstarted effects and queued replies, not the in-flight call.

Keep the actor to inspect `pending_effects` and `pending_events` (`pendingEffects`, `pendingEvents`). In Rust use `actor.run().await` rather than consuming it with `actor.await`. The queues survive an interrupted run **in memory**, not a process crash. Test crash recovery against durable storage and the actual provider.

Previous: [Getting started](getting-started.md) | Next: [Explicit-state verification](verification.md)
