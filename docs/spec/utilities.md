# Layer 1: derived rules and diagnostics

Each Rust `RuleSet` helper below installs one [primitive](primitives.md). The tables give the exact pass conditions, omitting generated names and error text. `P(s)` means `M::phase(s)` and `T(s)` means `M::is_terminal(s)`. A guarded check passes without calling `f` when its guard is false.

## State checks

| Helper | Primitive and condition |
| --- | --- |
| `never(name, pred)` | `invariant`: `!pred(s)` |
| `in_phase(p, name, f)` | `invariant`: if `P(s) == p`, require `f(s)` to pass. |
| `forbid_phase(p)` | `invariant`: `P(s) != p`, including at initialization. |

## Transition checks

For each `post`, let `a = P(prev)` and `b = P(next)`. A guarded `f` receives `(prev, event, next, effects)` and returns a `RuleOutcome`.

| Helper | Primitive and condition |
| --- | --- |
| `on_enter(p, name, f)` | `post`: if `a != p && b == p`, require `f` to pass. |
| `on_exit(p, name, f)` | `post`: if `a == p && b != p`, require `f` to pass. |
| `on_transition(from, to, name, f)` | `post`: if `a == from && b == to`, require `f` to pass. |
| `allow_phase_transitions(name, allow)` | `post`: require `allow(a, b)` on every step, including same-phase steps. |
| `forbid_transition(from, to)` | `post`: `!(a == from && b == to)` |
| `no_effects_in(p)` | `post`: if `a == p`, require `effects.is_empty()`. |
| `forbid_effect_in(p, name, pred)` | `post`: if `a == p`, require `!effects.iter().any(pred)`. |
| `effect_requires(name, is_effect, allowed_when)` | `post`: if `effects.iter().any(is_effect)`, require `allowed_when(prev, event, next)` to pass. |
| `terminal_immutable()` | `post`: if `T(prev)`, require `next == prev && effects.is_empty()`. |

`on_enter` and `on_exit` ignore changes within a phase. Use `on_transition(p, p, name, f)` to check those steps. Both phase-scoped effect helpers (`no_effects_in` and `forbid_effect_in`) look at the **source** phase: `no_effects_in(Refunding)` does not block a refund emitted while entering `Refunding` from `Captured`.

`terminal_immutable()` checks only events you generate. To test late replies, include them in `events(terminal_state)`.

## Reachability

`can_always_reach_terminal()` reduces to `can_always_reach("can_always_reach_terminal", M::is_terminal)`. It requires a route to **some** terminal state from each reachable state, not a promise that execution will stop.

## Graph diagnostics

These warnings describe the explored portion of the model. They do not fail verification.

| Rust helper | When it warns |
| --- | --- |
| `require_phases(expected)` | At least one expected phase is absent from the report's reached phases. |
| `warn_dead_ends()` | BFS found a nonterminal state with no state-changing step. No events and only self-loops both qualify, even when a loop emits effects. Fuzz-only runs warn that this check was skipped. |
| `warn_vacuous_rules()` | A guard for `in_phase`, `on_enter`, `on_exit` or `on_transition` never matched. Check the event generator before trusting the rule. |
| `warn_high_branching(max_events_per_state)` | The largest generated event list was strictly longer than the limit. |
| `warn_dead_events()` | An observed event never changed state or emitted effects. Rust groups events by their `Debug` text. |

An effect-only loop can therefore be a dead end without its event being dead.

## Lock order

`spectre::util::concurrency::check_lock_order(init, ctx, events, held, requested, max_states)` (`util.concurrency.check_lock_order` in Python, `util.concurrency.checkLockOrder` in TypeScript) returns a `LockOrderReport<R>` with the graph, optional cycle, `states_explored`, and `exhaustive`. For each reachable `(state, event)` explored by BFS, it adds an edge from every lock returned by `held(state, event)` to every lock returned by `requested(state, event)`.

Check both `report.is_ok()` (equivalent to `report.cycle.is_none()`) and `report.is_exhaustive()` before relying on an acyclic result.

Report locks held by the **requesting task**, not every lock held in the system. See [what acyclicity proves](guarantees.md#lock-order).

## Network presets (`util::network`)

Preset `Network` configurations for multi-machine `System` verification and Fuzz/DST:

| Helper | Configuration |
| --- | --- |
| `util::network::clean()` | `Network::new()` — reliable per-link FIFO, no faults (`max_in_flight = 8`, `max_faults = None`). |
| `util::network::flaky()` | `Network::new().drop(0.05).duplicate(0.02).reorder(true)` — asynchronous flaky network with canonical sorted-bag reordering. |
| `util::network::chaos()` | `Network::new().drop(0.05).duplicate(0.02).reorder(true).crash(0.01).partition(0.02)` — full chaos profile with node crashes and link partitions. |
