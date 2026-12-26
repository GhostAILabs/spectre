# Explicit-state verification

Start with the mistake you want to catch. A duplicate payment request might leave the balance unchanged but send a second `Charge`. Generate `Submit` even while authorization is pending. Check the outgoing effects, not just the balance.

In the [Rust payment tests](../examples/rust/concurrent_payments/concurrent_payments.rs), extend the existing rules rather than replacing them:

```rust
let rules = payment_rules::<M>().post("duplicate submit cannot charge", |prev, ev, _, fx| {
    !matches!((prev, ev), (S::Authorizing(..), Ev::Submit))
        || !fx.iter().any(|effect| matches!(effect, Fx::Charge(_)))
});
Proof::new(INIT, events, rules).verify(10_000).assert_ok();
```

Use `Proof::with_ctx(init, ctx, events, rules)` for non-unit context. In Python and TypeScript, chain rules on `Machine` and call `machine.verify(10_000)`. Include valid recovery states with `verify_from_seeds` in Rust or `seeds` in the bindings.

## Generating events

Prefer bounded event-space generators over hand-written event lists so adding a variant or field cannot silently drop cases from a proof. All three fail closed on unbounded fields or empty domains:

- **Rust**: derive `#[derive(EventSpace)]` (annotating unbounded fields such as `u32` or `String` with `#[domain(1..=3)]` or `#[domain("a", "b")]`) and pass `OrderEvent::all_events()` to `Proof::with_finite_events`.
- **TypeScript**: `eventSpace({ Submit: { qty: [1, 2, 3], express: [true, false] }, Cancel: {} })` (pass `{ tag: "kind" }` to customize the discriminator key).
- **Python**: `event_space(Union[Submit, Cancel], qty=range(1, 4))` (supports `Enum`/`Flag`, `bool`, `Literal`, `Optional`/`Union`, and `dataclass` types).

## Rule callbacks

Each primitive takes a name and a callback. Rust and Python use the names below; TypeScript uses camelCase. Rust safety callbacks can return `bool` or `Result<(), E>` where `E: Into<String>` supplies a failure message.

| Rule | Callback arguments | Question |
| --- | --- | --- |
| `invariant` | `state` | Does every seed and accepted successor satisfy the constraint? |
| `assume` | `state, event` | Is this input in scope? False skips the pair, including all step checks. |
| `pre` | `state, event` | Must this be true before processing the event? False is a violation. |
| `post` | `prev, event, next, effects` | Did the step behave correctly? Rejection supplies the unchanged state and no effects. |
| `post_accepted` | Same as `post` | Did an accepted step meet its obligations, including an accepted self-loop? |
| `can_always_reach` | `state` | Is this a target that must remain reachable? |
| `count_transitions` | Same as `post` | Which checked steps should increment `report.counters[name]`? |
| `track_max` | `state` | Which nonnegative value should contribute to `report.maxima[name]`? |
| `lint` | `report` | Do the completed statistics warrant a warning? |

If a customer can request a 150-cent refund on a 100-cent payment, **don't** assume the request fits. Generate it and use `post` to require no balance change or refund effect. Reserve `assume` for guarantees enforced elsewhere. Review all names in `report.assumptions`: an assumption can remove the only path to a bug or the only exit from a state.

## BFS or fuzzing?

Breadth-first search (BFS) starts a queue with the seeds. For each state, it tries each permitted event and checks the step **before** deduplicating the successor. Different inputs reaching the same state can still violate different postconditions. With finite event lists and finitely many reachable states, emptying the queue covers every modeled path: any first missing state would have a predecessor whose outgoing steps were already tried.

- `proof.verify(10_000)` uses BFS with a state cap. Reaching the count is not itself failure; leaving states unexplored is. `VerifyConfig::exhaustive(10_000).with_max_depth(20)` also bounds depth.
- `VerifyConfig::fuzz(500, 24, 7)` samples 500 walks of up to 24 steps with seed 7. Save the seed, configuration and failing starting state. See [binding equivalents](agents.md#fuzz-longer-sequences-separately).
- `VerifyConfig::auto()` starts with BFS and falls back to fuzzing if incomplete. Sampling cannot turn an incomplete search into an exhaustive one. Combined counters sum both runs; maxima take the larger value from either run.

| Intent | Rust (`VerifyResultExt`) | Python | TypeScript |
| --- | --- | --- | --- |
| Require no violation, complete search and no lints | `.assert_ok()` | `.assert_ok()` | `.assertOk()` |
| Permit incomplete exploration and warnings | `.assert_ok_bounded()` | `.assert_ok(exhaustive=False, allow_lints=True)` | `.assertOk({ exhaustive: false, allowLints: true })` |

Rust's bounded assertion also requires at least one explored state. In the bindings, omit the lint override to keep warnings fatal. Always inspect `report.exhaustive` and `report.lints` when relaxing assertions.

## State abstraction

BFS expands only the first state for each key. A request ID used solely for logging may be safe to omit; a key used to deduplicate payments isn't. For a job whose only relevant fields are phase and retries:

| Language | Projection |
| --- | --- |
| Rust | `proof.state_key(\|s\| (s.phase.clone(), s.retries))` |
| Python | `state_key=lambda s: (s["phase"], s["retries"])` |
| TypeScript | `stateKey: s => [s.phase, s.retries]` |

**Exhaustive now describes the keyed graph.** Merged states must agree on available inputs, rule outcomes, target membership and relevant observations. Corresponding steps must have equivalent effects and successor keys. A target disagreement can trigger a lint. The absence of a warning does not prove equivalence.

Rules still see concrete steps. If `0 → 1 → 2` all share a key, `track_max` can see `1` but miss `2` because it never expands `1`. Preserve fields needed for exact statistics. A transition count measures checked steps, not visits across all possible histories; fuzzing can revisit a step.

## Reachability

`can_always_reach` starts from matching states and walks edges backward. Every marked state has a route to a target, including a zero-step route from a target itself. A failure trace leads **to an unmarked state**, not through every failed escape attempt. Incomplete BFS and fuzzing skip this graph check with a warning because an unexplored edge might be the only exit.

`can_always_reach_terminal()` uses terminal states as targets. If `Retry` loops and `Cancel` exits, cancellation is possible even if the scheduler picks `Retry` forever.

This is reachability (`AG EF`: from every reachable state, some path leads to a target), **not liveness**. Spectre has no fairness assumptions and checks no temporal properties, so it cannot prove that a target is *eventually* reached (`AF`). A failure reports kind `reachability`.

### Bounded starvation

To bound how long a *runnable* process can be passed over, check a safety property: **no runnable process is skipped more than N decisions in a row**. Count the wait in the state and let an invariant bound it. This says nothing about a process that is blocked forever or a system that has halted; pair it with `can_always_reach` or the dead-end checks for those.

1. Add a counter per process, such as `waited: [u8; P]`. Increment it with `saturating_add` and keep `N < 255`; at `N = 255` a saturated `u8` can never exceed the bound and the invariant passes vacuously.
2. On every scheduling decision, reset the chosen process's counter and increment the counter of every other process that was runnable. Reset the counter of a blocked process too, so the count covers one unbroken runnable stretch.
3. Require the bound: `rules.invariant("bounded wait", |s| s.waited.iter().all(|w| *w <= N))`.
4. Generate **every** choice the real scheduler could make, not only the fair ones, and run an exhaustive search.

A pass means that no modeled schedule skips a runnable process more than `N` times in a row. A failure trace is a starving schedule. The search stops at the first violation, so the counters stay finite. Keep the counters in any `state_key`; dropping them merges states that differ in how long someone has waited. If the scheduler really is unfair (for example, strict priority), the check fails. That is the correct answer, not something to hide with `assume`.

## Derived helpers

These [Rust helpers](../crates/spectre/src/util/verify/rules.rs) install ordinary rules. Choose by the observation that matters:

| Observation | Helpers and boundaries |
| --- | --- |
| State | `never` negates a predicate, `forbid_phase` excludes a phase, `in_phase` scopes an invariant. Seeds count. |
| Phase change | `on_enter` and `on_exit` require a phase change. `on_transition` can also match a same-phase step. `allow_phase_transitions` and `forbid_transition` see rejections too. |
| Effects | `no_effects_in` and `forbid_effect_in` inspect the **source** phase. `effect_requires` checks a condition on the previous state, event and next state when a matching effect occurs. |
| Terminal state | `terminal_immutable` requires unchanged state and no effects. Generate late replies even after cancellation or this may test nothing. |

### Coverage and lints

- `require_phases` flags missing phases. `warn_vacuous_rules` flags untested guards, including `in_phase`, `on_enter`, `on_exit` and `on_transition`. Check whether the generator reaches the source phase for `forbid_effect_in` too.
- `warn_dead_ends` looks for nonterminal states with no state-changing step. `warn_dead_events` looks for events that never changed state **or** emitted effects. An effect-only loop can be a dead end without its event being dead.
- `warn_high_branching` flags event lists longer than the chosen limit. Check the generator before raising the budget.

Inspect `proof.graph().to_mermaid()` or `machine.graph()` for unexpected phase edges. A phase diagram can hide distinctions between states in the same phase.

## Replay a failure

1. Read Rust's `Err` or the binding report's `violation`. Use `format_pretty()` (`formatPretty()`) for the trace, `format_compact()` for CI or `format_json()` for tooling. An empty trace can mean a bad seed.
2. Replay the events with `proof.replay(&trace)` or `machine.replay(trace)` from the correct start. Use `proof.replay_from` for a different Rust seed. Check each step with a standalone actor and inspect `accepted` and `effects`.
3. Find the first wrong decision. In the duplicate-charge case, reject the duplicate or accept it without issuing a charge. Keep a regression test for **both** the first valid effect and its absence on retry. Rerun the broad search too.

The event-aware safety shrinker tries deleting chunks and then individual steps, checking enabled events and preserving the failing rule name and kind. It can substitute equivalent events; the result need not be globally shortest. Replaying a reachability trace cannot prove that an exit is missing. Rerun the graph search for that.

Previous: [Concepts](concepts.md) | Next: [Symbolic proofs](smt.md)
