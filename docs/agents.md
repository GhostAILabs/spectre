# Using Spectre as a coding agent

**Write the machine and rules → run `verify()` → replay the shrunk trace → fix the cause → rerun.** Keep the failing sequence as a regression test. For language-specific calls, see [Writing proofs with Spectre](guide.md#run-the-same-proof-in-three-languages).

## Human + Agent workflow (`Machine` + `Driver` = `Actor`)

Spectre's 3-word runtime split is built for safe human-and-agent collaboration:

- **Humans author or review the small, verified `Machine` + rules/proofs.** Because `Machine::transition` is pure, deterministic, and small, a human can audit the state, events, effects, and safety/liveness rules quickly—and Spectre exhaustively verifies every reachable transition.
- **Coding agents safely generate and iterate on the unverified `Driver` / I/O shell.** Sockets, SQL queries, retries, and SDK adapters live inside `impl Driver<M>` (or a Python/TypeScript driver object). Even if an agent reorders events, retries a call, or hits an unexpected timeout in the `Driver`, the verified `Machine` enforces every safety and liveness invariant at the boundary before any illegal effect can be emitted.
- **`Actor` wires them together with zero hidden spawning.** In Rust `Actor::new(init, ctx, driver)` implements `IntoFuture` (`actor.await` or `tokio::spawn(actor.into_future())`); Python (`model.actor(init, driver)`) and TypeScript (`model.actor(init, driver)`) support direct `await actor`.

## Separate decisions from delivery

Use the same pure `transition` in production and in verification. Pass time, configuration and external outcomes explicitly. Return a new state and effects without mutating the input, reading the clock or making network calls.

Keep persistence, retries and effect delivery in a thin `Driver` shell. Integration-test that shell. If a retry changes what the application is allowed to do, put that decision in the `Machine` and represent the retry as an event.

Choose a production runtime and test how it stops:

- **Rust (`Machine` + `Driver` = `Actor`)**: Implement `Driver<M>` on your I/O struct (or use `driver::fn_driver`) and run `Actor::new(init, ctx, driver)` via `actor.await` or `tokio::spawn(actor.into_future())`. For synchronous or single-event driving, use `Actor::standalone(init, ctx)` (`dispatch`, `drive`, `try_drive`, `run_async`). Enable `features = ["tokio"]` for `TokioDriver` (channel + `on_tick` timer), or use `ReconcileDriver` for bounded Kubernetes-style reconciliation.
- **Python**: Pair a `Model` with any `{next_event, handle}` driver via `model.actor(init, driver)` (`await actor`), or use `spectre.AsyncioDriver` for queue + `on_tick` loops.
- **TypeScript**: Pair a `defineMachine` model with any `{ nextEvent, handle }` driver via `model.actor(init, driver)` (`await actor`), or use `AsyncDriver` (`dispatch`, `reconcileOnce`).

Include periodic timer events (`on_tick`) in the proof.

## Define one model for verification and regression tests

- Rust: `Model::new(ctx, events, rules)`. Prefer `RuleSet` helpers over custom checks: `.terminal_immutable()` forbids changes and effects after termination, `.forbid_phase(name, phase)` excludes a phase, `.allow_phase_transitions(name, allow)` checks each phase pair, `.in_phase` / `.on_enter` / `.on_exit` / `.on_transition` scope invariants and post-conditions to specific phases or phase transitions (`on_enter`/`on_exit` exclude same-phase self-transitions, while `on_transition(A, A, ...)` includes them), and `.can_always_reach_terminal()` checks that every reachable state has some path to a terminal state (not that every execution necessarily terminates; incomplete exploration produces a lint rather than a proof).
- Python: `spectre.Model(transition, events, phase, invariants=..., post=...)`.
- TypeScript: `defineMachine({ transition, events, phase, invariants, post })`.

Python and TypeScript accept a fixed event list or a callback. Reuse the same model when debugging so the rules cannot drift between tests.

1. **Choose starting states.** Use `init` for the normal entry point. Use `seeds` (`verify_from_seeds` in Rust) for multiple legitimate entry points, such as a fresh payment and a pending refund restored after a restart. Include at least one seed. Keep the fresh start so recovery tests do not replace checks of how the system got there.
2. **Define `events(state)` from the input contract.** Include success, failure, duplicate delivery and reordering wherever the caller or transport permits them. For a refund with 40 cents remaining, try 0, 1, 40 and 41. Do not generate only requests the transition will accept. To test terminal immutability, keep sending events after cancellation.
3. **Write independent rules.** Use `pre` to check a guaranteed input assumption, not to filter a rejected request. Use an invariant for a state limit and a post-condition for changes and effects. Give each rule a name that identifies the broken promise.
4. **Check that the rules can fail.** Temporarily make the machine emit a duplicate refund. Confirm the intended rule fails, then remove the deliberate fault. If the run stays green, check whether the generator reaches the branch and whether the rule counts effects.

For example, checking `next.refunded <= next.captured` alone lets a bug increase both amounts. Add a `post` rule: on refund success, captured cents must stay fixed and refunded cents must increase by exactly the **previous** pending amount. Compare against the old state, not a value recomputed by the transition under test.

### Choose the search budget

Start with a small finite model and breadth-first search. By default, fail the test on a broken rule **or** an incomplete search:

| Language | Run | Assert |
| --- | --- | --- |
| Rust | `let result = model.verify(&init, VerifyConfig::exhaustive(10_000));` | `assert_verified!(result, exhaustive);` |
| Python | `report = model.verify(init, fuzz=False)` | `report.assert_ok(exhaustive=True)` |
| TypeScript | `const report = model.verify(init, { fuzz: false });` | `assertVerified(report, { exhaustive: true });` |

Check that expected phases were reached; a generator that returns no events can finish immediately. Attach advisory lints to catch coverage gaps automatically:

- **Phase coverage:** In Rust, `#[derive(Phase)]` generates `MyPhase::ALL` — pass it to `RuleSet::require_phases(MyPhase::ALL)`. Use `require_phases=[...]` in Python and `requirePhases: [...]` in TypeScript.
- **Dead-end states:** Enable `.warn_dead_ends()` in Rust, `warn_dead_ends=True` in Python, or `warnDeadEnds: true` in TypeScript to flag non-terminal states with no progress transitions.
- **Custom lints:** Use `RuleSet::lint(name, fn)` in Rust or `lints` in Python and TypeScript.

Lints are **advisory warnings**: they populate `report.lints` and appear in formatted reports, and they do **not** fail `is_ok()` (`report.ok`). Inspect `report.has_lints()` (`report.hasLints` in TypeScript) if you want a test to fail on warnings. In Rust, use `assert_verified!(result, &init, &ctx, exhaustive)` to include a replay on failure.

For a larger model, use `VerifyConfig::default()` (`Mode::Auto`, which saturates BFS up to 10,000 states and falls back to seeded fuzzing automatically) or configure fuzzing explicitly. To fuzz directly without running BFS first, set the BFS state cap to zero in Python and TypeScript. These examples use 500 iterations of up to 24 steps with seed 7:

- Rust: `VerifyConfig::fuzz(500, 24, 7)`
- Python: `model.verify(init, max_states=0, fuzz={"iterations": 500, "max_steps": 24, "rng_seed": 7})`
- TypeScript: `model.verify(init, { maxStates: 0, fuzz: { iterations: 500, maxSteps: 24, rngSeed: 7 } })`

Keep fuzz tests separate and omit the exhaustive assertion there. Increase the step limit for longer sequences or the iteration count for more attempts. Record the random seed, starting states and options so the run is repeatable. A non-exhaustive pass means no violation was found within that search.

## Diagnose a failure

1. Read `kind`, `rule`, `message`, `trace`, and `steps` from Rust’s `Err` or `report.violation` in Python and TypeScript. Each `TraceStep` in `steps` records `step`, `event`, `prev_state` / `prevState`, `next_state` / `nextState`, and `effects`. An empty trace can mean the starting state already violates an invariant.
2. Render reports or violations with `format_pretty()`, `format_compact()`, or `format_json()` in Rust and Python (`formatPretty()`, `formatCompact()`, `formatJson()` in TypeScript) — use `format_json()` / `formatJson()` when feeding counterexamples into automated tooling.
3. Select the failing start by `seed_index` (Rust and Python) or `seedIndex` (TypeScript). The index starts at zero. Count `init` first if supplied alongside `seeds`.
4. Reproduce with `model.replay(&init, &trace)` in Rust or `model.replay(init, trace)` in Python and TypeScript.
5. Start `model.runner(init)` and call `run.step(event)` for each event. Compare the old state, event, next state and effects. A failed step does not advance the runner.
6. Check each event against `events(state)`. Shrinking can remove a step that enabled a later event. If the shortened path is impossible, reproduce the original search before changing production logic.

Suppose `no_second_refund` fails starting from a captured 100-cent payment:

| Step | Event | Pending after step | Effects |
| --- | --- | ---: | --- |
| 1 | `RequestRefund(60)` | 60 | `Refund(60)` |
| 2 | `RequestRefund(60)` | 60 | `Refund(60)` |

The balance looks valid after both steps. The second effect is the first sign of trouble. Check three possible causes:

1. **Bug in `transition`.** If requests can repeat and only one refund may be pending, reject the second request without emitting an effect. Test both steps, including the first valid effect.
2. **Impossible input from `events(state)`.** If the boundary guarantees deduplication before delivery, model that guarantee using request IDs. Two requests for the same amount need not have the same ID. Confirm the guarantee in an integration test before removing a case.
3. **Incorrect rule.** If the contract permits retrying the same refund with the same idempotency key, a blanket ban on repeat effects is too strict. Check that the retry preserves the key and amount and cannot create a second debit.

## Before reporting success

- Fix the cause and keep the trace as a regression test. Assert the expected effects, not just the final balance.
- Rerun verification with the original settings and run the package tests. Report whether the search was exhaustive and which assumptions limit the result.
- For lock-order proofs, require both an acyclic result and an exhaustive search. If the search stopped early, report the state count and raise the cap or simplify the model.
  - Rust: Check `graph.is_exhaustive()` and `graph.states_explored()` on the `LockOrderGraph` from `check_lock_order`.
  - Python: `spectre.check_lock_order` returns a `LockOrderReport` with `ok`, `cycle`, `states_explored` and `is_exhaustive`.
  - TypeScript: `checkLockOrder` returns `{ ok, cycle, statesExplored, isExhaustive }` on failure and `edges` instead of `cycle` on success.
