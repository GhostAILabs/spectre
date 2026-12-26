# Working with coding agents

Start by writing down a failure a human would reject, such as two refunds for one request. Ask the agent to reproduce it before changing the implementation. Keep the guarantee fixed while iterating on the code.

## Divide the work

Review the machine's decisions separately from the driver's I/O. A useful handoff gives the agent a verified machine and a clear list of outcomes the driver must handle.

1. **Humans author or review the `Machine` and its proof.** Agree on the state, events, effects and rules. Check that the event generator includes failures and retries the real system can deliver. Review what the proof assumes, not just whether it passed.
2. **The agent writes and iterates on the `Driver`.** Put socket reads, database calls and provider adapters here. Translate outcomes into events and execute only the effects the machine requests. Integration-test delivery, retries and recovery.
3. **Run the pair as an `Actor`.** Use the same pure transition in production and verification. The actor runs without rules in every language. Python and TypeScript can opt in to safety-rule checks, not reachability, with `machine.actor(check_rules=True)` (`{ checkRules: true }`). A proof that the machine emits one charge cannot stop a driver from submitting it twice.
   - For standalone synchronous stepping (scripts, tests, or non-driver adapters), prefer `actor.step_with(&event, |fx| ...)` (Rust), `actor.stepWith(event, (fx) => ...)` (TypeScript), and `actor.step_with(event, handle)` / `driver.step_with(event, handle)` (Python) over calling `step()` and manually draining effects.
   - In Rust, `StepOutcome::effects` is wrapped in `PendingEffects<M::Effect>`, which panics on drop if non-empty effects were neither consumed (`into_vec()`, `drain()`, `handle_each(...)`, `IntoIterator`) nor explicitly ignored (`.ignore()` / `StepOutcome::ignore_effects()`). This drop guard is **debug-only (`#[cfg(debug_assertions)]`) and Rust-only** — release Rust builds and TypeScript/Python bindings do not panic on dropped effects, so treat `step_with` / `stepWith` as the default pattern in every language.

For example, a timeout after sending a charge is not evidence that the provider rejected it. If the distinction affects whether another charge is allowed, model it explicitly. Ask the agent to bring that decision back for review rather than adding a retry inside the driver.

### Example handoff

> Implement the payment driver without changing the machine, event generator or rules. Preserve the idempotency key across retries. Test a timeout after the provider accepts a charge, duplicate callbacks and a restart with a pending charge. If an outcome has no matching event, describe the missing case before changing the model. Report the proof results and integration tests separately.

In Rust, implement `Driver<M>`. Use `actor.run().await` if you need to inspect the actor after an error: state advances before effects run. In Python and TypeScript, use `await machine.actor(driver)`. See the [driver quickstart](getting-started.md) for examples.

## Review the proof

Use one model for [verification, replay and regression tests](verification.md). Review these choices before accepting a passing result:

1. **Starting states.** Include both a fresh start and legitimate recovery states, such as a pending refund restored after a restart. Use `verify_from_seeds` in Rust or `seeds` in Python and TypeScript.
2. **Events.** Generate failures, timer ticks, duplicates and reordered inputs wherever the contract permits them. With 40 cents remaining, try refunds of 0, 1, 40 and 41. Keep sending events after cancellation to check terminal immutability. Prefer bounded event-space generators over hand-written `Vec<Event>` / arrays / lists so new variants or field combinations are not silently omitted from proofs:
   - Rust: derive `#[derive(EventSpace)]` (using `#[domain(...)]` for unbounded fields like `u32` or `String`) and pass `MyEvent::all_events()` to `Proof::with_finite_events`.
   - TypeScript: build the event list with `eventSpace({ Variant: { field: [...] }, ... })`.
   - Python: build the event list with `event_space(EventType, field=...)`.
   All three fail closed if a field is unbounded or a domain is empty.
3. **Independent rules.** Use `pre` to check a guaranteed assumption, not to filter requests. Use invariants for state limits and postconditions for changes and effects. A check that `refunded <= captured` can miss a bug that increases both values. On refund success, require captured cents to stay fixed and refunded cents to increase by the previous pending amount.
4. **State abstraction.** Review every [state key](verification.md#state-abstraction). An ID used only for logging may be safe to ignore. An ID that determines whether a retry is a duplicate is not.
5. **A negative test.** Temporarily emit a duplicate refund. Confirm the intended rule fails, then remove the fault. If the test still passes, check whether the generator reaches that branch and the rule counts effects.

### Require a complete search

For a finite model, fail the test on a broken rule, an incomplete search, or any lint warning:

| Language | Require a clean run |
| --- | --- |
| Rust | `let report = proof.verify(10_000).assert_ok();` |
| Python | `report = machine.verify(10_000).assert_ok()` |
| TypeScript | `const report = machine.verify(10_000).assertOk();` |

A generator that returns no events can finish immediately. Check [phase coverage and advisory lints](verification.md#coverage-and-lints) to catch gaps in the model.

For lock-order checks, require both an acyclic result and an [exhaustive search](systems.md#lock-order). For terminal reachability, remember that a path to a terminal state does not guarantee that every execution will take it.

### Fuzz longer sequences separately

These settings sample 500 traces of up to 24 steps with seed 7:

- Rust: `proof.verify(VerifyConfig::fuzz(500, 24, 7))`
- Python: `machine.verify(max_states=0, fuzz=FuzzOptions(iterations=500, max_steps=24, rng_seed=7))`
- TypeScript: `machine.verify({ maxStates: 0, fuzz: { iterations: 500, maxSteps: 24, rngSeed: 7 } })`

Record the seed, starting states and search limits. A passing fuzz test means no violation was found within that budget. Do not report it as an exhaustive proof.

## Diagnose a failure

Read the failing rule, message and trace from Rust’s `Err` or `report.violation` in Python and TypeScript. An empty trace can mean the starting state already violates an invariant. [Replay the trace](verification.md#replay-a-failure) from the failing seed, then use an actor to inspect each step. Check that each event is possible from the preceding state, especially after shrinking.

Suppose `no_second_refund` fails on a captured 100-cent payment:

| Step | Event | Pending after step | Effects |
| --- | --- | ---: | --- |
| 1 | `RequestRefund(60)` | 60 | `Refund(60)` |
| 2 | `RequestRefund(60)` | 60 | `Refund(60)` |

The balance looks valid after both steps. The second effect is the first sign of trouble. Check three possible causes:

1. **Transition bug.** If only one refund may be pending, reject the second request without emitting another effect. Check both steps, including the first valid effect.
2. **Impossible input.** If the boundary guarantees deduplication, model that guarantee using request IDs. Two requests for the same amount need not have the same ID. Confirm the guarantee in an integration test before removing a case.
3. **Incorrect rule.** If the contract permits retries with the same idempotency key, a blanket ban on repeat effects may be too strict. Review the contract with a human. Check that retries preserve the key and amount, then test that the provider applies only one debit.

## Before reporting success

- Keep the failing trace as a regression test. Assert the expected effects, not just the final balance.
- Rerun verification with the original settings. Report the search limits, completeness, warnings and assumptions.
- Snapshot or diff `report.scope_summary()` (Rust/Python) / `report.scopeSummary()` (TypeScript) in PR review so reviewers can see at a glance if bounds (`max_states`, `max_depth`, or fuzz `max_steps`), `state_key`, finite event names (or `dynamic` for closure generators), rules, or assumptions changed. Finite event lists (`Proof::with_finite_events` in Rust, list/array `events` in Python/TypeScript) render their exact sorted event labels so removing a failure event shows up directly in the diff.
- Run the driver integration tests separately. List any provider behavior that remains untested and flag changes to the machine or rules for human review.

Previous: [Tutorials](tutorials.md) | Next: [Conformance reference](conformance.md)
