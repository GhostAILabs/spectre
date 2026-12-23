# Working with coding agents

## Human + agent workflow

**`Machine` + `Driver` = `Actor`.** Keep the decisions small enough to review separately from the code that talks to the outside world.

1. **Humans author or review the `Machine` and its proof.** Agree on the state, events, effects and rules. Check that the event generator includes failures and retries the real system can deliver. Review what the proof assumes, not just whether it passed.
2. **The agent writes and iterates on the `Driver`.** Put socket reads, database calls and provider adapters here. Translate outcomes into events and execute only the effects the machine requests. Integration-test delivery, retries and recovery.
3. **Run the pair as an `Actor`.** Use the same pure transition in production and verification. The actor does not check proof rules at runtime. A proof that the machine emits one charge cannot stop a driver from submitting it twice.

For example, a timeout after sending a charge is not evidence that the provider rejected it. If the distinction affects whether another charge is allowed, model it explicitly. Ask the agent to bring that decision back for review rather than adding a retry inside the driver.

### Example handoff

> Implement the payment driver without changing the machine, event generator or rules. Preserve the idempotency key across retries. Test a timeout after the provider accepts a charge, duplicate callbacks and a restart with a pending charge. If an outcome has no matching event, describe the missing case before changing the model. Report the proof results and integration tests separately.

For Rust, implement `Driver<M>` and await `Actor::new(init, ctx, driver)`. Use `Actor::standalone(init, ctx)` to step through individual events. In Python and TypeScript, use `await model.actor(init, driver)`. See the [runtime guide](guide.md#rust) for driver methods and alternatives.

## Review the proof

Use one model for [verification, replay and regression tests](guide.md#run-the-same-proof-in-three-languages). Review these choices before accepting a passing result:

1. **Starting states.** Include both a fresh start and legitimate recovery states, such as a pending refund restored after a restart. Use `verify_from_seeds` in Rust or `seeds` in Python and TypeScript.
2. **Events.** Generate failures, timer ticks, duplicates and reordered inputs wherever the contract permits them. With 40 cents remaining, try refunds of 0, 1, 40 and 41. Keep sending events after cancellation to check terminal immutability.
3. **Independent rules.** Use `pre` to check a guaranteed assumption, not to filter requests. Use invariants for state limits and postconditions for changes and effects. A check that `refunded <= captured` can miss a bug that increases both values. On refund success, require captured cents to stay fixed and refunded cents to increase by the previous pending amount.
4. **State abstraction.** Review every [state key](guide.md#state-abstraction). An ID used only for logging may be safe to ignore. An ID that determines whether a retry is a duplicate is not.
5. **A negative test.** Temporarily emit a duplicate refund. Confirm the intended rule fails, then remove the fault. If the test still passes, check whether the generator reaches that branch and the rule counts effects.

### Require a complete search

For a finite model, fail the test on a broken rule **or** an incomplete search:

| Language | Run | Assert |
| --- | --- | --- |
| Rust | `let report = model.check(10_000);` (or `model.verify(VerifyConfig::exhaustive(10_000))`) | `assert_verified!(result, exhaustive);` |
| Python | `report = model.verify(init, fuzz=False)` | `report.assert_ok(exhaustive=True)` |
| TypeScript | `const report = model.verify(init, { fuzz: false });` | `assertVerified(report, { exhaustive: true });` |

Check phase coverage and [advisory lints](guide.md#inspect-traces-formatters-and-advisory-lints). A generator that returns no events can finish immediately. Warnings do not fail the proof. Assert that `report.lints` is empty if warnings should fail the test.

For lock-order checks, require both an acyclic result and an [exhaustive search](guide.md#check-lock-acquisition-order). For terminal reachability, remember that a path to a terminal state does not guarantee that every execution will take it.

### Fuzz longer sequences separately

These settings sample 500 traces of up to 24 steps with seed 7:

- Rust: `VerifyConfig::fuzz(500, 24, 7)`
- Python: `model.verify(init, max_states=0, fuzz={"iterations": 500, "max_steps": 24, "rng_seed": 7})`
- TypeScript: `model.verify(init, { maxStates: 0, fuzz: { iterations: 500, maxSteps: 24, rngSeed: 7 } })`

Record the seed, starting states and search limits. A passing fuzz test means no violation was found within that budget. Do not report it as an exhaustive proof.

## Diagnose a failure

Read the failing rule, message and trace from Rust’s `Err` or `report.violation` in Python and TypeScript. An empty trace can mean the starting state already violates an invariant. [Replay the trace](guide.md#replay-a-failure-and-keep-it-as-a-test) from the failing seed, then use a runner to inspect each step. Check that each event is possible from the preceding state, especially after shrinking.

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
- Run the driver integration tests separately. List any provider behavior that remains untested and flag changes to the machine or rules for human review.
