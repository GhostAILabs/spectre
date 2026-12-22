# Using Spectre as a coding agent

**Write the machine and rules → run `verify()` → replay the shrunk trace → fix the cause → rerun.** Keep the failing sequence as a regression test. For language-specific calls, see [Writing proofs with Spectre](guide.md#run-the-same-proof-in-three-languages).

## Separate decisions from delivery

Use the same pure `transition` in production and in verification. Pass time, configuration and external outcomes explicitly. Return a new state and effects without mutating the input, reading the clock or making network calls.

Keep persistence, retries and effect delivery in a thin I/O shell. Integration-test that shell. If a retry changes what the application is allowed to do, put that decision in the machine and represent the retry as an event.

## Define one model for verification and regression tests

- Rust: `Model::new(ctx, events, rules)`. Prefer `RuleSet` helpers over custom checks: `.terminal_immutable()` forbids changes and effects after termination, `.forbid_phase(name, phase)` excludes a phase, and `.allow_phase_transitions(name, allow)` checks each phase pair.
- Python: `spectre_py.Model(transition, events, phase, invariants=..., post=...)`.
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

Check that expected phases were reached; a generator that returns no events can finish immediately. In Rust, use `assert_verified!(result, &init, &ctx, exhaustive)` to include a replay on failure.

For a larger model, use `VerifyConfig::default()` (`Mode::Auto`, which saturates BFS up to 10,000 states and falls back to seeded fuzzing automatically) or configure fuzzing explicitly. For example, use 500 iterations of up to 24 steps with seed 7:

- Rust: `VerifyConfig::fuzz(500, 24, 7)`
- Python: `fuzz={"iterations": 500, "max_steps": 24, "rng_seed": 7}`
- TypeScript: `fuzz: { iterations: 500, maxSteps: 24, rngSeed: 7 }`

Keep fuzz tests separate and omit the exhaustive assertion there. Increase the step limit for longer sequences or the iteration count for more attempts. Record the random seed, starting states and options so the run is repeatable. A non-exhaustive pass means no violation was found within that search.

## Diagnose a failure

1. Read `kind`, `rule`, `message` and `trace` from Rust’s `Err` or `report.violation` in Python and TypeScript. An empty trace can mean the starting state already violates an invariant.
2. Select the failing start by `seed_index` (Rust and Python) or `seedIndex` (TypeScript). The index starts at zero. Count `init` first if supplied alongside `seeds`.
3. Reproduce with `model.replay(&init, &trace)` in Rust or `model.replay(init, trace)` in Python and TypeScript.
4. Start `model.runner(init)` and call `run.step(event)` for each event. Compare the old state, event, next state and effects. A failed step does not advance the runner.
5. Check each event against `events(state)`. Shrinking can remove a step that enabled a later event. If the shortened path is impossible, reproduce the original search before changing production logic.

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
- For Rust lock-order proofs, check `graph.is_exhaustive()` on the `LockOrderGraph` returned by `check_lock_order`. If false, report `graph.states_explored()` and raise the cap or simplify the model. An incomplete graph can miss a cycle.
