# Writing proofs with Spectre

A customer clicks **Pay** twice. The balance looks right, but did the server send two charges? To find out, check **effects as well as state**.

The [core primitives](spec/primitives.md) separate execution from verification. `Machine` decides, `Driver` owns I/O and `Actor` connects them. Use the explicit-state verifier for concrete paths and `SmtProof` for symbolic induction.

## Contents

1. [Model a duplicate payment](#model-a-duplicate-payment)
2. [Choose a rule](#choose-the-rule-that-matches-the-promise)
3. [Run the proof in Rust, Python or TypeScript](#run-the-same-proof-in-three-languages)
4. [Replay a failure](#replay-a-failure-and-keep-it-as-a-test) and [check for gaps](#inspect-traces-formatters-and-advisory-lints)
5. [Run the machine with real I/O](#connect-the-machine-to-real-io)
6. [Reduce the search space](#state-abstraction), [check lock order](#check-lock-acquisition-order) or [prove integer bounds](#symbolic-proofs-with-smt)

## Model a duplicate payment

Start a 100-cent payment in `Draft`. Let the queue deliver `Submit` even when the payment is already in `Authorizing`.

| Before | Event | After | Effects |
| --- | --- | --- | --- |
| `Draft` | `Submit` | `Authorizing` | One `Charge` for 100 cents |
| `Authorizing` | `Submit` | `Authorizing` | None |
| `Authorizing` | Charge succeeds | `Captured` | None |

The **machine** returns the next state and effects — or `None` (Rust, Python) / `null` (TypeScript) to reject an event with no state change and no effects. The **driver** contacts the provider and delivers the result as another event. Emitting `Charge` doesn't mean the provider collected the money.

Keep the transition deterministic. If a timeout can arrive after a successful charge, model the timeout and the late success separately. Don't make the transition read the clock or call the provider.

**What belongs in state?** Two payments can both be `Captured` but have different balances left to refund. Store the amounts as well as the phase.

For a provider that replies asynchronously, reserve the requested amount **before** emitting `Refund`. Count pending and completed refunds against the capture. A definitive failure can release the reservation; a timeout alone can't.

## Choose the rule that matches the promise

| Promise | Check |
| --- | --- |
| Only explore inputs that satisfy an environment assumption. | `assume(name, pred)` skips any `(state, event)` where `pred` returns false and records `name` in `report.assumptions`. |
| Completed plus pending refunds never exceed the capture. | `invariant` on every state, including the initial one. |
| The decoder supplies whole cents. | `pre` before processing each event. |
| A duplicate submission emits no second charge. | `post` on the previous state, event, next state and effects. |
| An accepted submission reserves the correct amount. | `post_accepted` (`postAccepted` in TypeScript), including accepted self-loops but skipping rejections. |
| A payment can still settle or cancel. | `can_always_reach_terminal()` on the explored graph. |

A failed `pre` reports a violation. It **doesn't filter events**. Use `assume` when you explicitly want to restrict the explored input space; skipped `(state, event)` pairs are not treated as violations, are not passed to `pre`/`post`/`post_accepted`, and all registered assumption names are surfaced in `report.assumptions` and pretty-printed reports (`Assumptions: ...`). If a customer can request 150 cents back on a 100-cent payment, generate that request and use `post` to check rejection. `post` rules still run when `transition` returns `None` / `null`, receiving the unchanged state and an empty effect list.

A path to settlement means settlement is **possible**. It doesn't stop a scheduler from retrying forever.

**See also:** [Verification primitives](spec/primitives.md) and [phase and effect helpers](spec/utilities.md).

## Run the same proof in three languages

Each example starts at 100 cents and checks duplicate submissions. The Rust example applies refunds in one step. Python and TypeScript wait in `Refunding` for a provider reply.

`verify(10_000)` explores up to 10,000 states by breadth-first search (BFS). If the search hits that limit with states left to discover, the result is incomplete. `.assert_ok()` / `.assertOk()` fails on **a violation, an incomplete search or a lint warning**.

### [Rust payment test](../examples/rust/concurrent_payments/concurrent_payments.rs)

Enable `verify` on `spectre-fsm`. In the example's test module, `M` is `PaymentMachine`, `INIT` is `Draft(100)` and `events` offers `Submit` in every phase.

```rust
let report = Proof::new(INIT, events, payment_rules::<M>())
    .verify(10_000)
    .assert_ok();
assert_eq!(report.phases_reached, PaymentPhase::ALL.len());
```

`payment_rules` checks when a charge is allowed. To make the duplicate case explicit, add this postcondition:

```rust
let rules = payment_rules::<M>().post("duplicate submit cannot charge", |prev, ev, _, fx| {
    !matches!((prev, ev), (S::Authorizing(..), Ev::Submit))
        || !fx.iter().any(|effect| matches!(effect, Fx::Charge(_)))
});
Proof::new(INIT, events, rules).verify(10_000).assert_ok();
```

For non-unit context, use `Proof::with_ctx(init, ctx, events, rules)`. For large machines, use `phase_transitions!` to dispatch to one handler per phase. Its `terminal:` arm returns `None` (no state change and no effects, without cloning state).

### [Python payment test](../examples/python/concurrent_payments/concurrent_payments.py)

Use the example's `TRANSITIONS` and `EVENTS`. This smaller rule set checks the lifetime charge count, not just how many charges a single step emits.

```python
machine = (
    spectre.Machine(
        init=make_payment(100),
        transitions=TRANSITIONS,
        events=lambda _s: EVENTS,
        phase=lambda s: s["status"],
        phases=ALL_PHASES,
        terminal=is_terminal,
    )
    .never("charged twice", lambda s: s["charges_emitted"] > 1)
    .terminal_immutable()
    .can_always_reach_terminal()
    .require_phases(ALL_PHASES)
)
report = machine.verify(10_000).assert_ok()
```

### [TypeScript payment test](../examples/typescript/concurrent_payments/concurrent_payments.ts)

```ts
import { Machine } from "spectre-fsm";

const machine = new Machine<PaymentState, PaymentEvent, PaymentEffect, undefined, PaymentPhase>({
  init: makePayment(100),
  transitions: TRANSITIONS,
  events: () => EVENTS,
  phase: (s) => s.status,
  phases: ALL_PHASES,
  terminal,
})
  .never("charged twice", (s) => s.chargesEmitted > 1)
  .terminalImmutable()
  .canAlwaysReachTerminal()
  .requirePhases(ALL_PHASES);
const report = machine.verify(10_000).assertOk();
```

In both bindings, `phase` selects a handler from `transitions`. Mark terminal states so you can omit their handlers. Keep generating events there to test that late replies change nothing.

The counter only tells you what the machine recorded. The full examples also use `effect_requires` / `effectRequires` to restrict when `Charge` can appear.

## Replay a failure and keep it as a test

Call `verify` without `.assert_ok()` / `.assertOk()` to inspect a failure programmatically. Read Rust's `Err` or `report.violation` in the bindings. Start with the failing rule, then look at `violation.steps` to find the event that emitted the unexpected effect.

Replay from the failing seed. `seed_index` (`seedIndex` in TypeScript) counts from zero, with `init` first when supplied alongside `seeds`.

| Language | Replay the whole trace | Step through it |
| --- | --- | --- |
| Rust | `proof.replay(&trace)` | `let mut actor = spectre::Actor::<M>::standalone(INIT, ());` |
| Python | `state, effects = machine.replay(trace)` | `actor = machine.actor()` |
| TypeScript | `const { state, effects } = machine.replay(trace);` | `const actor = machine.actor();` |

For another seed, pass it instead of `INIT` in Rust, use `machine.actor(init=seed)` in Python or `machine.actor({ init: seed })` in TypeScript. Rust's standalone actor does not check rules; use `proof.replay_from(&seed, &trace)` for checked replay.

A regression test should tell you **which click** caused the charge:

```python
actor = machine.actor()
first = actor.step({"type": "Submit"})
second = actor.step({"type": "Submit"})
assert first.accepted and first.effects == [{"type": "Charge", "cents": 100}]
assert not second.accepted and second.effects == []
```

The duplicate is a **rejected self-loop** in this Python example. Returning `None` leaves the same state and effects while setting `StepOutcome.accepted` to false. Rust's `actor.step(&event)` returns `accepted` and `effects`; read `actor.state()` for the state. Python and TypeScript also include `state` in the result.

### Preview a step in Python or TypeScript

Call `actor.preview(event)` to evaluate a transition without advancing the actor. Inspect `preview.effects`, then call `actor.commit(preview)` to apply it. For driver-managed persistence use the commit hook below.

To restore a saved state, call `rollback(prev_state)`. This invalidates outstanding previews and clears the actor's trace. **Rollback cannot undo external effects.** If a charge times out, check whether the provider accepted it before retrying.

## Inspect traces, formatters, and advisory lints

A search that never reaches `Captured` can pass every refund rule. Before trusting a clean run, ask:

- **Did the search finish?** With `verify`, inspect `report.exhaustive`. Fuzzing samples paths; it can't prove the absence of a bug.
- **Did we reach the expected phases?** `require_phases` / `requirePhases` flags missing ones.
- **Did the guard ever match?** `warn_vacuous_rules` / `warnVacuousRules` flags untested phase rules.

`verify` returns warnings in `report.lints`; `.assert_ok()` / `.assertOk()` treats them as failures. See [all diagnostics](spec/utilities.md#graph-diagnostics).

| Report output | Rust and Python | TypeScript |
| --- | --- | --- |
| Trace for debugging | `format_pretty()` | `formatPretty()` |
| One line for CI | `format_compact()` | `formatCompact()` |
| JSON for tooling | `format_json()` | `formatJson()` |

## Connect the machine to real I/O

**`Machine` + `Driver` = `Actor`.** The actor takes events from the driver and hands effects back to it. It stops at a terminal state or when the driver runs out of events. Rust's runtime does not evaluate a `RuleSet`. Actors built via `machine.actor()` in Python and TypeScript check safety rules by default; disable them with `check_rules=False` or `checkRules: false`. No actor explores alternative paths.

### Rust

In the [HTTP server](../examples/rust/http_server/http_server.rs), `HttpConn` owns a TCP stream. `Driver::next_event` reads input and returns `None` to stop. `handle` writes responses and returns follow-up events.

```rust
use spectre::Actor;

let actor = Actor::new(HttpState::default(), MAX_BODY, HttpConn { stream });
let final_state = actor.await?;
```

`actor.await` consumes the actor and returns its final state. To keep the actor and driver for error recovery, declare `let mut actor` and call `actor.run().await` instead. Implement the optional `Driver::on_commit(&mut self, next, effects)` hook to persist `(next, effects)` together (e.g. a transactional outbox) **before** `actor.state()` advances; if `on_commit` returns `Err`, the state is left untouched and no effects are queued (`DriverError::Commit`). Once committed, effects are queued in `actor.pending_effects()` and drained one by one — if `handle` fails or `run()` is cancelled mid-batch, any unstarted effects stay in `actor.pending_effects()` and are resumed automatically on the next `actor.run().await`.

For a synchronous test, `Actor::<M>::standalone(init, ctx).step(&event)` returns a `StepOutcome` (`accepted` + `effects`) without running a driver.

### Python and TypeScript

| | Python | TypeScript |
| --- | --- | --- |
| Run | `final_state = await machine.actor(driver)` | `const finalState = await machine.actor(driver);` |
| Stop | `next_event(state)` returns `None` | `nextEvent(state)` returns `null` or `undefined` |
| Persist (optional) | `on_commit(next_state, effects)` before state advances | `onCommit(nextState, effects)` before state advances |
| Follow up | `handle(effect)` returns an iterable of events or `None` | `handle(effect)` returns one event, an array or nothing |
| Pending queue | `actor.pending_effects` (drained first on resume) | `actor.pendingEffects` (drained first on resume) |

All driver methods can be async. Integration-test the driver separately: what happens if it crashes after the provider accepts a charge but before it records the reply?

## State abstraction

A fresh request ID on every retry can make a finite workflow look unbounded. If the ID is **only for logging**, omit it from the search key. If it prevents duplicate charges, keep it.

By default, Python preserves dictionary insertion order and TypeScript preserves object key enumeration order. Two states with the same fields in different orders can count as distinct. If order never affects behavior or rules, construct fields in a consistent order or use an explicit key.

For a job with a phase, retry count and logging-only request ID:

| Language | Project to the relevant fields |
| --- | --- |
| Rust | `proof.state_key(\|s\| (s.phase.clone(), s.retries))` |
| Python | `state_key=lambda s: (s["phase"], s["retries"])` |
| TypeScript | `stateKey: (s) => [s.phase, s.retries]` |

Rules see concrete states, but BFS expands only the first state for each key. **Exhaustive now means exhaustive over keys.** Merged states must agree on events, rule outcomes, targets, relevant effects and successor keys.

See [the state key contract](spec/guarantees.md#the-state_key-contract) and [how the HTTP server distinguishes partial requests](../examples/rust/http_server/README.md).

## Compose multiple machines (`System` + `Network`)

Real protocols span multiple communicating services or replicas. `System` composes named `Machine` nodes over a pure, deterministic `Network` so you can exhaustively verify message drops, duplicates, reordering, node crashes/restarts, and network partitions with the exact same verifier and counterexample shrinker:

- **`Network.fifo(max_in_flight)`** (`Network::fifo(4)` in Rust, `Network.fifo(4)` in Python/TypeScript): reliable per-`(from, to)` FIFO links.
- **`Network.unreliable(max_in_flight)`**: enables drops, duplicates, and out-of-order delivery.
- **Fault toggles:** chain `.with_drop(bool)`, `.with_duplicate(bool)`, `.with_reorder(bool)`, `.with_crash(bool)`, and `.with_partition(bool)` (camelCase in TypeScript).
- **Durable crash recovery:** attach `on_crash` (`SystemContext::with_on_crash` in Rust, `on_crash={id: fn}` in Python, `onCrash: { id: fn }` in TypeScript) to preserve durable fields (such as a Raft term) while resetting volatile memory on crash.
- **Heterogeneous composition:** in Python (`System(machines=..., route=..., network=..., external_events=...)`) and TypeScript (`System.create({ machines, route, network, externalEvents })`), `System` returns a real `Machine` so `.invariant()`, `.assume()`, `.can_always_reach()`, `.verify()`, `.assert_ok()`, and `.graph()` work natively. In Rust, `System<M>` implements `Machine` and provides `System::proof(init, ctx, external_events, rules)`.

## Check lock acquisition order

Checkout holds `account` while requesting `ledger`. A retry holds `ledger` while requesting `account`. Together they create a cycle. Make both paths acquire `account` first, then rerun the check.

For each event, supply the **acting worker's** `held(state, event)` and `requested(state, event)` locks. Require both an acyclic graph and a complete search:

- **Rust:** `spectre::concurrency::check_lock_order` returns a `LockOrderReport` that must satisfy `report.is_ok()` (i.e. `report.cycle.is_none()`) and `report.is_exhaustive()`.
- **Python:** `check_lock_order` must yield `report.ok and report.is_exhaustive`.
- **TypeScript:** `checkLockOrder` must yield `report.ok && report.isExhaustive`.

This only covers [modeled acquisition pairs](spec/guarantees.md#lock-order).

## Symbolic proofs with SMT

To check a billion-order cap without visiting a billion states, use `SmtProof` (enable `features = ["smt"]` in Rust; built in for Python and TypeScript). Give `SmtProof` an initial count of zero and a transition that increments only below the cap.

The zero-install `BuiltIn` backend checks that the initial count is in bounds and that every allowed step preserves the bound without an external solver; use `Z3` or `Cvc5` (with `Z3::ensure_installed()` / `Cvc5::ensure_installed()` in Rust, `Z3.ensure_installed()` / `Cvc5.ensure_installed()` in Python, or `Z3.ensureInstalled()` / `Cvc5.ensureInstalled()` in TypeScript to auto-download and SHA-256-verify a cached solver binary) for relational invariants. This proves a property of the symbolic transition, not its equivalence to your production code.

Rust declares `smt = ["verify"]`, so enabling `smt` also enables explicit-state verification. Build guards with `SymBool` and arithmetic with `SymInt`. For `+`, `-`, `*`, `div` and `mod`, Rust supports `+`, `-`, `*`, `/` and `%`; Python and TypeScript expose `.div()` and `.mod()` for integer quotient and remainder.

For example, split a fresh input into boxes and loose items on each step:

```python
from spectre import SmtProof, SymInt

items = SymInt.var("items")
proof = (
    SmtProof().var("boxes", 0, 10).var("loose", 0, 9)
    .init((SymInt.var("boxes") == 0) & (SymInt.var("loose") == 0))
    .invariant("loose items fit in one box", SymInt.var("loose") < 10)
    .transition("pack", True, {"boxes": items.div(10), "loose": items.mod(10)},
                params={"items": (1, 100)})
)
proof.verify().assert_ok()
```

`params` are inputs to one transition, not persistent state. TypeScript takes them as the fourth argument (`{ items: [1, 100] }`); Rust uses `transition_with_params(name, params, guard, updates)`.

Use `.assume(name, expr)` on `SmtProof` to state named environment assumptions once rather than repeating them in every transition guard: assumptions are conjoined into both the initial-state query (`init ∧ assumptions` — reporting `Vacuous` if unsatisfiable) and every transition's pre-state query, and are recorded in `report.assumptions()` (Rust) / `report.assumptions` (Python & TypeScript) and `format_pretty()`.

### Deriving an `SmtProof` directly from your `Machine` (`SmtProof::for_machine`)

Instead of maintaining a separate symbolic model alongside your concrete `Machine`, write your state and transition once using Spectre's dual-mode `smt.*` types (`I64`, `U64`, `I32`, `U32`, `Int`, `Bool`, `Enum`) and guarded step combinators (`smt::when` / `smt::when_with` / `smt::run`):

- **One source of truth:** the exact same `Machine` runs concretely in `Actor`, explores reachable states via explicit-state BFS (`Proof` / `machine.verify()`), and extracts an inductive `SmtProof` via `SmtProof::for_machine(...)` (Python: `SmtProof.for_machine(machine, events=...)`, TypeScript: `SmtProof.forMachine(machine, { events })`).
- **Automatic integer bounds & overflow detection:** `smt::U64` enforces `[0, 2^64 - 1]` (and `I64`, `I32`, `U32` enforce their exact bit-width ranges) as implicit SMT invariants, catching arithmetic overflow/underflow automatically.
- **Opaque non-SMT field protection:** in Rust `#[derive(SmtState)]` enforces at compile time that all state fields are `smt::*` types, and in Python & TypeScript an opaque sentinel / `Proxy` keeps metadata fields (like `order_id: str`) out of the symbolic model and throws `TypeError` immediately if a transition reads a non-SMT field during symbolic extraction.

`report.is_inductive_step()` in Rust, `report.is_inductive_step` in Python and `report.isInductiveStep` in TypeScript identify a counterexample to the induction step. A failed induction step can start in an unreachable state. Check reachability before treating it as a production bug. `SmtOutcome::Vacuous` (`report.is_vacuous()` in Rust) is not a proof. Check for contradictory initial constraints or a missing invariant. `report.is_unknown()` means the prover couldn't decide.

**Next:** [Try the inventory proof](../examples/rust/inventory_management/inventory_management.rs), [explore Concurrent Payments (BFS + BuiltIn + Z3 + cvc5)](../examples/rust/concurrent_payments/concurrent_payments.rs), [review proof limits](spec/guarantees.md) or [browse all documentation](README.md).
