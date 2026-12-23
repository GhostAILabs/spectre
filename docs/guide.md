# Writing proofs with Spectre

Start with a promise you can check after any sequence of events: **a payment must never commit to refunding more than it captured.** Counting only completed refunds misses a bug: a second request could send money out while the first refund is still pending.

## Model the decision, not the I/O

- **State** is the current **phase** plus the data needed to make the next decision. Two payments can both be `Captured` but have different amounts left to refund.
- An **event** is an input, such as `RequestRefund(40)` or `RefundSucceeded`.
- An **effect** describes work to do, such as `Refund(40)`. It is not evidence that the work succeeded.
- A pure **transition** takes the state, event and any read-only context and returns the next state and a list of effects. The same inputs must give the same outputs.

For a 100-cent capture, accepting a 40-cent request moves the payment to `Refunding`, reserves 40 cents and emits one `Refund(40)`. Only `RefundSucceeded` moves those 40 cents from pending to refunded. A definitive failure releases the reservation. A timeout alone does not tell you whether the refund failed.

## Split large transitions by phase

Give each phase a handler. In Rust, `phase_transitions!` checks that you covered every phase. List phases that should return the original state and no effects under `terminal:`.

```rust
use spectre::HasPhase;

fn transition(s: &PaymentState, e: &PaymentEvent, ctx: &PaymentCtx) -> (PaymentState, Vec<PaymentEffect>) {
    spectre::phase_transitions!(s.phase(), s, e, ctx; {
        PaymentPhase::Draft       => Self::on_draft,
        PaymentPhase::Authorizing => Self::on_authorizing,
        PaymentPhase::Captured    => Self::on_captured,
        PaymentPhase::Refunding   => Self::on_refunding,
        terminal: PaymentPhase::Refunded | PaymentPhase::Cancelled,
    })
}
```

In Python and TypeScript, supply either a single `transition` function or a `transitions` mapping. With a mapping, provide `phase` and mark terminal states with `is_terminal` or `isTerminal` so you can omit their handlers.

```python
TRANSITIONS = {
    "Draft": on_draft,
    "Authorizing": on_authorizing,
    "Captured": on_captured,
    "Refunding": on_refunding,
}
```

```ts
const TRANSITIONS = {
  Draft: onDraft,
  Authorizing: onAuthorizing,
  Captured: onCaptured,
  Refunding: onRefunding,
};
```

## Runtime: `Machine` + `Driver` = `Actor`

The `Machine` decides which effects to emit. The `Driver` supplies events, performs effects and can return follow-up events. The `Actor` runs the loop until the machine reaches a terminal state or the driver stops supplying events. You decide where to run it.

Verification checks the machine against the events and rules you supply. **The actor does not run those checks at runtime.** Test the driver separately, including how it handles timeouts, duplicate deliveries and restarts.

### Rust

Implement the `Driver<M>` trait on the object that owns the I/O. In the [HTTP server](../examples/rust/http_server/http_server.rs), `HttpConn` implements `Driver<HttpMachine>`. Its async `next_event` returns `Option<HttpEvent>` (`None` stops the loop). Its async `handle` writes a response and returns `io::Result<Vec<HttpEvent>>`.

```rust
use spectre::Actor;

let driver = HttpConn::new(stream);
let actor = Actor::<HttpMachine, _>::new(HttpState::default(), MAX_BODY, driver);
let final_state = actor.await?;
```

`Actor::new(init, ctx, driver)` creates an actor that implements `IntoFuture` with the required `Send` and `'static` bounds. To spawn it instead of awaiting it directly, import `core::future::IntoFuture` and call `tokio::spawn(actor.into_future())`. Use `.with_max_effect_steps(n)` to limit follow-up events per input.

For synchronous stepping, use `Actor::standalone(init, ctx)`. `dispatch` returns the effects for one event; `drive` and `try_drive` also process follow-up events. Use `run_async` for an async effect handler or `with_driver` to attach a driver.

```rust
let mut actor = Actor::<PaymentMachine>::standalone(PaymentState::new(100), PaymentCtx);
let effects = actor.dispatch(&PaymentEvent::Submit);
assert_eq!(effects, vec![PaymentEffect::Charge { cents: 100 }]);
```

Other ways to run a machine:

- `spectre::fn_driver(next_event, handle_effect)` builds a `FnDriver` from two closures that return futures.
- `ReconcileDriver::<M>::new(init, ctx)` lets you observe external state and apply effects. Use `reconcile_once` for one round or `reconcile_until_idle` with a round limit.
- `TokioDriver::<M>::new(init, ctx)` reads from a Tokio channel with `run(rx, handle_effect)`. Enable the `tokio` feature. Use `on_tick(interval, make_event)` for periodic events and include those events in verification.

### Python

Give the driver `next_event(state)` and `handle(effect)` methods. Either can be synchronous or async. Return `None` from `next_event` to stop. Return an iterable of follow-up events or `None` from `handle`.

```python
actor = model.actor(init, driver)  # equivalent to spectre.Actor(model, init, driver)
final_state = await actor
```

For an asyncio queue, use `spectre.AsyncioDriver` with `run(queue, handle_effect)` and optional `on_tick` events. See the [concurrent payments example](../examples/python/concurrent_payments/concurrent_payments.py).

### TypeScript

Give the driver `nextEvent(state)` and `handle(effect)` methods. Both can return promises. Return `null` or `undefined` from `nextEvent` to stop. `handle` can return one event, an array of events, or nothing.

```ts
const actor = model.actor(init, driver);
const finalState = await actor;
```

`createActor(init, driver, options)` also constructs an `Actor` without a model. For direct `dispatch` or `reconcileOnce` calls, use the `AsyncDriver` returned by `model.driver(init)` or `createDriver(init, options)`.

## Choose the rule that matches the promise

For the exact checks, see the verification spec: [primitives](spec/primitives.md), [utilities and diagnostics](spec/utilities.md), and [guarantees and limits](spec/guarantees.md).

### Layer 0 — Core Primitives

| Primitive (Rust / Python / TypeScript) | Question | Payment example |
| --- | --- | --- |
| `invariant` | What must hold in every reachable state, including the initial one? | Refunded plus pending cents never exceed captured cents. |
| `pre` | What must be true about an incoming event before the transition runs? | If the decoder guarantees whole cents, every refund request must contain a whole number of cents. |
| `post` | Given the old state and event, what may change or be emitted? | A second request while refunding must leave the payment unchanged and emit no effects. |
| `can_always_reach` / `canAlwaysReach` | Can every reachable state still reach some state satisfying a target predicate (`AG EF`)? | From any reachable state, a payment can still reach a settled state (or a cyclic server can return to `Idle`). |
| `count_transitions` / `countTransitions` | How many explored transitions matched a predicate? Recorded in `report.counters`. | Count how many transitions emitted a `Refund` effect. |
| `track_max` / `trackMax` | What was the maximum non-negative integer metric observed across reachable states? Recorded in `report.maxima`. | Track the peak pending refund count or queue depth. |
| `lint` | Advisory post-verification check over `VerifyReport` (including `counters` and `maxima`). | Warn if `report.counters["refunds"] == 0`. |

### Layer 1 — Derived Utilities & Concurrency

Built directly on Layer 0 primitives, these ergonomic helpers express common state-machine patterns without boilerplate:

- **State & phase utilities**: `never`, `in_phase` / `inPhase`, `forbid_phase` / `forbidPhase`.
- **Transition & effect utilities**: `on_enter` / `onEnter`, `on_exit` / `onExit`, `on_transition` / `onTransition`, `allow_phase_transitions`, `forbid_transition` / `forbidTransition`, `no_effects_in` / `noEffectsIn`, `forbid_effect_in` / `forbidEffectIn`, `terminal_immutable`.
- **Liveness utility**: `can_always_reach_terminal` / `canAlwaysReachTerminal` (implemented via `can_always_reach` targeting terminal states).
- **Concurrency (`spectre::verify::rules::concurrency`)**: Directed resource acquisition lock-order cycle detection (`check_lock_order` / `checkLockOrder`).

A failed `pre` is a violation, not a way to skip an event. If callers can ask for too much, include that request and check rejection with `post`. Otherwise you assume away the bug you meant to find.

Check effects as well as state. A transition can leave the balance untouched and still send a second refund. For an accepted request, check the number of refund effects and their amounts against the request.

## Run the same proof in three languages

These snippets use the linked examples’ definitions and rules. Each starts with 100 cents and tries refunds of 0, 20, 40, 60, 100 and 150 cents. After a successful 60-cent refund, a 40-cent request should succeed and another 60-cent request should fail.

Python and TypeScript accept a fixed list of events or an `events(state)` callback. Use a callback to test boundaries that move with the balance.

### [Rust](../examples/rust/concurrent_payments/concurrent_payments.rs)

Enable `verify` and pass the initial state, event generator, and rules to `Model::new` (or `Model::with_ctx` when your machine has a non-`()` context):

```rust
use spectre::verify::Model;

let init = PaymentState::Draft(100);
let report = Model::new(init, events, payment_rules()).check(10_000);
```

`Model::check(max_states)` runs exhaustive BFS and panics with a formatted counterexample if any rule fails, exploration stops early, or any lint warning fires. For non-`()` context, use `Model::with_ctx(init, ctx, events, rules).check(10_000)`. For custom verification modes or manual error handling, call `model.verify(VerifyConfig::exhaustive(10_000))` or `verify_parallel(&init, &ctx, &rules, events, cfg)`.

Use these `RuleSet` helpers to express common rules:

- `.terminal_immutable()` checks that events in terminal states change nothing and emit nothing. Keep generating events there.
- `.forbid_phase(phase)` rejects a phase even in the initial state.
- `.allow_phase_transitions(name, allow)` checks `allow(old_phase, next_phase)` on every step, including steps that stay in the same phase.
- `.in_phase(phase, name, check)` checks a state invariant only in that phase.
- `.on_enter(phase, name, check)` and `.on_exit(phase, name, check)` check steps that change phase. `.on_transition(from, to, name, check)` also supports `from == to`.
- `.can_always_reach_terminal()` checks that every reachable state has **some** path to a terminal state. It does not prove every execution terminates. Incomplete exploration yields a warning, not a proof.

For example, require exactly one refund effect matching the pending amount:

```rust
let rules = rule_set().on_transition(
    PaymentPhase::Captured,
    PaymentPhase::Refunding,
    "one_matching_refund",
    |_, _, next, fx| {
        let PaymentStatus::Refunding { pending_cents } = next.status else {
            return Err("expected Refunding");
        };
        spectre::verify::ensure(
            fx == [PaymentEffect::Refund { cents: pending_cents }],
            "expected one refund for the pending amount",
        )
    },
);
```

### [Python](../examples/python/concurrent_payments/concurrent_payments.py)

```python
init = make_payment(100)
model = (
    spectre.Model(
        transitions=TRANSITIONS,
        events=EVENTS,
        phase=lambda s: s["status"],
        phases=ALL_PHASES,
        is_terminal=is_terminal,
        in_phase=IN_PHASE,
        on_transition=ON_TRANSITION,
        post=POST_CONDITIONS,
    )
    .terminal_immutable()
    .can_always_reach_terminal()
    .require_phases(ALL_PHASES)
)
report = model.check(init, max_states=10_000)
```

### [TypeScript](../examples/typescript/concurrent_payments/concurrent_payments.ts)

```ts
import { defineMachine } from "spectre-fsm";

const init = makePayment(100);
const model = defineMachine<PaymentState, PaymentEvent, PaymentEffect, PaymentPhase>({
  transitions: TRANSITIONS,
  events: () => EVENTS,
  phase: (s) => s.status,
  phases: ALL_PHASES,
  isTerminal,
  inPhase: IN_PHASE,
  onTransition: ON_TRANSITION,
  post: POST_CONDITIONS,
  canAlwaysReachTerminal: true,
  requirePhases: ALL_PHASES,
}).terminalImmutable();
const report = model.check(init, 10_000);
```

`model.check(...)` runs exhaustive BFS and fails if any rule fails, the search hits `max_states`, or any lint warning fires. For non-exhaustive or fuzz runs, call `model.verify(...)` directly. A passing, exhaustive report covers the reachable states and generated events for these inputs, not every possible payment amount or provider behavior.

## State abstraction

Suppose a job carries a request ID for logging. If the ID changes on every retry, BFS may visit thousands of otherwise equivalent states. Use a **state key** to decide which states BFS treats as the same. Transitions and rules still receive the full state, but BFS expands only one representative per key.

For a job whose only fields are phase, retry count and request ID, keep the phase and retry count:

| Language | Custom key | Ignore a top-level field instead |
| --- | --- | --- |
| Rust | `model.state_key(\|s\| (s.phase.clone(), s.retries))` | Select the fields to keep in the key. |
| Python | `state_key=lambda s: (s["phase"], s["retries"])` | `ignore=["request_id"]` |
| TypeScript | `stateKey: (s) => [s.phase, s.retries]` | `ignore: ["requestId"]` |

In Rust, call `.state_key(...)` on `Model` before `verify`, or use `verify_with_key`. In Python, pass one option to `spectre.Model` or `spectre.verify`. In TypeScript, pass one option to `defineMachine` or `verify`. Do not combine a custom key with `ignore`.

The [HTTP example](../examples/rust/http_server/http_server.rs) keeps the phase, header flags, declared length and number of body bytes. Phase alone would merge requests with and without a `Host` header.

> **Soundness:** States sharing a key must agree on generated events, terminal status, rule outcomes and, for each event, relevant effects and successor keys. Otherwise BFS can miss a bug. Keep the request ID if it controls deduplication.

## Replay a failure and keep it as a test

Read the failing rule and trace from Rust’s `Err` or `report.violation` in Python and TypeScript. For multiple starting states, use the violation’s zero-based `seed_index` (Rust and Python) or `seedIndex` (TypeScript). Count `init` first if supplied alongside `seeds`.

`replay` checks initial invariants and every step. On success you get the final state and all effects in order. Use a checked runner to see which step emitted each effect.

| Language | Replay a saved trace | Start a runner | Inspect successful steps |
| --- | --- | --- | --- |
| Rust | `model.replay(&trace)` | `let mut run = model.runner().unwrap();` | `run.state()`, `run.trace()` |
| Python | `state, effects = model.replay(init, trace)` | `run = model.runner(init)` | `run.state`, `run.trace` |
| TypeScript | `const { state, effects } = model.replay(init, trace);` | `const run = model.runner(init);` | `run.state`, `run.trace` |

For example, a repeated submission must not charge twice. This Python test checks **which** step emitted the charge:

```python
run = model.runner(init)
_, first = run.step({"type": "Submit"})
_, second = run.step({"type": "Submit"})
assert first == [{"type": "Charge", "cents": 100}]
assert second == []
```

In Rust, `run.step(ev).unwrap()` returns a `StepOutcome` with `state` and `effects`. TypeScript’s `run.step(ev)` returns the same fields. A failed rule leaves the runner at the last successful step.

## Inspect traces, formatters, and advisory lints

Inspect `violation.steps` to compare each event, previous state, next state and emitted effects. Name rules after the promise they check, such as `refund_within_capture`. Include the actual and expected amounts in the failure message.

| Output | Rust and Python | TypeScript report |
| --- | --- | --- |
| Readable trace | `format_pretty()` | `formatPretty()` |
| One-line summary | `format_compact()` | `formatCompact()` |
| Structured JSON | `format_json()` | `formatJson()` |

Rust’s `VerifyReport`, `SmtReport` and `LockOrderReport` share these formatters. To visualize reachable phase changes, use `model.graph()` on a Rust model with hashable states, `Ord + Debug` phases and `Debug` events.

Lints appear in `report.lints` but do not fail verification. Check them for gaps in the model:

| Rust / Python | TypeScript | What to look for |
| --- | --- | --- |
| `require_phases` | `requirePhases` | Expected phases the search never reached. In Rust, `#[derive(Phase)]` generates a list such as `PaymentPhase::ALL`. |
| `warn_dead_ends` | `warnDeadEnds` | Nonterminal states with no events or only self-loops. |
| `warn_vacuous_rules` | `warnVacuousRules` | Phase rules that never ran. |
| `warn_high_branching` | `warnHighBranching` | States with more candidate events than your limit. |
| `warn_dead_events` | `warnDeadEvents` | Events that never changed state or emitted effects. |

For custom warnings, use `.lint(name, check)` on a Rust `RuleSet` or `lints` in Python and TypeScript.

## Check lock acquisition order

Use `spectre::concurrency::check_lock_order` (`check_lock_order` in Python, `checkLockOrder` in TypeScript) to check for cycles in resource acquisition order. For each event, describe the resources the acting worker already holds with `held(state, event)` and those it may block on with `requested(state, event)`.

If one worker can request `ledger` while holding `account`, the order includes `account → ledger`. A retry path that takes the locks in reverse adds `ledger → account`. The cycle flags a possible deadlock. Make both paths acquire `account` first and check again.

An acyclic order rules out circular waits only if the model covers every possible held-to-requested pair. Check that the search finished:

- **Rust:** `check_lock_order` returns `Err` for a cycle. On success, require `graph.is_exhaustive()` on the `LockOrderGraph`. Use `check_lock_order_report` for a `LockOrderReport`.
- **Python:** Require `report.ok` and `report.is_exhaustive`. Inspect `report.cycle` on failure.
- **TypeScript:** Require `report.ok` and `report.isExhaustive`. Inspect `report.cycle` on failure or `report.edges` on success.

If the search stopped early, raise `max_states` (`maxStates` in TypeScript) or simplify the model.

## Symbolic proofs with SMT (Rust)

Enable the `smt` feature to prove integer bounds by induction instead of visiting every possible value. For example, this counter stops at one billion orders:

```rust
use spectre::smt::{SmtConfig, SmtProof, SymInt};

let orders = SymInt::var("orders");
let next_orders = SymInt::ite(orders.lt(1_000_000_000), &orders + 1, &orders);

let proof = SmtProof::new()
    .var("orders", 0, 1_000_000_000)
    .init(orders.eq(0))
    .invariant("orders_in_bounds", orders.ge(0).and(orders.le(1_000_000_000)))
    .transition_always("add_order", [("orders", next_orders)]);

let report = proof.verify(&SmtConfig::default());
assert!(report.is_proved());
```

Spectre checks the declared variable bounds and invariants at initialization and after each transition. A failed induction step can start in a state that satisfies the invariants but is unreachable from `init`. Check reachability before treating it as an execution trace. You may need a stronger invariant.

`SmtBackend::Auto` may run an installed `z3` or `cvc5` executable. Choose `SmtBackend::HeuristicOnly` to stay in process. Set a time limit with `SmtConfig::timeout_ms`. If `report.is_unknown()` is true, the result is inconclusive. Fuzzing can help find a counterexample but cannot replace the proof.

## Where to use Spectre

Model the event order that could break a rule: split a protocol message across reads, revoke a role before a queued action runs, or deliver a stale release after a new worker acquires a lease.

Keep external systems at the boundary. Model a timeout after a successful database write, then integration-test the adapter against the database. Benchmark latency separately. A timeout event checks the response to a delay, not how long a request takes.
