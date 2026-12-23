# Writing proofs with Spectre

Start with a promise you can check after a finite sequence of events. For example: **a payment must never commit to refunding more than it captured.** Checking only completed refunds misses a bug: a second request could send money out while the first refund is still pending.

## Model the decision, not the I/O

- **State** is the current **phase** plus the data needed to make the next decision. Two payments can both be `Captured` but have different amounts left to refund.
- An **event** is an input, such as `RequestRefund(40)` or `RefundSucceeded`.
- An **effect** describes work to do, such as `Refund(40)`. It is not evidence that the work succeeded.
- A pure **transition** takes the state and event, plus any read-only context, and returns the next state and a list of effects. The same inputs must give the same outputs.

For a 100-cent capture, accepting a 40-cent request moves the payment to `Refunding`, reserves 40 cents and emits one `Refund(40)`. Only `RefundSucceeded` moves those 40 cents from pending to refunded. A definitive failure releases the reservation.

## Split large transitions by phase

Multi-phase machines stay readable when each phase has its own small handler instead of one giant `transition` switch. Terminal phases automatically stay immutable and emit no effects unless overridden.

- **Rust (`spectre::phase_transitions!`):** Expands directly to a `match` on `Self::phase(state)`, giving compile-time exhaustiveness and zero runtime overhead:

```rust
fn transition(s: &PaymentState, e: &PaymentEvent, ctx: &PaymentCtx) -> (PaymentState, Vec<PaymentEffect>) {
    spectre::phase_transitions!(Self::phase(s), s, e, ctx; {
        PaymentPhase::Draft       => Self::on_draft,
        PaymentPhase::Authorizing => Self::on_authorizing,
        PaymentPhase::Captured    => Self::on_captured,
        PaymentPhase::Refunding   => Self::on_refunding,
        terminal: PaymentPhase::Refunded | PaymentPhase::Cancelled,
    })
}
```

- **Python (`transitions={...}`):** Pass `transitions` instead of `transition` to `Model`, `verify`, `AsyncioDriver`, or `check_lock_order`:

```python
model = spectre.Model(
    transitions={
        "Draft": on_draft,
        "Authorizing": on_authorizing,
        "Captured": on_captured,
        "Refunding": on_refunding,
    },
    events=BFS_EVENTS,
    phase=phase,
    is_terminal=is_terminal,
)
```

- **TypeScript (`transitions: { ... }`):** Pass `transitions` instead of `transition` to `defineMachine`, `verify`, or `checkLockOrder`:

```ts
const model = defineMachine<PaymentState, PaymentEvent, PaymentEffect, PaymentPhase>({
  transitions: {
    Draft: onDraft,
    Authorizing: onAuthorizing,
    Captured: onCaptured,
    Refunding: onRefunding,
  },
  events: BFS_EVENTS,
  phase: (s) => s.status,
  isTerminal,
});
```

## The Runtime Model: `Machine` + `Driver` = `Actor`

Spectre separates the **verified pure core** from the **unverified I/O shell** with three concepts:

1. **`Machine`** — your pure, formally verified state machine (`transition`, `phase`, `is_terminal`).
2. **`Driver`** — your unverified I/O struct or object (e.g. `struct HttpConn { stream: TcpStream }`) that produces events (`next_event` / `nextEvent`) and executes emitted effects (`handle`).
3. **`Actor`** — pairs a `Machine` with a `Driver` and runs the loop until the machine reaches a terminal state or the driver stops producing events. Spectre **never** spawns tasks behind your back: in Rust `Actor` implements `IntoFuture` (`actor.await` or `tokio::spawn(actor.into_future())`), in Python `Actor` implements `__await__` (`await actor`), and in TypeScript `Actor` implements `PromiseLike` (`await actor`).

Your application still owns persistence, network I/O, and delivery; integration-test adapters against real storage and providers.

### Rust (`spectre::driver`)

All Rust runtime types live under `spectre::driver` and are re-exported at the crate root:

- **`trait Driver<M: Machine>`** (zero dependencies): Implement `next_event(&mut self, state: &M::State)` and `handle(&mut self, effect: M::Effect)` directly on your I/O struct so reading and writing share `&mut self` with zero `Arc<Mutex<_>>` or stream splitting. For quick closure-based drivers, use `driver::fn_driver(next_event, handle_effect)` (`FnDriver`).
- **`struct Actor<M, D = ()>`** (zero dependencies):
  - `Actor::new(init, ctx, driver)` pairs a `Machine` with any `impl Driver<M>` (with optional `.with_max_effect_steps(n)`). It implements `core::future::IntoFuture`:

```rust
use core::future::IntoFuture;
use spectre::{Actor, Driver};

impl Driver<HttpMachine> for HttpConn {
    type Error = std::io::Error;

    async fn next_event(&mut self, state: &HttpState) -> Option<HttpEvent> {
        self.read_next_event(state).await
    }

    async fn handle(&mut self, effect: HttpEffect) -> std::io::Result<Vec<HttpEvent>> {
        self.write_response(effect).await?;
        Ok(Vec::new())
    }
}

let actor = Actor::<HttpMachine, _>::new(HttpState::default(), max_body, conn);

// Either `.await` directly on any runtime:
let final_state = actor.await?;

// Or spawn explicitly onto your runtime of choice:
// let handle = tokio::spawn(actor.into_future());
```

  - `Actor::<M>::standalone(init, ctx)` (`Actor<M, ()>`) provides synchronous and single-event driving (`dispatch`, `drive`, `try_drive`, `run_async`), plus `.with_driver(driver)` to upgrade into a full `Actor<M, D>`.
- **`ReconcileDriver<M>`** (zero dependencies): Kubernetes-style `Observe -> Verified Transition -> Act` control loop with bounded `max_effect_steps` protection (`DriverError::MaxEffectStepsExceeded`) and bounded rounds (`reconcile_until_idle` / `DriverError::MaxRoundsExceeded`):

```rust
use spectre::driver::{ReconcileDriver, ReconcileOutcome};

let mut driver = ReconcileDriver::<ReplicaSetMachine>::new(init, max_pods)
    .with_max_effect_steps(100);

match driver.reconcile_once(observe_cluster, apply_effect)? {
    ReconcileOutcome::Idle => {}
    ReconcileOutcome::Reconciled { transitions, effects_handled } => {
        // State converged cleanly through verified transitions.
    }
}
```

- **`TokioDriver<M>`** (enabled with `features = ["tokio"]`): Reads events from a Tokio `mpsc::Receiver` until the channel closes or the machine reaches a terminal state. Use `on_tick(interval, make_event)` for periodic events.

### Python (`spectre.Actor` & `spectre.AsyncioDriver`)

Pair any `Model` (or `transition`/`transitions`) with a driver object exposing `next_event(state)` and `handle(effect)` (sync or async) via `model.actor(init, driver)` or `spectre.Actor(model, init, driver)`:

```python
actor = model.actor(init, my_driver)
final_state = await actor  # or: await actor.run()
```

For queue + periodic tick loops, `spectre.AsyncioDriver` remains available (`step_async`, `run(queue, handle_effect)`, `on_tick`).

### TypeScript (`Actor` & `AsyncDriver`)

Pair a `defineMachine(...)` model (or `transition`/`transitions`) with a `{ nextEvent(state), handle(effect) }` driver via `model.actor(init, driver)` or `createActor(init, driver, opts)`:

```ts
const actor = model.actor(init, myDriver);
const finalState = await actor; // or: await actor.run()
```

For direct dispatch and reconciliation loops, `AsyncDriver` / `createDriver` / `model.driver(init, opts?)` remain available (`dispatch`, `reconcileOnce`).

## Choose the rule that matches the promise

| Rule | Question | Payment example |
| --- | --- | --- |
| `invariant` | What must hold in every reachable state, including the initial one? | Refunded plus pending cents never exceed captured cents. |
| `pre` | What must be true about an incoming event before the transition runs? | If the decoder guarantees whole cents, every refund request must contain a whole number of cents. |
| `post` | Given the old state and event, what may change or be emitted? | A second request while refunding must leave the payment unchanged and emit no effects. |

A failed `pre` is a violation, not a way to skip an event. If callers can ask for too much, include that request and check rejection with `post`. Otherwise you assume away the bug you meant to find.

Check effects as well as state. A transition can leave the balance untouched and still send a second refund. For an accepted request, check the number of refund effects and their amounts against the request.

## Run the same proof in three languages

Build one model for verification, replay and step-by-step tests. These snippets use the linked examples’ payment definitions and rules. Each starts with 100 cents and tries refunds of 0, 40, 60, 100 and 150 cents. After a successful 60-cent refund, a 40-cent request should succeed and another 60-cent request should fail.

Python and TypeScript accept a fixed event list or array, as shown below, or an `events(state)` callback. Use a callback to test boundaries that move with the balance.

### [Rust](../examples/rust/payment_saga/payment_saga.rs)

```rust
use spectre::verify::{Model, assert_verified};

let init = PaymentState::new(100);
let ctx = PaymentCtx;
let model = Model::new(ctx, bfs_events, rule_set());
let cfg = VerifyConfig::exhaustive(10_000);
let result = model.verify(&init, cfg);
assert_verified!(result, &init, &ctx, exhaustive);
```

Passing `&init` and `&ctx` prints a step-by-step replay on failure. Use `assert_verified!(result, exhaustive)` for a shorter failure report. To inspect reachable phase changes, use `model.graph(&init)` on a machine whose phases implement `Ord + Debug` and events implement `Debug`.

For common rules, chain these helpers on `RuleSet`:

- `.terminal_immutable()` checks that events in a terminal state leave it unchanged and emit nothing. Keep generating events there.
- `.forbid_phase(name, phase)` rejects that phase even in the initial state.
- `.allow_phase_transitions(name, allow)` calls `allow(old_phase, next_phase)` on every step. Return `true` for permitted pairs, including valid stays in the same phase.
- `.in_phase(phase, name, |s| ...)` checks a state invariant only while `M::phase(s) == phase`.
- `.on_enter(phase, name, |prev, ev, next, fx| ...)` and `.on_exit(phase, name, ...)` check post-conditions specifically when entering or leaving `phase` (excluding same-phase self-transitions).
- `.on_transition(from, to, name, |prev, ev, next, fx| ...)` checks a post-condition only on `from -> to` phase transitions (including same-phase self-transitions when `from == to`).
- `.can_always_reach_terminal()` runs a reverse-BFS after exhaustive BFS to check that every reachable state has some path to a terminal state (not that every execution necessarily terminates); reachable states from which no terminal state is reachable are reported as `ViolationKind::Liveness`, and incomplete exploration produces an advisory lint rather than a proof.

```rust
let rules = RuleSet::<PaymentMachine>::new()
    .in_phase(PaymentPhase::Refunding, "pending_nonzero", |s| {
        let pending = match s.status {
            PaymentStatus::Refunding { pending_cents } => pending_cents,
            _ => 0,
        };
        ensure(pending > 0, "Refunding must track a positive pending_cents")
    })
    .on_enter(PaymentPhase::Refunded, "exact_full_refund", |_prev, _ev, next, _fx| {
        ensure(
            next.refunded_cents == next.captured_cents,
            "entering Refunded requires refunded_cents == captured_cents",
        )
    })
    .on_transition(
        PaymentPhase::Captured,
        PaymentPhase::Refunding,
        "emits_refund_effect",
        |_prev, _ev, next, fx| {
            let pending = match next.status {
                PaymentStatus::Refunding { pending_cents } => pending_cents,
                _ => 0,
            };
            ensure(
                fx.contains(&PaymentEffect::Refund { cents: pending }),
                "Captured -> Refunding must emit matching Refund effect",
            )
        },
    )
    .can_always_reach_terminal();
```

### [Python](../examples/python/payment_saga/payment_saga.py)

```python
init = make_payment(100)
model = (
    spectre.Model(
        transition, BFS_EVENTS, phase,
        is_terminal=is_terminal,
        invariants=INVARIANTS,
        post=POST_CONDITIONS,
    )
    .in_phase("Refunding", "pending_nonzero", lambda s: s["pending_cents"] > 0)
    .on_enter("Refunded", "exact_full_refund", lambda _p, _e, n, _fx: n["refunded_cents"] == n["captured_cents"])
    .on_exit("Draft", "leaves_draft_cleanly", lambda _p, _e, n, _fx: n["status"] != "Draft")
    .on_transition("Captured", "Refunding", "emits_refund", lambda _p, _e, n, fx: len(fx) == 1)
    .can_always_reach_terminal()
)
report = model.verify(init, max_states=10_000, fuzz=False)
report.assert_ok(exhaustive=True)
```

### [TypeScript](../examples/typescript/payment_saga/payment_saga.ts)

```ts
import { assertVerified, defineMachine } from "spectre-fsm";

const init = makePayment(100);
const model = defineMachine<PaymentState, PaymentEvent, PaymentEffect>({
  transition,
  events: BFS_EVENTS,
  phase: (s) => s.status,
  isTerminal,
  invariants: INVARIANTS,
  post: POST_CONDITIONS,
})
  .inPhase("Refunding", "pending_nonzero", (s) => s.pendingCents > 0)
  .onEnter("Refunded", "exact_full_refund", (_p, _e, n) => n.refundedCents === n.capturedCents)
  .onExit("Draft", "leaves_draft_cleanly", (_p, _e, n) => n.status !== "Draft")
  .onTransition("Captured", "Refunding", "emits_refund", (_p, _e, _n, fx) => fx.length === 1)
  .canAlwaysReachTerminal();
const report = model.verify(init, { maxStates: 10_000, fuzz: false });
assertVerified(report, { exhaustive: true });
```

Disabling fuzzing asks for breadth-first search only. It does **not** guarantee that the search finished. A passing, exhaustive report covers all reachable states and generated events for these inputs, not every possible payment amount or provider behavior.

For large Rust searches or heavy fuzzing, pass the same `RuleSet` to `verify_parallel(&init, &ctx, &rules, events, cfg)`.

## Replay a failure and keep it as a test

Read the failing rule and trace from Rust’s `Err` or `report.violation` in Python and TypeScript. For multiple starting states, use the violation’s zero-based `seed_index` (Rust and Python) or `seedIndex` (TypeScript) to pick the right start. Count `init` first if you supplied it alongside `seeds`.

Use `replay` to check the whole sequence. It checks initial invariants and every step. On success you get the final state and all effects in order. Use a checked runner to see which step emitted each effect.

| Language | Replay a saved trace | Start a runner | Inspect successful steps |
| --- | --- | --- | --- |
| Rust | `model.replay(&init, &trace)` | `let mut run = model.runner(init).unwrap();` | `run.state()`, `run.trace()` |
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

Every counterexample populates `violation.steps` with `TraceStep` records (`step`, `event`, `prev_state` / `prevState`, `next_state` / `nextState`, and `effects`), and `VerifyReport` (plus `Violation` in Rust and Python) exposes three formatters:

- **Rust & Python:** `format_pretty()` (human-readable multi-line trace with state diffs, also used by `Display` / `str()`), `format_compact()` (single-line summary for logs), and `format_json()` (structured JSON for tooling).
- **TypeScript (`VerifyReport`):** `formatPretty()`, `formatCompact()`, and `formatJson()`.

> **Writing rules that pretty-print well:** Name rules in `snake_case` (e.g. `"refund_within_capture"`) so headers stay scannable in logs and JSON.
> Include concrete offending values in `ensure(cond, format!("refunded {} > captured {}", s.refunded, s.captured))` rather than generic strings.
> In Rust, `VerifyReport`, `SmtReport`, and `LockOrderReport` all share the exact same `.format_pretty()`, `.format_compact()`, `.format_json()`, and `Display` API.
> Use `.format_compact()` for CI one-liners and `.format_json()` when piping diagnostics into tooling.

To catch weak event generators or stuck states on passing runs, attach post-verification lints. Lints are **advisory warnings** — they are collected in `report.lints` and rendered by the formatters, and they do **not** fail `is_ok()` (`report.ok` in Python and TypeScript).

- **Phase coverage (`require_phases` / `requirePhases`):** In Rust, `#[derive(Phase)]` generates a `MyPhase::ALL` constant listing every phase variant; pass it to `RuleSet::require_phases(MyPhase::ALL)` (or pass the expected phase list to `require_phases=...` in Python / `requirePhases: [...]` in TypeScript) to warn when any phase was not reached.
- **Dead-end detection (`warn_dead_ends` / `warnDeadEnds`):** Warns when BFS finds non-terminal states with no progress transitions (no events or self-loops only).
- **Vacuous phase rules (`warn_vacuous_rules` / `warnVacuousRules`):** Warns (`vacuous_rule`) if any phase-scoped rule (`in_phase`, `on_enter`, `on_exit`, `on_transition`) was never triggered (0 hits) during the run. Per-run hit trackers reset automatically before each verification so a `RuleSet` / `Model` can be safely reused across runs.
- **High branching factor (`warn_high_branching(limit)` / `warnHighBranching`):** Tracks the maximum number of candidate events generated for any explored state (`report.max_branching` / `report.maxBranching`) and warns (`high_branching`) if it exceeds `limit`.
- **Dead events (`warn_dead_events` / `warnDeadEvents`):** Warns (`dead_events`) if any generated event was a 100% no-op across the entire run (never mutated state and never emitted effects). Incurs zero overhead when disabled.
- **Custom lints (`lint` / `lints`):** Register your own post-verification check with `RuleSet::lint(name, |report| ...)` in Rust, `lints={...}` in Python, or `lints: { ... }` in TypeScript.

## State Abstraction (`.state_key(...)` / `ignore`)

Real protocol and workflow states often carry runtime payloads such as `body: Vec<u8>`, `path: String`, or a monotonically increasing `request_id`. Hashing the full state during BFS would explode the state space — even when transitions and invariants only depend on metadata like `phase` and `body.len()`.

Instead of splitting your state into separate "model" and "runtime" structs, project the BFS deduplication key directly with `.state_key(...)` (or `ignore` in Python/TypeScript). Transitions, rules, liveness checks (`can_always_reach_terminal`), and counterexample shrinking still run on the **full** concrete state, while BFS deduplicates visited states by the projected key:

**Rust (`Model::state_key` / `verify_with_key`):**
```rust
let report = Model::new(max_body, events, rules)
    .state_key(|s: &HttpState| (HttpMachine::phase(s), s.body_len()))
    .verify(&HttpState::RequestLine, VerifyConfig::exhaustive(10_000));
```

**Python (`state_key=` or `ignore=` on `Model` and `verify`):**
```python
report = spectre.verify(
    init={"phase": "idle", "request_id": 0, "body": b""},
    transition=transition,
    events=events,
    phase=lambda s: s["phase"],
    state_key=lambda s: (s["phase"], len(s["body"])),
    fuzz=False,
)
# Or ignore specific fields on dicts / dataclasses:
report = spectre.verify(..., ignore=["request_id"], fuzz=False)
```

**TypeScript (`stateKey` or `ignore` on `defineMachine` and `verify`):**
```ts
const report = verify({
  init: { phase: "idle", requestId: 0, body: "" },
  transition,
  events,
  phase: (s) => s.phase,
  stateKey: (s) => [s.phase, s.body.length],
  fuzz: false,
});
// Or ignore specific fields on plain object states:
const report2 = verify({ ..., ignore: ["requestId"], fuzz: false });
```

> **Soundness note:** Only abstract away fields that do **not** affect the verified transitions, event generator, invariants, or liveness properties. If two states with different behavior map to the same key, BFS will explore only the first representative and may miss a bug reachable from the second.

## Check lock acquisition order

Use `spectre::concurrency::check_lock_order` (`check_lock_order` in Python, `checkLockOrder` in TypeScript) to check for cycles in resource acquisition order. For each event, describe the resources the acting worker already holds with `held(state, event)` and those it may block on with `requested(state, event)`.

If one worker can request `ledger` while holding `account`, the order includes `account → ledger`. A retry path that takes the locks in reverse adds `ledger → account`. The cycle flags a possible deadlock. Make both paths acquire `account` first and check again.

An acyclic order rules out circular waits only if the model covers every possible held-to-requested pair. In Rust, check the returned `LockOrderGraph` before claiming coverage:

```rust
assert!(graph.is_exhaustive(), "stopped after {} states", graph.states_explored());
```

In Python and TypeScript, check completeness on the lock-order result itself:

- Python’s `spectre.check_lock_order` returns a `LockOrderReport`. Require `ok` and `is_exhaustive`. Inspect `cycle` on failure and `states_explored` for the search size.
- TypeScript’s `checkLockOrder` returns `{ ok, cycle, statesExplored, isExhaustive }` on failure and `edges` instead of `cycle` on success. Require both `ok` and `isExhaustive`.

If the search stopped early, raise `max_states` (`maxStates` in TypeScript) or simplify the model.

## Symbolic / SMT Proofs (Rust Only — Optional `smt` Feature)

Explicit-state BFS cannot enumerate a billion integer values like `0 <= orders <= 1_000_000_000`. In Rust, enable `features = ["smt"]` on `spectre-fsm` (100% pure Rust with zero external crate dependencies) to prove integer safety invariants by **mathematical induction** using `spectre::smt::SmtProof`:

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

`SmtProof::verify` runs a 3-stage pipeline under a single wall-clock deadline (`SmtConfig::timeout_ms`):
1. **Boundary & heuristic refuter** (pure Rust, microseconds): probes variable bounds, AST constant neighborhoods (`c - 2..=c + 2`), and deterministic SplitMix64 samples to catch off-by-one bugs immediately.
2. **Sound interval & guard-refinement prover** (pure Rust, microseconds): refines intervals from `init`, `invariant`, `guard`, and `ite` conditions to discharge bounded arithmetic proofs with zero external binaries.
3. **External SMT-LIB2 subprocess** (`z3`, `cvc5`, or `SmtBackend::Custom`): the default `SmtBackend::Auto` may launch an installed `z3` or `cvc5` executable on `PATH` if Stage 2 is inconclusive; set `SmtBackend::HeuristicOnly` to stay strictly in-process.

Declared `.var(name, lo, hi)` bounds are checked as implicit inductive invariants (`bounds:<name>`) in both the base case and every transition. Step counterexamples (`phase: "step:<transition>"`) witness **failed induction** — a pre-state satisfying the invariants and guard whose successor violates an invariant. That pre-state may be unreachable from `init` if your invariant needs strengthening to be inductive.

> **Practical guidance:** Keep formulas linear (`QF_LIA`) and invariants small when possible; non-linear multiplication (`QF_NIA`) or deeply nested `ite` trees can stall external solvers. Keep `SmtConfig::timeout_ms` bounded (default `5_000` ms), check `report.is_unknown()`, and pair symbolic proofs with explicit-state `VerifyConfig::fuzz(...)` when a query returns `SmtOutcome::Unknown`.

## Where to use Spectre

Use it when the order of inputs matters:

- **Protocol parsers:** split a message across reads, then end the stream mid-field.
- **Payment and refund sagas:** retry a request before the first response arrives.
- **Authentication and permissions:** revoke a role, then reuse an existing session.
- **Leases and locks:** deliver a stale release after another worker acquires the lease.
- **Interacting machines:** cancel an order while its payment confirmation is in flight.

Use other tools for these questions:

- **Database or Redis internals:** model the service as an adversarial boundary. Include outcomes its contract permits, such as a timeout after a successful write. Integration-test the adapter instead of simulating the storage engine.
- **Timing and latency:** benchmark the running system. A timeout event tests the response to a timeout, not how long a request takes.
- **Liveness:** “every refund eventually completes” needs a progress argument. “No refund completes twice” is a safety rule Spectre can check.
- **Huge or unbounded data:** model the distinctions the rule needs. For a queue overflow rule, start with a small capacity and exercise empty, nearly full and full states rather than storing an entire production backlog.
