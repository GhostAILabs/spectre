# Writing proofs with Spectre

Start with a promise you can check after a finite sequence of events. For example: **a payment must never commit to refunding more than it captured.** Checking only completed refunds misses a bug: a second request could send money out while the first refund is still pending.

## Model the decision, not the I/O

- **State** is the current **phase** plus the data needed to make the next decision. Two payments can both be `Captured` but have different amounts left to refund.
- An **event** is an input, such as `RequestRefund(40)` or `RefundSucceeded`.
- An **effect** describes work to do, such as `Refund(40)`. It is not evidence that the work succeeded.
- A pure **transition** takes the state and event, plus any read-only context, and returns the next state and a list of effects. The same inputs must give the same outputs.

For a 100-cent capture, accepting a 40-cent request moves the payment to `Refunding`, reserves 40 cents and emits one `Refund(40)`. Only `RefundSucceeded` moves those 40 cents from pending to refunded. A definitive failure releases the reservation.

Keep a thin driver around this function. It loads state, applies the transition, persists the decision and dispatches effects. It feeds provider responses back as events. Test the driver against real storage and provider interfaces; Spectre checks the decisions, not whether the driver delivers them correctly.

## Choose the rule that matches the promise

| Rule | Question | Payment example |
| --- | --- | --- |
| `invariant` | What must hold in every reachable state, including the initial one? | Refunded plus pending cents never exceed captured cents. |
| `pre` | What must be true about an incoming event before the transition runs? | If the decoder guarantees whole cents, every refund request must contain a whole number of cents. |
| `post` | Given the old state and event, what may change or be emitted? | A second request while refunding must leave the payment unchanged and emit no effects. |

A failed `pre` is a violation, not a way to skip an event. If callers can ask for too much, include that request and check rejection with `post`. Otherwise you assume away the bug you meant to find.

Check effects as well as state. A transition can leave the balance untouched and still send a second refund. For an accepted request, check the number of refund effects and their amounts against the request.

## Run the same proof in three languages

These snippets use the definitions, imports and rules in the linked payment examples. The examples check refund limits, exact full refunds, double charges and terminal immutability. The duplicate-refund effect check above is an additional rule you can write. Each starts with 100 cents and explores the same refund requests: 0, 40, 60, 100 and 150 cents. The sequence `40` then `60` tests an exact refund across two requests; `60` then `60` tests rejection after a partial refund.

### [Rust](../examples/payment_saga.rs)

```rust
let report = verify(
    &PaymentState::new(100),
    &PaymentCtx,
    &rule_set(),
    bfs_events,
    VerifyConfig::exhaustive(10_000),
).expect("payment rule failed");
assert!(report.exhaustive);
```

### [Python](../examples/python/payment_saga.py)

```python
report = spectre_py.verify(
    make_payment(100),
    transition=transition,
    events=lambda _s: BFS_EVENTS,
    phase=phase,
    is_terminal=is_terminal,
    invariants=INVARIANTS,
    post=POST_CONDITIONS,
    max_states=10_000,
    fuzz=False,
)
assert report.ok, report.violation
assert report.exhaustive
```

### [TypeScript](../examples/typescript/payment_saga.ts)

```ts
const report = verify<PaymentState, PaymentEvent, PaymentEffect>({
  init: makePayment(100),
  transition,
  events: () => BFS_EVENTS,
  phase: (s) => s.status,
  isTerminal,
  invariants: INVARIANTS,
  post: POST_CONDITIONS,
  maxStates: 10_000,
  fuzz: false,
});
assert.equal(report.ok, true, JSON.stringify(report.violation));
assert.equal(report.exhaustive, true);
```

Disabling fuzzing asks for breadth-first search only. It does **not** guarantee that the search finished. A passing, exhaustive report covers all reachable states and generated events for these inputs, not every possible payment amount or provider behavior.

## Check lock acquisition order

Use `check_deadlock_free` (`checkDeadlockFree` in TypeScript) to check for cycles in resource acquisition order. For each event, describe the resources the acting worker already holds with `held(state, event)` and those it may block on with `requested(state, event)`.

If one worker can request `ledger` while holding `account`, the order includes `account → ledger`. A retry path that takes the locks in reverse adds `ledger → account`. The cycle flags a possible deadlock. Make both paths acquire `account` first and check again.

An acyclic order rules out circular waits for **any number of workers** if every worker follows that order and the model covers every possible held-to-requested pair. The check is bounded by `max_states`. Confirm the same model and events fit that bound with an exhaustive `verify` run. If adding workers introduces new acquisition orders, include those too. See the [multi-worker lock example](../examples/multi_worker_lock.rs).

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
