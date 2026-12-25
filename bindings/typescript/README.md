# Spectre for TypeScript, Node, and Bun

Define a state machine in TypeScript, step through it in JavaScript and check its event sequences with the Rust verifier. Install `spectre-fsm` for Node.js or Bun.

```sh
npm install spectre-fsm@0.0.1-alpha.4
```

`Machine`, `Actor` and `machine.replay(trace)` run in JavaScript. `verify()`, `graph()` and `checkLockOrder()` require the native Rust addon. Prebuilt addons ship for Linux (x64 & arm64, glibc & Alpine/musl), macOS (arm64), and Windows (x64). To build from source, install Rust and Node.js, then run `npm run build:release` in `bindings/typescript` in a repository checkout.

## Check a retry limit

A job can retry twice. Once it finishes, another retry must leave it unchanged.

```ts
import { Machine } from "spectre-fsm";

type Job = { retries: number; done: boolean };
const machine = new Machine({
  init: { retries: 0, done: false } as Job,
  events: ["retry", "finish"] as const,
  phase: (job) => (job.done ? "done" : "running"),
  terminal: (job) => job.done,
  transition(job, event) {
    if (event === "finish") return [{ ...job, done: true }, []];
    if (!job.done && job.retries < 2) {
      return [{ ...job, retries: job.retries + 1 }, []];
    }
    return null;
  },
})
  .invariant("retryLimit", (job) => job.retries <= 2)
  .post(
    "stayDone",
    (old, _event, next) =>
      !old.done || (next.done && next.retries === old.retries)
  );

machine.verify(100).assertOk();

const actor = machine.actor();
console.assert(actor.step("retry").accepted);
console.assert(actor.step("retry").accepted);
console.assert(!actor.step("retry").accepted);
```

`machine.verify(100).assertOk()` throws if a rule breaks, the search stops before covering every reachable state, or any lint warning fires. Change `< 2` to `<= 2` to see the three retries that break the limit.

`actor.step(event)` returns a `StepOutcome` with `accepted`, `state` and `effects`. Like Rust's `Actor`, it only runs transitions; pass `machine.actor({ checkRules: true })` to check safety rules on every step. Use `postAccepted` instead of `post` to skip rejected events. For I/O, `await machine.actor(driver)` runs the same machine with a `Driver` that supplies events via `nextEvent(state)` and performs effects via `handle(effect)`.

## State identity

The verifier preserves object key enumeration order. `{ a: 1, b: 2 }` and `{ b: 2, a: 1 }` can count as different states. If order never affects transitions or rules, construct objects in a consistent order or supply a [state key](https://github.com/GhostAILabs/spectre/blob/main/docs/verification.md#state-abstraction).

## Cross-language worker (`spectre-fsm/worker`)

To verify a TypeScript/JavaScript machine alongside a Rust `System`, expose it over NDJSON stdio (`spectre-worker/v1`):

```ts
import { serve } from "spectre-fsm/worker";

serve({
  client: { machine, onCrash: (s) => ({ ...s, pending: null }) },
});
```

`serve()` redirects `console` to `stderr` so logs never corrupt protocol `stdout`. States and effects must be plain JSON values (no `-0`, `NaN`/`Infinity`, `undefined` properties, accessors, array expandos, symbols, cycles, or non-plain class instances), and `transition()` must return explicit `null` to reject.

[Repository](https://github.com/GhostAILabs/spectre) · [Verification](https://github.com/GhostAILabs/spectre/blob/main/docs/verification.md) · [Tutorials](https://github.com/GhostAILabs/spectre/blob/main/docs/tutorials.md) · [Documentation](https://github.com/GhostAILabs/spectre/blob/main/docs/README.md)
