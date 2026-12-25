# Spectre for TypeScript, Node, and Bun

Install `spectre-fsm` for Node or Bun. The `spectre` package on npm is unrelated.

```sh
npm install spectre-fsm@alpha
```

`Machine`, `Actor` and `machine.replay(trace)` run in JavaScript. `verify()`, `graph()` and `util.concurrency.checkLockOrder()` require the native Rust addon. Prebuilt addons ship for Linux (x64 & arm64, glibc & Alpine/musl), macOS (arm64), and Windows (x64). To build from source, install Rust and Node.js, then run `npm run build:release` in `bindings/typescript` in a repository checkout.

## Quickstart

A job can retry twice. Finishing the job must stop further retries.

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

`actor.step(event)` returns a `StepOutcome` with `accepted`, `state` and `effects`. Use `postAccepted` instead of `post` to skip rejected events. For I/O, `await machine.actor(driver)` runs the same machine with a `Driver` that supplies events via `nextEvent(state)` and performs effects via `handle(effect)`.

## State identity

The verifier preserves object key enumeration order. `{ a: 1, b: 2 }` and `{ b: 2, a: 1 }` can count as different states. If order never affects transitions or rules, construct objects in a consistent order or supply a [state key](https://github.com/GhostAILabs/spectre/blob/main/docs/guide.md#state-abstraction).

[Repository](https://github.com/GhostAILabs/spectre) · [Writing proofs](https://github.com/GhostAILabs/spectre/blob/main/docs/guide.md)
