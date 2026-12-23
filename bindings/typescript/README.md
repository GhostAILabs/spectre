# Spectre for TypeScript, Node, and Bun

Install `spectre-fsm` for Node or Bun. The `spectre` package on npm is unrelated.

```sh
npm install spectre-fsm@alpha
```

`Model`, `Runner`, `Actor` and `replay` run in JavaScript. `verify()`, `graph()` and `checkLockOrder()` require the native Rust addon. The alpha ships a prebuilt addon for Linux x64 (glibc 2.34+). To build it from source, install Rust and Node.js, then run `npm run build:release` in `bindings/typescript` in a repository checkout.

## Quickstart

A job can retry twice. Finishing the job must stop further retries.

```ts
import { Model } from "spectre-fsm";

type Job = { retries: number; done: boolean };
type Event = "retry" | "finish";

const model = new Model<Job, Event, never, undefined, "running" | "done">({
  init: { retries: 0, done: false },
  events: ["retry", "finish"],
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

model.verify(100).assertOk();
```

`model.verify(100).assertOk()` throws if a rule breaks, the search stops before covering every reachable state, or any lint warning fires. Change `< 2` to `<= 2` to see the three retries that break the limit.

## State identity

The verifier preserves object key enumeration order. `{ a: 1, b: 2 }` and `{ b: 2, a: 1 }` can count as different states. If order never affects transitions or rules, construct objects in a consistent order or supply a [state key](https://github.com/GhostAILabs/spectre/blob/main/docs/guide.md#state-abstraction).

[Repository](https://github.com/GhostAILabs/spectre) · [Writing proofs](https://github.com/GhostAILabs/spectre/blob/main/docs/guide.md)
