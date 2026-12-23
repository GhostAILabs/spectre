# Spectre for TypeScript, Node, and Bun

Check a state machine with Spectre’s Rust verifier in the same process.

```sh
npm install spectre-fsm@alpha
```

Prebuilt native verification binaries for `0.0.1-alpha.1` target Linux x64 only. Pure-JS runtime APIs (`Model`, `Runner`, `Actor`, `replay`) work on all platforms; on macOS/Windows, build the native addon locally if you need `verify()`, `graph()`, or `checkLockOrder()`.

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

[Repository](https://github.com/GhostAILabs/spectre) · [Writing proofs](https://github.com/GhostAILabs/spectre/blob/main/docs/guide.md)
