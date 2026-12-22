# Spectre for TypeScript, Node, and Bun

Check a state machine with Spectre’s Rust verifier in the same process.

```sh
npm install spectre-fsm@alpha
```

Prebuilt binaries for `0.0.1-alpha.1` target Linux x64 only (`os: ["linux"]`, `cpu: ["x64"]`).

## Quickstart

A job can retry twice. Finishing the job must stop further retries.

```ts
import { assertVerified, defineMachine } from "spectre-fsm";

type Job = { retries: number; done: boolean };
type Event = "retry" | "finish";

const model = defineMachine<Job, Event>({
  events: ["retry", "finish"],
  phase: (job) => (job.done ? "done" : "running"),
  transition(job, event) {
    if (event === "finish") return [{ ...job, done: true }, []];
    if (!job.done && job.retries < 2) {
      return [{ ...job, retries: job.retries + 1 }, []];
    }
    return [job, []];
  },
  invariants: { retryLimit: (job) => job.retries <= 2 },
  post: {
    stayDone: (old, event, next) =>
      !old.done || (next.done && next.retries === old.retries),
  },
});

const init = { retries: 0, done: false };
const report = model.verify(init, { maxStates: 100, fuzz: false });
assertVerified(report, { exhaustive: true });
```

The assertion fails if a rule breaks or the search stops before covering every reachable state. Change `< 2` to `<= 2` to see the three retries that break the limit.

[Repository](https://github.com/GhostAILabs/spectre) · [Writing proofs](https://github.com/GhostAILabs/spectre/blob/main/docs/guide.md)
