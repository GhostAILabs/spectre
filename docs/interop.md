# Cross-language worker RPC (`spectre-worker/v1`)

> **Experimental:** The `interop` feature (`spectre-worker/v1`, `Worker`, `Remote`, and the TypeScript/Python `serve` helpers) is **experimental and outside Spectre's public API stability promise**. Wire formats, APIs, and error semantics may change without notice between releases.

> **Verification only — do not use `Remote` in a production `Actor`:** `Remote<V, Ev, Fx>` implements `Machine` solely for offline verification (`Proof` / `System`). Because `Machine::transition` is infallible, `Remote::transition` panics on worker, transport, timeout, protocol, decode, or non-determinism errors. Never wire a `Remote` machine into a production `Actor`.

Verify a Rust backend alongside a real TypeScript, Python, or external-language state machine without rewriting either side. Enable the optional `interop` feature in Rust (`cargo add spectre-fsm --features verify,interop`), spawn a worker over stdio with `spectre::interop::Worker`, and bind machines as `Remote<V, Ev, Fx>` handles that implement `Machine` and plug into `#[derive(Machine)]` systems.

## Spawning workers

Any process that speaks `spectre-worker/v1` over NDJSON `stdin`/`stdout` works:

```rust
use spectre::interop::Worker;

let ts   = Worker::spawn("node", ["worker.js"])?;
let bun  = Worker::spawn("bun", ["worker.ts"])?;
let tsx  = Worker::spawn("npx", ["tsx", "worker.ts"])?;
let py   = Worker::spawn("python3", ["-m", "my_app.worker"])?;
let ctnr = Worker::spawn("docker", ["run", "-i", "--rm", "my-worker:latest"])?;
```

Configure the per-RPC timeout with `worker.with_timeout(Duration::from_secs(10))` or `SPECTRE_WORKER_TIMEOUT_MS` (default: 30s). On timeout, EOF, oversized frame (>16 MiB), or malformed envelope, the transport poisons itself and all subsequent RPCs fail closed immediately.

## Protocol (`spectre-worker/v1`)

Requests and responses are one UTF-8 JSON object per newline (`\n`). Every response uses the uniform envelope:

- Success: `{"ok":true,"result":<payload>}`
- Error: `{"ok":false,"error":"<message>"}`

| Op | Request | `result` payload |
| --- | --- | --- |
| `hello` | `{"op":"hello","v":1}` | `{"v":1,"machines":["name",...]}` |
| `init` | `{"op":"init","machine":"name"}` | `{"state":<json>,"phase":"...","terminal":false}` |
| `step` | `{"op":"step","machine":"name","state":<json>,"event":<json>}` | `null` (rejected) or `{"state":<json>,"phase":"...","terminal":false,"effects":[...]}` |
| `crash` | `{"op":"crash","machine":"name","state":<json>}` | `{"state":<json>,"phase":"...","terminal":false}` |

## Wire & soundness rules

1. **Stdout-only protocol:** `stdout` is strictly reserved for `spectre-worker/v1` NDJSON frames. Both `spectre-fsm/worker` (`serve`) and `spectre.worker.serve` redirect `console` / `sys.stdout` to `stderr`, whose tail is attached to `RemoteError::Worker`.
2. **Strict canonical JSON:** Worker states and effects must be plain JSON values (`null`, booleans, strings, finite numbers, plain arrays, plain objects with string keys). Object keys are emitted in sorted canonical order; `-0`/`-0.0`, `NaN`/`Infinity`, `undefined` properties, non-enumerable properties, accessors, array expandos, sparse arrays, symbols, non-plain class instances, and cycles are rejected rather than silently dropped.
3. **Numeric bounds:** Numbers must be finite; integers crossing the wire must fit in IEEE-754 JSON safe-integer bounds (`±(2^53 - 1)`).
4. **Normalized metadata:** Workers evaluate `phase` and `terminal` on the canonicalized wire state so structurally equal wire states always report identical phase and terminal flags.
5. **Explicit rejection:** TypeScript `transition()` must return explicit `null` to reject (returning `undefined` fails loudly); Python `transition()` returns `None` to reject or a 2-element `(next_state, effects)` sequence to accept.
6. **Raw-JSON state identity:** Rust's `RemoteState<V>` hashes and compares strictly on `raw_json()`. `V` may project only the fields Rust invariants inspect while private worker fields are preserved verbatim.
7. **Determinism re-checks:** `Remote` memoizes `step` transitions by `(raw_json, event)` and deterministically re-queries the worker on the 1st cache hit and every 16th cache hit thereafter. If a worker returns a different result (accepted vs rejected, canonical next state, `phase`, `terminal`, or canonical `effects`), the transport is poisoned immediately and verification aborts loudly rather than silently trusting a non-deterministic worker.

Previous: [Systems](systems.md) | Next: [Tutorials](tutorials.md)
