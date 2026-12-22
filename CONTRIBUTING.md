# Contributing

The most useful contributions make Spectre easier to use or faster to run.

- **Ergonomics:** Simplify an API, cut boilerplate, or make a counterexample
  show exactly which events led to a failure. Include a before-and-after example.
- **Performance:** Speed up verification or reduce peak memory use without
  adding `unsafe` code. Show the workload and measurements before and after.

## Keep the core small

We want Spectre to feel complete. A simpler implementation or a deletion is
often more valuable than a new feature. With default features disabled, the
zero-dependency core should contain only `Machine`, `HasPhase` and `Driver`.
The optional `tokio` feature adds `TokioDriver`. The optional `verify` feature
adds the `verify`, `graph` and `concurrency` modules.

We generally decline heavy or runtime-specific dependencies, opinionated
framework or database integrations, and configuration options without a
concrete use case.

## Cross-Language Parity & Rust-First

- **Maintain full binding parity:** Every verification feature, diagnostic
  formatter, and lint added to Rust (`crates/spectre`) should maintain full
  parity across Python (`bindings/python`) and TypeScript
  (`bindings/typescript`) whenever possible, verified by the shared
  cross-language conformance suite.
- **Cross into Rust early:** Keep Python and TypeScript wrappers thin and
  delegate into Rust as early as possible — never duplicate verification,
  shrinking, or diagnostic formatting logic in Python or JavaScript.

## Workspace layout

- `crates/spectre/` — core traits and optional verifier (`spectre-fsm`)
- `crates/spectre-macros/` — procedural macros
- `bindings/python/`, `bindings/typescript/` — native bindings and tests
- `examples/` — runnable Rust, Python, and TypeScript examples
- `benches/` — performance benchmarks
- `docs/` — guides and specification

## Local checks

Run these from the repository root:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test -p spectre-fsm --no-default-features
cargo test -p spectre-fsm
cargo test --workspace --all-features
```

For binding changes, rebuild the native library before testing. These
commands use Linux library filenames.

### Python

```bash
(
  set -e
  cd bindings/python
  cargo fmt -- --check
  cargo clippy -- -D warnings
  cargo build
  cp target/debug/lib_native.so python/spectre/_native.so
  PYTHONPATH=python python3 -m unittest discover -s tests -v
)
```

### TypeScript

```bash
(
  set -e
  cd bindings/typescript
  cargo fmt -- --check
  cargo clippy -- -D warnings
  cargo build
  cp target/debug/libspectre_js.so spectre_js.node
  bun test
)
```

For performance PRs, run `./scripts/bench.sh` before and after your change
on the same machine and include the results in the PR.
