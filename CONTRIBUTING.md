# Contributing to Spectre

Good first changes remove boilerplate, make a failing trace easier to follow, or
reduce verification time or memory. Start with a small example that shows the problem.

## Where to work

Paths in this table are relative to `crates/spectre/src/`.

| Area | Files |
| --- | --- |
| Public API and machine traits | `lib.rs`, `machine.rs` |
| Running a machine | `driver/{mod,actor,closure,reconcile,tokio}.rs` |
| Verification API and results | `verify/{mod,model,report}.rs` |
| Rules and diagnostics | `verify/rules/{mod,primitives,derived,lints}.rs`, `fmt_util.rs` |
| Exploration and shrinking | `verify/engine/{mod,bfs,parallel,fuzz,shrink,fxhash}.rs` |
| Phase graphs and concurrency | `graph.rs`, `concurrency.rs` |
| Symbolic proofs | `smt/{mod,expr,proof,probe,interval,smtlib}.rs` |

| Elsewhere in the repository | Path |
| --- | --- |
| Procedural macros | `crates/spectre-macros/` |
| Python native binding | `bindings/python/src/{lib,convert,rules,model,runner,report,concurrency}.rs` |
| TypeScript native binding, wrapper and types | `bindings/typescript/{src/lib.rs,index.js,index.d.ts}` |
| Runnable models | `examples/{rust,python,typescript}/` |
| Benchmarks and guides | `benches/`, [docs/](docs/README.md) |

## One API, three languages

Rust defines the API: `Model::new(...).verify(...).assert_ok()` with `RuleSet`
for checks and `Actor` + `Driver` for execution. Mirror it idiomatically in Python
(`.verify(...).assert_ok()`) and TypeScript (`.verify(...).assertOk()`). Convert
inputs at the boundary and call Rust immediately. Never reimplement verification,
shrinking or diagnostic formatting in Python or JavaScript.

| Adding a rule? | What to do |
| --- | --- |
| Layer 1: derived helper (start here) | Compose the seven primitives in `verify/rules/derived.rs`. Prove equivalence with a test in `crates/spectre/tests/primitive_completeness.rs`. |
| Layer 0: primitive | Explain why the existing seven cannot express the check. Change `verify/rules/primitives.rs` and update [the primitive reference](docs/spec/primitives.md). |

## Hard limits

- No `unsafe`, no hidden `tokio::spawn`, no runtime cost for disabled checks.
- Keep the core free of external dependencies with `--no-default-features`,
  both alone and with `--features smt`. Cargo's default enables `derive`.
- State what the model covers, the bounds explored and what remains unproved.
  A passing bounded check is not a proof about every execution. See [guarantees](docs/spec/guarantees.md).
- Generate example README diagrams with `PhaseGraph::to_mermaid()`; tests compare
  the Mermaid blocks to its output. `crates/spectre/tests/readme_quickstart.rs`
  compiles and runs the root README quickstart.

## Local checks

Run each block from the repository root. The binding commands use Linux library
names and rebuild the native module so tests exercise your changes.

### Rust

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test -p spectre-fsm --no-default-features
cargo test -p spectre-fsm --no-default-features --features smt
cargo test -p spectre-fsm
cargo test --workspace --all-features
```

### Python

```bash
(
  set -e
  cargo fmt --manifest-path bindings/python/Cargo.toml -- --check
  cargo clippy --manifest-path bindings/python/Cargo.toml -- -D warnings
  cargo build --manifest-path bindings/python/Cargo.toml
  cp bindings/python/target/debug/lib_native.so bindings/python/python/spectre/_native.so
  export PYTHONPATH=bindings/python/python
  python3 -m unittest discover -s bindings/python/tests -v
  for name in concurrent_payments access_controls http_server; do
    python3 "examples/python/$name/$name.py"
  done
)
```

### TypeScript (Bun and Node)

```bash
(
  set -e
  cargo fmt --manifest-path bindings/typescript/Cargo.toml -- --check
  cargo clippy --manifest-path bindings/typescript/Cargo.toml -- -D warnings
  cargo build --manifest-path bindings/typescript/Cargo.toml
  cp bindings/typescript/target/debug/libspectre_js.so bindings/typescript/spectre_js.node
  (cd bindings/typescript && bun test)
  for name in concurrent_payments access_controls http_server; do
    bun run "examples/typescript/$name/$name.ts"
  done
  node -e 'const {Model} = require("./bindings/typescript");
    new Model({init: 0, transition: (s, e) => [s + e, []],
      events: s => s < 2 ? [1] : [], phase: String}).verify(100).assertOk()'
)
```

## PR checklist

- [ ] Describe the problem and show the change with a before-and-after example.
- [ ] Add a regression test. Cover shared behavior in the cross-language conformance suite.
- [ ] Keep bindings, examples and documented guarantees in sync.
- [ ] List the checks you ran and flag any you skipped.
- [ ] For performance changes, run `./scripts/bench.sh` before and after on the same machine. Include the workload and results.
