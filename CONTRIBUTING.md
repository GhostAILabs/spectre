# Contributing to Spectre

Found a confusing trace or a machine that takes too long to verify? Start with
the smallest example that shows the problem. A failing test or a docs fix is
a welcome first contribution.

From the repository root, run `cargo test` for a quick check. To exercise the
verifier and examples too, run `cargo test --workspace --all-features`.
See [local checks](#local-checks) for the full pre-commit commands.

## Scope and philosophy

Spectre should stay complete and compact, not sprawling. Its core vocabulary
(`Machine`, `Driver`, `Actor`, `Proof`, `SmtProof`, `System`, `Network`) is
intentionally small. Aim for net-zero—or net-negative—changes: before adding
code, options, or abstractions, look for what can be simplified, factored, or
removed. Keep shared behavior in Rust; don't duplicate logic across Rust,
Python, and TypeScript.

What we want most:

- **Bug fixes** — soundness fixes, better counterexample traces, and binding edge cases.
- **Performance improvements** — faster exploration, shrinking, and SMT, plus lower memory usage; measure with `./scripts/bench.sh`.
- **Ergonomic add-ons** — small, composable utilities or clearer diagnostics that layer cleanly on the existing core without adding core concepts.

## Where to work

Paths in this table are relative to `crates/spectre/src/`.

| Area | Files |
| --- | --- |
| Public API and machine traits | `lib.rs`, `machine.rs` |
| Running a machine | `driver/{mod,actor,closure,reconcile,tokio}.rs` |
| Verification API and results | `verify/{mod,verifier,report}.rs` |
| Rules and diagnostics | `verify/rules/{mod,primitives,derived,lints}.rs`, `fmt_util.rs` |
| Exploration and shrinking | `verify/engine/{mod,bfs,fuzz,shrink,fxhash}.rs`, `verify/engine/parallel/` |
| Phase graphs and concurrency | `graph.rs`, `concurrency.rs` |
| Symbolic proofs | `smt/{mod,backend,expr,proof,probe,interval,smtlib}.rs` |

| Elsewhere in the repository | Path |
| --- | --- |
| Core crate and integration tests | `crates/spectre/` |
| Procedural macros | `crates/spectre-macros/` |
| Python package and native binding | `bindings/python/python/spectre/`, `bindings/python/src/` |
| TypeScript native binding, wrapper and types | `bindings/typescript/{src/lib.rs,index.js,index.d.ts}` |
| Runnable models | `examples/{rust,python,typescript}/` |
| Benchmarks and guides | `benches/`, [docs/](docs/README.md) |

## One API, three languages

Rust defines `Machine`, `Driver` and `Actor` for execution. Check `RuleSet`
with `Proof::new(...).verify(...).assert_ok()`. Mirror it idiomatically in Python
(`.verify(...).assert_ok()`) and TypeScript (`.verify(...).assertOk()`). Convert
inputs at the boundary and call Rust immediately. Never reimplement verification,
shrinking or diagnostic formatting in Python or JavaScript.

| Adding a rule? | What to do |
| --- | --- |
| Layer 1: derived helper (start here) | Compose the Layer 0 primitives in `verify/rules/derived.rs`. Prove equivalence with a test in `crates/spectre/tests/primitive_completeness.rs`. |
| Layer 0: primitive | Explain why the existing primitives cannot express the check. Change `verify/rules/primitives.rs` and update [the primitive reference](docs/spec/primitives.md). |

## Design constraints

- Keep the core compatible with Rust 1.85 (MSRV). Preserve `#![forbid(unsafe_code)]`
  and `#![deny(missing_docs)]`. Document new public items where you define them.
- Don't hide a `tokio::spawn` inside the runtime or charge for disabled checks.
- Keep the core free of external dependencies with `--no-default-features`,
  both alone and with `--features smt`. Cargo's default enables `derive`.
- State what the model covers, the bounds explored and what remains unproved.
  A passing bounded check is not a proof about every execution. See [guarantees](docs/spec/guarantees.md).
- Generate example README diagrams with `PhaseGraph::to_mermaid()`; tests compare
  the Mermaid blocks to its output. `crates/spectre/tests/readme_quickstart.rs`
  compiles and runs the root README quickstart.

## Local checks

Run all three blocks from the repository root before committing. Use stable Rust
with `rustfmt` and `clippy`, plus `rustup toolchain install 1.85` for the MSRV
check. The bindings need Python 3.9+ with development headers, Bun and Node.js.
The copy commands assume Linux and Cargo's default target directories. Rebuild
and copy each native module after Rust changes to avoid testing an old binary.

### Rust

```bash
cargo +1.85 check --workspace --all-features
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
  node -e 'const {Machine} = require("./bindings/typescript");
    new Machine({init: 0, transition: (s, e) => [s + e, []],
      events: s => s < 2 ? [1] : [], phase: String}).verify(100).assertOk()'
)
```

## PR checklist

- [ ] Describe the problem and show the change with a before-and-after example.
- [ ] Add a regression test for behavior changes. For shared behavior, update the conformance tests in [Rust](crates/spectre/tests/conformance.rs), [Python](bindings/python/tests/test_conformance.py) and [TypeScript](bindings/typescript/tests/conformance.test.ts).
- [ ] Keep bindings, examples and documented guarantees in sync.
- [ ] List the checks you ran and flag any you skipped.
- [ ] For performance changes, run `./scripts/bench.sh` before and after on the same machine. Include the workload and results.
- [ ] Keep the diff lean and close to net-zero where possible; justify any new public surface or core complexity.
