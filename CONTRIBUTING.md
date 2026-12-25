# Contributing to Spectre

## Philosophy

We believe in **complete software**: once the core components do their job well,
they should rarely change. Spectre is the human-facing API for agentic software
development. Frequent API changes make it harder for people to read, review and
trust the models their agents produce.

Thus, we prefer the following types of changes:

- **Performance** — explore more states in the same time or use less memory.
- **Bug fixes** — correct behavior that contradicts the model or its guarantees.
- **Mathematical formalism** — define the model precisely and spell out the
  assumptions behind its guarantees.
- **Ergonomics** — make counterexamples clearer or common checks easier to write.

### Keeping changes small

- **Prefer composition.** Build on existing primitives. If they can't express
  the behavior you need, explain what's missing before adding a new one.
- **While Spectre is in alpha, replace rather than deprecate.** Keep one
  canonical way to do each thing. When replacing a design, remove the old one
  and migrate its callers in the same PR instead of keeping compatibility aliases.
- **Keep the diff focused and modular.** Share logic across modules instead of
  copying it or growing one huge file. Improve existing examples and docs in
  place rather than adding parallel versions.

### Designing public APIs

Before adding or changing a public API, open an issue or discussion. Start with
one language-independent example: what goes in, what should happen and how
failure is reported. Show how each supported language can express that behavior
without relying on a feature unique to one language. Future bindings should be
able to follow the same contract.

Implement and test the change in **every supported language in the same PR**.
Today that means Rust, Python and TypeScript. Use the same example as a
conformance test so reviewers can compare behavior, not just signatures.

## AI-assisted contributions

AI tools are welcome. You own every line of the PR. Read and understand the
change, cut unrelated edits, run the [local checks](#local-checks) yourself and
explain why the change is needed. We'll close drive-by AI submissions that the
contributor hasn't reviewed.

## Pull requests

Use the [PR template](.github/pull_request_template.md) to show the problem and
what changes. A short failing trace and its corrected output often say more than
a long description. For performance work, run `./scripts/bench.sh` before and
after on the same machine and include the workload and results.

Add a regression test for changed behavior. For shared behavior, update the
[conformance cases](conformance/spec.json) exercised by Rust, Python and
TypeScript. Keep examples and documented guarantees in sync. List the checks
you ran and explain any omissions.

## Developer guide

### Where to work

Rust paths below are relative to [crates/spectre/src/](crates/spectre/src/).

| Area | Files |
| --- | --- |
| Public API and machine traits | `lib.rs`, `machine.rs` |
| Drivers and actors | `driver/` |
| Multi-machine systems, networks and presets | `system.rs`, `util.rs` |
| Verification API and results | `verify/mod.rs`, `verify/proof.rs`, `verify/report.rs` |
| Rules and diagnostics | `verify/rules/`, `fmt_util.rs` |
| Exploration and shrinking | `verify/engine/`, including `verify/engine/parallel/` |
| Phase graphs and concurrency | `graph.rs`, `concurrency.rs` |
| Symbolic proofs and dual-mode types | `smt/proof.rs`, `smt/backend.rs`, `smt/types.rs` |

| Elsewhere | Paths from the repository root |
| --- | --- |
| Rust integration tests and macros | `crates/spectre/tests/`, `crates/spectre-macros/` |
| Python native binding, package and stubs | `bindings/python/src/`, `bindings/python/python/spectre/{__init__.py,__init__.pyi,_smt_types.py,_system.py}` |
| TypeScript native binding, wrapper and declarations | `bindings/typescript/src/`, `bindings/typescript/{index.js,index.d.ts,smt_types.js,system.js}` |
| Cross-language contracts | `conformance/spec.json`, `conformance/api_surface.json`, `scripts/check_api_parity.py` |
| Models, benchmarks and guides | `examples/{rust,python,typescript}/`, `benches/`, [docs/](docs/README.md) |

### One API, three languages

Rust owns verification, shrinking and diagnostic formatting. Keep the bindings
thin: convert inputs at the boundary and call Rust. Match the behavior, not the
spelling: Rust and Python use `.verify(...).assert_ok()`, TypeScript uses
`.verify(...).assertOk()`.

For shared API changes, update the bindings, Python stubs, TypeScript declarations
and [API manifest](conformance/api_surface.json) together. Run the
[parity check](scripts/check_api_parity.py) below to catch missing names.

- **Layer 1: derived helper.** Start here. Compose existing primitives in
  `verify/rules/derived.rs` and test equivalence in
  [primitive_completeness.rs](crates/spectre/tests/primitive_completeness.rs).
- **Layer 0: primitive.** Explain why composition can't express the check before
  changing `verify/rules/primitives.rs`. Update the
  [primitive reference](docs/spec/primitives.md).

### Design constraints

- Keep Rust 1.85 support (MSRV), `#![forbid(unsafe_code)]` and
  `#![deny(missing_docs)]`. Document public items where they're defined.
- Keep the core free of external dependencies with `--no-default-features`,
  both alone and with `--features smt`. Defaults enable `derive`.
- No hidden `tokio::spawn` in the runtime and no cost for disabled checks.
- **Fail closed.** Never report an incomplete search as a pass. Preserve
  `.assert_ok()` failures for violations, incomplete searches and lint warnings.
  State the model, bounds and [limits of the guarantee](docs/spec/guarantees.md).

### Local checks

Run these blocks from the repository root. Use stable Rust with `rustfmt` and
`clippy`, plus `rustup toolchain install 1.85`. The binding commands assume
Linux, Cargo's default target directories, Python 3.12 with development headers,
Node.js with npm and Bun. Rebuild native modules after Rust changes.

#### Rust

```bash
cargo +1.85 check --workspace --all-features
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test -p spectre-fsm --no-default-features
cargo test -p spectre-fsm --no-default-features --features smt
cargo test -p spectre-fsm
cargo test --workspace --all-features
```

#### Python

```bash
(
  set -e
  cargo fmt --manifest-path bindings/python/Cargo.toml -- --check
  cargo clippy --manifest-path bindings/python/Cargo.toml -- -D warnings
  cargo build --manifest-path bindings/python/Cargo.toml
  cp bindings/python/target/debug/lib_native.so bindings/python/python/spectre/_native.so
  export PYTHONPATH=bindings/python/python
  npx --yes pyright --pythonversion 3.12 bindings/python/python/spectre/__init__.pyi bindings/python/tests/typecheck_sample.py
  python3 -m unittest discover -s bindings/python/tests -v
  python3 bindings/python/tests/typecheck_sample.py
)
```

#### TypeScript

Use the same TypeScript version as CI: `npx` puts the compiler on the path for
`bunx` without adding a project dependency.

```bash
(
  set -e
  cd bindings/typescript
  cargo fmt -- --check
  cargo clippy -- -D warnings
  bun run build
  npx --yes -p typescript@5.8 -c 'bunx tsc --noEmit'
  bun test
)
```

#### API parity

```bash
python3 scripts/check_api_parity.py
```
