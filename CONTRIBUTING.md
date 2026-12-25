# Contributing to Spectre

## Philosophy

We believe in **complete software**: once the core components do their job well,
they should rarely change. Spectre is the human-facing API for agentic software
development. Frequent API changes make it harder for people to read, review and
trust the models their agents produce.

Thus, we prefer the following types of changes:

| Change type | Examples |
| --- | --- |
| Performance | Explore more states per second or use less memory. |
| Bug fixes | Fix a verifier that reports an incomplete search as a pass. |
| Mathematical formalism | Define the model precisely or state the assumptions behind a guarantee. |
| Ergonomics | Make a counterexample easier to read or a check easier to write. |

### Keeping changes small

- **Compose first.** Before adding a primitive, explain what existing ones can't express.

- **Keep one canonical API.** During alpha, remove the old design and migrate
  callers in the same PR. Skip compatibility aliases.

- **Keep the diff focused.** Share logic across small modules. Update existing
  examples and docs in place.

- **Discuss API changes first.** Open an issue or discussion with one
  language-independent example.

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

Start with the smallest test that reproduces the problem. If it affects all
three languages, look for a [shared test case](conformance/spec.json) to extend.

**Rust** · Paths relative to [crates/spectre/src/](crates/spectre/src/).

| Area | Files |
| --- | --- |
| Public façade and formatting | `lib.rs`, `fmt_util.rs` |
| Core machine traits | `core/machine.rs` |
| Core drivers and actors | `core/driver/` (`mod.rs`, `actor.rs`) |
| Core multi-machine systems and networks | `core/system.rs` |
| Core verification API, rules (Layer 0), and engine | `core/verify/` (`proof.rs`, `report.rs`, `rules/`, `engine/`) |
| Core symbolic proofs and dual-mode types | `core/smt/` (`proof.rs`, `backend.rs`, `types.rs`) |
| Utility drivers (`FnDriver`, `ReconcileDriver`) | `util/driver.rs` |
| Utility network presets (`clean`, `flaky`, `chaos`) | `util/network.rs` |
| Utility lock-order checker | `util/concurrency.rs` |
| Utility verification helpers (derived rules, lints, phase graphs) | `util/verify/` (`rules.rs`, `lints.rs`, `graph.rs`) |

**Bindings** · File names are relative to the linked package.

| Package | Public API and types | SMT and systems | Native code |
| --- | --- | --- | --- |
| [Python](bindings/python/python/spectre/) | `__init__.py`, `__init__.pyi` | `core/` (`machine.py`, `system.py`, `smt.py`), `util/` (`network.py`, `concurrency.py`) | [Rust](bindings/python/src/) |
| [TypeScript](bindings/typescript/) | `index.js`, `index.d.ts` | `core/` (`machine.js`, `system.js`, `smt.js`), `util/` (`network.js`, `concurrency.js`) | [Rust](bindings/typescript/src/) |

[Rust tests](crates/spectre/tests/) · [Macros](crates/spectre-macros/) ·
[Examples](examples/) · [Benchmarks](benches/) · [Docs](docs/README.md)

### One API, three languages

Rust owns verification, shrinking and diagnostic formatting. Keep the bindings
thin: convert inputs at the boundary and call Rust. Match the behavior, not the
spelling: Rust and Python use `.verify(...).assert_ok()`, TypeScript uses
`.verify(...).assertOk()`.

Ship shared changes in all supported languages in the same PR.

| If you change… | Update | What CI checks |
| --- | --- | --- |
| A shared API name | [API manifest](conformance/api_surface.json) and bindings | The [parity lint](scripts/check_api_parity.py) looks for listed names in Rust, Python stubs and TypeScript declarations. |
| Shared behavior | [Conformance cases](conformance/spec.json) (and [unsupported gaps](conformance/unsupported.json) if a binding doesn't implement a capability yet) | All language suites run the shared vectors; [docs/conformance.md](docs/conformance.md) auto-updates on merge to `main`. |

#### Adding a rule

Start with a **Layer 1 helper**. For example, `never(name, pred)` is just
`invariant(name, |state| !pred(state))`. Add the helper in
[util/verify/rules.rs](crates/spectre/src/util/verify/rules.rs) and test equivalence in
[primitive_completeness.rs](crates/spectre/tests/primitive_completeness.rs).

Only propose a **Layer 0 primitive** if you can show what composition can't
express. Update [primitives.rs](crates/spectre/src/core/verify/rules/primitives.rs)
and the [rule reference](docs/verification.md#rule-callbacks) together.

### Design constraints

- **Fail closed.** `.assert_ok()` must fail on violations, incomplete searches
  and lint warnings. State the model, bounds and [limits of the guarantee](docs/concepts.md#what-a-passing-check-guarantees).

- **Keep the runtime predictable.** No hidden `tokio::spawn` or cost for disabled checks.

- **Keep the core dependency-free** with `--no-default-features`, both alone
  and with `--features smt`. Defaults enable `derive`.

- **Support Rust 1.85** (MSRV). Preserve `#![forbid(unsafe_code)]` and
  `#![deny(missing_docs)]`. Document public items where they're defined.

### Local checks

From the repository root, check API parity without building the bindings:

```bash
python3 scripts/check_api_parity.py
```

Before committing, run all three blocks below from the repository root.
Rebuild the native modules after Rust changes to avoid testing stale binaries.
See [CI](.github/workflows/ci.yml) for the full platform and solver matrix.

<details>
<summary>Rust · formatting, Clippy, MSRV and tests</summary>

Use stable Rust with `rustfmt` and `clippy`, plus `rustup toolchain install 1.85`.

```bash
cargo +1.85 check --workspace --all-features
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test -p spectre-fsm --no-default-features
cargo test -p spectre-fsm --no-default-features --features smt
cargo test -p spectre-fsm
cargo test --workspace --all-features
```

</details>

<details>
<summary>Python · native build, Pyright, tests and examples</summary>

These commands assume Linux, Cargo's default target directory, Python 3.12
with development headers and Node.js with npm.

```bash
(
  set -e
  cd bindings/python
  cargo fmt -- --check
  cargo clippy -- -D warnings
  cargo build
  cp target/debug/lib_native.so python/spectre/_native.so
  export PYTHONPATH="$PWD/python"
  npx --yes pyright --pythonversion 3.12 python/spectre/__init__.pyi tests/typecheck_sample.py
  python3 -m unittest discover -s tests -v
  python3 tests/typecheck_sample.py
  for name in concurrent_payments access_controls http_server inventory_management multi_service_world; do
    python3 "../../examples/python/$name/$name.py"
  done
)
```

</details>

<details>
<summary>TypeScript · native build, type checks, Bun tests, examples and Node smoke test</summary>

Install Bun and Node.js with npm. `npx` supplies the TypeScript version used in CI.

```bash
(
  set -e
  cd bindings/typescript
  cargo fmt -- --check
  cargo clippy -- -D warnings
  bun run build
  npx --yes -p typescript@5.8 -c 'bunx tsc --noEmit'
  bun test
  for name in concurrent_payments access_controls http_server inventory_management multi_service_world; do
    bun run "../../examples/typescript/$name/$name.ts"
  done
  node -e 'const { Machine } = require(".");
    new Machine({ init: 0, transition: (s, e) => [s + e, []],
      events: s => s < 2 ? [1] : [], phase: String }).verify(100).assertOk()'
)
```

</details>
