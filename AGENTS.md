# Contributor guardrails for Spectre

Use the [source map](CONTRIBUTING.md#where-to-work) and [PR checklist](CONTRIBUTING.md#pr-checklist).
Never edit `README.md` or `CONTRIBUTING.md` unless the user explicitly requests it.

## Architecture

- Keep `machine.rs` and `driver/` small. Gate Tokio integration behind `tokio`,
  `verify/`, `graph.rs` and `concurrency.rs` behind `verify`, and `smt/` behind `smt`.
- No `unsafe`, hidden `tokio::spawn` or overhead for disabled checks. Keep
  `--no-default-features` dependency-free with and without `--features smt`.
- Rust defines `Machine`, `Driver` and `Actor`. Check `RuleSet` with `Verifier::new(...).verify(...).assert_ok()`.
  Mirror the API in Python and TypeScript (`.verify(...).assertOk()` in TypeScript).
  Delegate verification, shrinking and diagnostic formatting to Rust. Test parity
  in the shared conformance suite.
- Build Layer 1 helpers in `crates/spectre/src/verify/rules/derived.rs` from the
  Layer 0 primitives in `primitives.rs`. Add equivalence tests in
  `crates/spectre/tests/primitive_completeness.rs`. Justify any new primitive
  and update `docs/spec/primitives.md`.
- Keep proof claims within the model and explored bounds. Preserve the example
  README checks against `PhaseGraph::to_mermaid()` and the quickstart test in
  `crates/spectre/tests/readme_quickstart.rs`.

## Before committing

Run all three [local check blocks](CONTRIBUTING.md#local-checks) from the repository
root, including native rebuilds, examples and the Node smoke test. Report failures
or skipped checks. For performance changes, compare `./scripts/bench.sh` before
and after on the same machine.
