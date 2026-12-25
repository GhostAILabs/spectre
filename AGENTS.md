# Contributor guardrails for Spectre

## Canonical Vocabulary & API Parity

| Concept | Rust | Python | TypeScript |
| --- | --- | --- | --- |
| Core model / I/O / runtime | `Machine`, `Driver`, `Actor` | `Machine`, `Driver`, `Actor` | `Machine`, `Driver`, `Actor` |
| Multi-machine composition | `System`, `Network` (`clean`, `flaky`, `chaos`) | `System`, `Network` (`clean`, `flaky`, `chaos`) | `System`, `Network` (`clean`, `flaky`, `chaos`) |
| Finite-state verification | `Proof`, `RuleSet`, `VerifyReport` | `Machine.verify(...) -> VerifyReport` | `machine.verify(...) -> VerifyReport` |
| Unbounded symbolic proof | `SmtProof`, `SmtReport`, `SymInt`, `SymBool` | `SmtProof`, `SmtReport`, `SymInt`, `SymBool` | `SmtProof`, `SmtReport`, `SymInt`, `SymBool` |
| Report assertions | `.assert_ok()`, `.assert_ok_bounded()` | `.assert_ok(exhaustive=...)` | `.assertOk({ exhaustive })` |
| Canonical report fields | `transitions_explored`, `phases_reached`, `assumptions` | `transitions_explored`, `phases_reached`, `assumptions` | `transitionsExplored`, `phasesReached`, `assumptions` |
| `ViolationKind` strings | `"invariant"`, `"pre"`, `"post"`, `"reachability"` | `"invariant"`, `"pre"`, `"post"`, `"reachability"` | `"invariant"`, `"pre"`, `"post"`, `"reachability"` |

Locked by `conformance/api_surface.json` and `python3 scripts/check_api_parity.py` in CI. Never reintroduce retired terms (`MachineRunner`, `SmtVerifier`, `assert_proved`, `AsyncioDriver.dispatch`, `Actor.start`, `verify::Runner`, `transitions_checked`, `phases_covered`).

Use the [source map](CONTRIBUTING.md#where-to-work) and [pull request guidelines](CONTRIBUTING.md#pull-requests).
Never edit `README.md` or `CONTRIBUTING.md` unless the user explicitly requests it.

## Architecture

- Keep `core/machine.rs` and `core/driver/` small. Gate `core/verify/`,
  `util/verify/`, and `util/concurrency.rs` behind `verify`, and `core/smt/`
  behind `smt`.
- No `unsafe`, hidden `tokio::spawn` or overhead for disabled checks. Keep
  `--no-default-features` dependency-free with and without `--features smt`.
- Rust defines `Machine`, `Driver` and `Actor`. Check `RuleSet` with `Proof::new(...).verify(...).assert_ok()`.
  Mirror the API in Python and TypeScript (`.verify(...).assertOk()` in TypeScript).
  Delegate verification, shrinking and diagnostic formatting to Rust. Test parity
  in the shared conformance suite.
- Build Layer 1 helpers in `crates/spectre/src/util/verify/rules.rs` from the
  Layer 0 primitives in `crates/spectre/src/core/verify/rules/primitives.rs`. Add equivalence tests in
  `crates/spectre/tests/primitive_completeness.rs`. Justify any new primitive
  and update [the rule reference](docs/verification.md#rule-callbacks).
- Keep proof claims within the model and explored bounds. Preserve the example
  README checks against `PhaseGraph::to_mermaid()` and the quickstart test in
  `crates/spectre/tests/readme_quickstart.rs`.

## Before committing

Run all three [local check blocks](CONTRIBUTING.md#local-checks) from the repository
root, including native rebuilds, examples and the Node smoke test. Report failures
or skipped checks. For performance changes, compare `./scripts/bench.sh` before
and after on the same machine.
