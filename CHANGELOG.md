# Changelog

Spectre follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). This file follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.0.1-alpha.2] - Unreleased

### Fixed

- **Multi-platform PyPI & npm release workflow**: write the Linux Python `sdist` tarball to a separate output directory (`bindings/python/dist-sdist`) to avoid permission conflicts with Docker's root-owned manylinux `dist/` directory, and upload wheel and sdist artifacts cleanly for PyPI publication alongside Linux x64 and macOS arm64 prebuilt binaries.

## [0.0.1-alpha.1] - 2026-04-12

### Added

- **Rust runtime** (`spectre-fsm`, Rust 1.85+). Define deterministic transitions with `Machine`, identify phases with `HasPhase` or `#[derive(Phase)]`, and dispatch by phase with `phase_transitions!`. Run the machine with `Actor` and `Driver` (including optional `Driver::on_commit` transactional persistence and resumable `Actor::pending_effects` draining across cancellation/errors), using `fn_driver`, `ReconcileDriver` or the optional `TokioDriver` (`tokio`).
- **Verification** (`verify`). Check `RuleSet` rules on a `Model` with sequential or parallel breadth-first search, seeded fuzzing or `Mode::Auto`. `KeyedModel` explores one representative per state key and checks for some one-step differences between states that share a key.
- **Failure diagnosis and replay** (`verify`). Shrink counterexamples, inspect traces in pretty, compact or JSON format, and replay events with `Runner`. Use `preview`, `commit` and `rollback` to control when runner state changes.
- **Graph checks** (`verify`). Check whether a target or terminal state remains reachable, detect lock-order cycles with `check_lock_order`, and export `PhaseGraph` diagrams as Mermaid, Graphviz DOT or LaTeX/TikZ.
- **Symbolic proofs** (`smt`). `SmtProof` checks integer bounds by induction using pluggable `SmtBackend` implementations: `smt::backend::BuiltIn` (boundary probes and interval reasoning), `smt::backend::Z3` (external `z3` subprocess with SHA-256-verified `Z3::ensure_installed()`), and `smt::backend::Cvc5` (external `cvc5` subprocess with SHA-256-verified `Cvc5::ensure_installed()`), plus `solve_via_smtlib_command` for custom SMT-LIB2 solvers. `SmtOutcome::Vacuous` distinguishes contradictory assumptions from a successful proof.
- **[Python](bindings/python/README.md) and [TypeScript](bindings/typescript/README.md) bindings**. Both use the Rust verifier and ship as `spectre-fsm`. Prebuilt alpha binaries target Linux x64 (glibc 2.34+). The JavaScript runtime also works without the native addon.
