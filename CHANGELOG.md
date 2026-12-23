# Changelog

All notable changes to Spectre are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.0.1-alpha.1] - Unreleased

### Added
- **Core state machine runtime (`spectre-fsm`):**
  - Pure, deterministic `Machine` and `HasPhase` traits with `#[diagnostic::on_unimplemented]` compile-time hints.
  - `#[derive(Phase)]` proc macro (`spectre-macros`) with `#[terminal]` and `#[phase(name = ...)]` support.
  - `phase_transitions!` macro for exhaustive per-phase transition dispatch.
  - `Actor`, `Driver`, `fn_driver`, `ReconcileDriver`, and optional `TokioDriver` (`tokio` feature).
- **Explicit-state formal verification (`verify` feature):**
  - `Model`, `KeyedModel` (with best-effort 1-step behavioral congruence checking on colliding `state_key`s), `RuleSet`, and `Runner` (with transactional `preview`/`commit`/`rollback`).
  - Sequential and multi-threaded parallel BFS (`Mode::Exhaustive`), deterministic SplitMix64 fuzzing (`Mode::Fuzz`), and hybrid `Mode::Auto`.
  - Liveness checking (`can_always_reach`, `can_always_reach_terminal`), automatic counterexample shrinking, and `rustc`-style / compact / JSON diagnostics.
  - `PhaseGraph` extraction with Mermaid, Graphviz DOT, and LaTeX/TikZ export.
  - `check_lock_order` directed resource-acquisition cycle detection.
- **Symbolic inductive prover (`smt` feature):**
  - `SmtProof`, `SymInt`, `SymBool`, `SmtConfig`, `SmtReport` with 3-stage pipeline (boundary refuter, sound interval prover, optional `z3`/`cvc5`/custom SMT-LIB2 solver) and `SmtOutcome::Vacuous` vacuity detection.
- **Cross-language native bindings:**
  - Python (`spectre-py` via PyO3) and TypeScript/Node/Bun (`spectre-js` via napi-rs) bindings sharing the Rust verification engine.
- **Safety & API ergonomics:**
  - `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, MSRV 1.85, `#[non_exhaustive]` public enums/structs, boxed `VerifyResult` error (`Result<VerifyReport<M>, Box<Violation<M>>>`), `#[track_caller]` assertions, and named `FuzzRepro`.
