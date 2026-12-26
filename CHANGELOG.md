# Changelog

Spectre follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). This file follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.0.1-alpha.5] - 2026-12-26

### Added

- **Bounded event-space generators (`EventSpace` / `eventSpace` / `event_space`)** (#53): fail-closed, deterministic finite event-space enumeration across all three languages so proofs do not silently omit event variants or field combinations:
  - Rust: `spectre::EventSpace` trait (with built-in impls for `()`, `bool`, and `Option<T>`) and `#[derive(EventSpace)]` (with `derive` feature) using `#[domain(...)]` on unbounded fields (`u32`, `String`, etc.); fails at compile time when an unbounded field has no `#[domain(...)]` and panics on empty runtime range domains.
  - TypeScript: `eventSpace(spec, options?)` expanding tagged-union field domains into deterministic Cartesian-product event arrays; throws on empty or non-array domains.
  - Python: `event_space(spec, **domains)` enumerating `Enum`/`Flag`, `bool`, `Literal`, `Optional`/`Union`, and `dataclass` event specs; raises `ValueError` on unbounded fields without explicit domain overrides or empty domains.
  - Hardening (#56): Python `Flag`/`IntFlag` 2^n power-set enumeration, qualified `"Class.field"` domain overrides with ambiguity errors, structural deduplication, and fail-closed rejection of empty event spaces across all three languages.
- **`Actor::step_with` / `Actor.stepWith` / `AsyncioDriver.step_with`**: add synchronous effect-handling step helpers across Rust (`Actor::step_with(&event, on_effect) -> bool`), TypeScript (`Actor.stepWith(event, onEffect): boolean`), and Python (`Actor.step_with(event, on_effect) -> bool` and `AsyncioDriver.step_with(event, on_effect) -> bool`) that invoke the callback for every emitted effect in order and return whether the transition was accepted.
- **Diffable proof-scope summary (`spectre proof-scope v1`)**: added `VerifyReport::scope_summary()` (Rust/Python) and `VerifyReport.scopeSummary()` (TypeScript) to render a deterministic, sorted, line-oriented plain-text summary of verification bounds, `state_key` mode, event generation kind, registered rules, and assumptions for snapshot testing and PR review diffs.
- **Cross-language seeded-bug test suite (`conformance/seeded_bugs.json`)**:
  - Add a canonical catalog of 9 named known-broken machines covering every `ViolationKind` (`invariant`, `pre`, `post`, `reachability`), deep multi-step breaches, deadlocks, phase-scoped rules, spin-loop starvation, and custom `state_key` projection, verified identically across Rust (`crates/spectre/tests/seeded_bugs.rs`), TypeScript (`bindings/typescript/tests/seeded_bugs.test.ts`), and Python (`bindings/python/tests/test_seeded_bugs.py`), plus a Rust `System` duplicate-delivery test under `util::network::flaky()`.
- **Cross-language worker RPC (`spectre-worker/v1`)** *(experimental — outside the public API stability promise)*:
  - Rust (`interop` feature): add `spectre::interop::{Worker, Remote, RemoteState, RemoteError}` (Layer 1) to spawn out-of-process workers over NDJSON stdio with memoized transitions, deterministic sampled cache re-checking to detect and fail closed on non-deterministic workers, per-RPC timeouts, bounded frames, fail-closed transport poisoning, and direct `#[derive(Machine)]` composition for offline verification (`Proof` / `System` only — not production `Actor`s).
  - TypeScript (`spectre-fsm/worker`): add `serve()` with strict canonical JSON wire validation, `console` → `stderr` redirection, and zero internal imports.
  - Python (`spectre.worker`): add `serve()` with matching `spectre-worker/v1` protocol parity, strict canonical JSON validation, and `stdout` → `stderr` redirection.

### Changed

- **`PendingEffects<E>` drop guard on `StepOutcome::effects`** (**Breaking**, Rust): `StepOutcome::effects` is now `PendingEffects<M::Effect>` instead of `Vec<M::Effect>`. Dropping a non-empty `PendingEffects` without consuming it (`into_vec()`, `drain()`, `handle_each(...)`, `IntoIterator`) or explicitly ignoring it (`.ignore()` / `StepOutcome::ignore_effects()`) panics. The drop panic is **debug-only (`#[cfg(debug_assertions)]`) and Rust-only** — release Rust builds and the TypeScript/Python bindings do not panic on dropped effects; use `Actor::step_with` (Rust), `Actor.stepWith` (TypeScript), or `Actor.step_with` / `AsyncioDriver.step_with` (Python) for inline effect handling across all three languages.
- **`#[must_use]` on `StepOutcome`** (#44, Rust): `StepOutcome` is now `#[must_use]`, so discarding the return value of `Actor::step` emits a compiler warning instead of silently ignoring rejected transitions or emitted effects.

## [0.0.1-alpha.4] - 2026-12-25

### Changed

- **`liveness` renamed to `reachability`** (breaking, all languages): `can_always_reach` proves that a target stays reachable (`AG EF`), not fair liveness (`AF`), so the names now say so. `ViolationKind::Liveness` is `ViolationKind::Reachability`; the violation kind string in reports, JSON, Python and TypeScript is `"reachability"` (failure lines read `FAIL [reachability] ...`); the conformance capability `bfs.liveness` is `bfs.reachability`. `can_always_reach` / `canAlwaysReach` keep their names.
- **Sealed API**: `Network` fields are private (read via `drop_rate()`, `duplicate_rate()`, `reorder_enabled()`, `crash_rate()`, `partition_rate()`, `in_flight_limit()`, `fault_limit()`); `StepOutcome`, `SystemEvent`, `SystemEventKind`, `SystemState`, `NodeState`, `Envelope`, `SystemContext`, `FuzzRepro`, `ReplayOutcome`, `ReconcileOutcome`, `Cycle`, `SmtFieldSpec`, `SymbolicEvent` (build the last two with `::new`), and the `Mode::Fuzz` / `Mode::Exhaustive` variants are `#[non_exhaustive]` (build modes with `VerifyConfig::fuzz` / `VerifyConfig::exhaustive`); `verify::engine::{verify, verify_with_key, verify_parallel}` are `#[doc(hidden)]` binding plumbing, with `Proof` the canonical API; `spectre::util::concurrency` is gone (use `spectre::concurrency`).
- **Solver installer moved out of `spectre-fsm`** (breaking, Rust): `Z3::ensure_installed` / `Cvc5::ensure_installed` and `SmtBackendError` are gone from the core crate, which now ships no downloader code. The workspace crate `spectre-smt-install` provides `ensure_z3` / `ensure_cvc5` returning a typed `InstallError`; Python and TypeScript `ensure_installed` are unchanged.
- **Typed SMT phase and timeout** (breaking, Rust): `SmtOutcome::Counterexample` / `SmtOutcome::Unknown` carry `phase: SmtPhase` (`Validation`, `Init`, `Base`, `Step(transition)`) instead of a `String`; `Display` keeps the `"base"` / `"step:<transition>"` text, so pretty, compact and JSON reports are unchanged. `SmtConfig::timeout_ms: u64` is now `SmtConfig::timeout: Duration`, set with `with_timeout(Duration)` in place of `with_timeout_ms`. Python `timeout_ms` and TypeScript `timeoutMs` are unchanged.
- **`Machine::Ctx` is immutable**: `Actor::ctx_mut` and `ReconcileDriver::ctx_mut` are removed.
- **Failure lines**: a bool-returning rule whose message equals its name prints the name once (`FAIL [post] viewers never emit WriteOk`).
- **Actor defaults** (breaking, Python/TypeScript): `machine.actor()` no longer checks safety rules on every step, matching Rust's `Actor`. Opt in with `check_rules=True` / `{ checkRules: true }`; `replay` still checks rules.
- **Rust API surface**: binding plumbing (`smt::__internal`, `system::select_weighted_event`) moved to the hidden, semver-exempt `spectre::__private`; `system::{canonicalize_network, canonical_pair, is_partitioned_pair}` are now crate-private.
- **`VerifyConfig::from(0usize)`** no longer panics; a zero cap explores nothing and reports non-exhaustive.
- **Unified verification naming** (#14, #15): standardize around `Proof` / `SmtProof` / `assert_ok()` (and `assert_ok_bounded()`), removing `verify::Runner` and standalone `Actor::drive` / `try_drive` / `run_async`.

### Removed

- **`KeyedProof`** (breaking, Rust): `proof.state_key(...)` now returns `Proof<M, F, KF>`, the same type with the key attached. Rename any spelled-out `KeyedProof<M, F, KF>` to `Proof<M, F, KF>`.
- **`assert_verified!`**: use `.assert_ok()` / `.assert_ok_bounded()`. The macro's `exhaustive` form passed vacuously on empty seeds.

### Fixed

- **Verifier soundness**: `Mode::Auto` keeps fuzz-phase `counters` and reports `states_explored` as unique BFS states only; empty seeds never report `exhaustive` and still emit lints (skipped reachability, untriggered rules); `Mode::Fuzz` / `Mode::Exhaustive` are `#[non_exhaustive]` variants and `Network` fields are private, so zero-iteration fuzz modes and out-of-range rates cannot be constructed.
- **Binding state and envelope identity** (Python/TypeScript): states that differ observably no longer share one state. TypeScript keys now include `RegExp.lastIndex`, array expando properties, and whether an object has a null prototype; a custom `stateKey` makes class-instance states verifiable (they were rejected before) while in-place mutation is still detected. Python `System` reorder/drop/duplicate deduplication keys dataclasses over every field and never merges payloads it can only `repr`.
- **Auto-mode report parity** (Python/TypeScript): a BFS run that falls back to fuzzing reports `states_explored` as unique BFS states only, matching Rust, and keeps BFS-only lints such as `state_key_soundness` instead of dropping them.
- **Replay diagnostics**: `Proof::replay` and `RuleSet::check_trace` share one checked loop whose violations populate `steps`, so `initial_state()` and pretty/JSON output show the real starting state and trajectory.
- **`Proof::graph` honors `assume`**: assumed-away events no longer add phases or edges that verification never explores.
- **Python zero-budget runs**: `report.assert_ok(...)` rejects a report that explored 0 states (such as `verify(0)`), even with `exhaustive=False`, matching Rust `assert_ok_bounded()`.
- **`state_key` soundness check** compares events and effects with `PartialEq` instead of `Debug` output; a keyed `Proof::verify` now requires `Event: PartialEq` and `Effect: PartialEq` rather than `Debug`.
- **SMT installer**: downloads time out after 300s, the install lock is only released by its owner and is refreshed while an install runs (a live install is never reclaimed as stale), cache paths are made absolute and must be UTF-8, and `Z3::default()` / `Cvc5::default()` no longer spawn `--version` subprocesses.
- **TypeScript**: sparse array holes and explicit `undefined` elements no longer share a canonical state encoding.
- **Release pipeline**: npm releases also move the `latest` dist-tag, so a bare `npm install spectre-fsm` no longer resolves to `0.0.1-alpha.2`; no registry publishes until every wheel and native addon has built; CI and the release preflight reject binding `Cargo.toml` / `Cargo.lock` versions that drift from the workspace.

### Added

- **`Proof::verify_parallel`**: parallel BFS directly on `Proof`, same report as `Proof::verify`.
- **Proof assumptions** (#16): add `.assume(name, ...)` and `report.assumptions` across explicit-state BFS and SMT proofs.
- **Cross-language API parity & PEP 484 generics** (#17): add full generic typing in Python (`__init__.pyi`), lock cross-language API surface parity in `conformance/api_surface.json`, and enforce it in CI via `scripts/check_api_parity.py`.
- **Dual-mode SMT machine types & `SmtProof::for_machine`** (#21): add `smt::{I64, U64, I32, U32, Int, Bool, Enum, Step, when, when_with, run}`, `#[derive(SmtEnum, SmtState, SmtEvent)]` (Rust), and `SmtProof::for_machine` / `SmtProof.forMachine` across Rust, Python, and TypeScript so one `Machine` runs in `Actor`, BFS `Proof`, and inductive `SmtProof` without a separate symbolic mirror (replacing `check_conformance`).
- **Multi-machine composition** (#19): add `System` and `Network` with deterministic fault injection (`drop`, `duplicate`, `reorder`, `crash`/`restart`, `partition`/`heal`) across Rust, Python, and TypeScript.
- **Heterogeneous `System` & tunable `Network` rates**: add `#[derive(Machine)]` in Rust (composing heterogeneous `Machine` types over a single `System<M>` engine) and fluent `System(network).node(...).route(...).external(...)` builders in Python and TypeScript; replace boolean network toggles with `0.0..=1.0` fault rates, `max_faults`, canonical sorted-bag reordering, category-weighted Fuzz/DST sampling, and `util::network::{clean, flaky, chaos}` presets.

## [0.0.1-alpha.3] - 2026-12-24

### Changed

- Use `Machine`, `Driver` and `Actor` for execution. Check concrete steps with Rust's explicit-state verifier or `machine.verify()` in the bindings. `post_accepted` (`postAccepted` in TypeScript) skips rejected steps.

### Added

- **SMT inductive prover**: expose `SmtProof`, `SmtProofBuilder`, and `BuiltIn` / `Z3` / `Cvc5` backends in the Python and TypeScript bindings.
- **Native prebuilt packages**: full six-target PyPI and npm matrix (Linux x64/arm64 glibc and Alpine/musl, macOS arm64, Windows x64), with automatic musl detection.
- **Examples**: add the distributed-contention `multi_service_world`, `inventory_management`, and unified BFS+SMT `concurrent_payments` examples across Rust, Python, and TypeScript.
- **Release automation**: add idempotent multi-registry release workflow and fix Linux sdist packaging.

## [0.0.1-alpha.2] - 2026-12-23

## [0.0.1-alpha.1] - 2026-12-23

### Added

- **Rust runtime** (`spectre-fsm`, Rust 1.85+). Define deterministic transitions with `Machine`, identify phases with `HasPhase` or `#[derive(Phase)]`, and dispatch by phase with `phase_transitions!`. Run the machine with `Actor` and `Driver` (including optional `Driver::on_commit` transactional persistence and resumable `Actor::pending_effects` draining across cancellation/errors), using `fn_driver`, `ReconcileDriver` or the optional `TokioDriver` (`tokio`).
- **Verification** (`verify`). Check `RuleSet` rules on a state machine with sequential or parallel breadth-first search, seeded fuzzing or `Mode::Auto`. Keyed verification explores one representative per state key and checks for some one-step differences between states that share a key.
- **Failure diagnosis and replay** (`verify`). Shrink counterexamples, inspect traces in pretty, compact or JSON format, and replay events step by step. Use `preview`, `commit` and `rollback` to control when state changes.
- **Graph checks** (`verify`). Check whether a target or terminal state remains reachable, detect lock-order cycles with `check_lock_order`, and export `PhaseGraph` diagrams as Mermaid, Graphviz DOT or LaTeX/TikZ.
- **Symbolic proofs** (`smt`). `SmtProof` checks integer bounds by induction using pluggable `SmtBackend` implementations: `smt::backend::BuiltIn` (boundary probes and interval reasoning), `smt::backend::Z3` (external `z3` subprocess with SHA-256-verified `Z3::ensure_installed()`), and `smt::backend::Cvc5` (external `cvc5` subprocess with SHA-256-verified `Cvc5::ensure_installed()`), plus `solve_via_smtlib_command` for custom SMT-LIB2 solvers. `SmtOutcome::Vacuous` distinguishes contradictory assumptions from a successful proof.
- **[Python](bindings/python/README.md) and [TypeScript](bindings/typescript/README.md) bindings**. Both use the Rust verifier and ship as `spectre-fsm`. Prebuilt alpha binaries target Linux x64 (glibc 2.34+). The JavaScript runtime also works without the native addon.

[Unreleased]: https://github.com/GhostAILabs/spectre/compare/v0.0.1-alpha.5...HEAD
[0.0.1-alpha.5]: https://github.com/GhostAILabs/spectre/compare/v0.0.1-alpha.4...v0.0.1-alpha.5
[0.0.1-alpha.4]: https://github.com/GhostAILabs/spectre/compare/v0.0.1-alpha.3...v0.0.1-alpha.4
[0.0.1-alpha.3]: https://github.com/GhostAILabs/spectre/compare/v0.0.1-alpha.2...v0.0.1-alpha.3
[0.0.1-alpha.2]: https://github.com/GhostAILabs/spectre/compare/v0.0.1-alpha.1...v0.0.1-alpha.2
[0.0.1-alpha.1]: https://github.com/GhostAILabs/spectre/releases/tag/v0.0.1-alpha.1
