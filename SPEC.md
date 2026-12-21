# Spectre — Backend Core Specification (v0.1)

Spectre is a deterministic, zero-dependency state-machine framework in stable Rust (`#![no_std]` + `alloc`).
`spectre-core` defines the minimal pure transition model that all higher-level crates build upon.

## Design Principles

1. **Pure Transitions**: `Machine::transition` is a pure function of `(&State, &Event, &Ctx) -> Outcome<State, Effect>`. Side effects are never executed inside transitions; they are returned as data.
2. **Explicit In-Flight States**: There is no hidden rollback magic. Waiting on an external effect and handling its outcome are modeled as explicit states (e.g., `Charging`, `Failed`, `Refunding`) driven by normal events (e.g., `ChargeOk`, `ChargeFailed`).
3. **Explicit Three-Way Outcomes**: Every transition either moves to a new state (`To`), remains in the current state (`Stay`, e.g., idempotent duplicates), or rejects the event (`Reject`) with a reason and zero effects.
4. **Coarse Phases**: `Machine::phase` projects rich data-carrying states onto a hashable `Phase` token for indexing, metrics, and downstream graph/reachability analysis.

## Core Types

### `Outcome<S, Fx = ()>`

```rust
pub enum Outcome<S, Fx = ()> {
    To { state: S, effects: Vec<Fx> },
    Stay { effects: Vec<Fx> },
    Reject { reason: Cow<'static, str> },
}
```

- **Constructors**: `Outcome::to(state)`, `Outcome::stay()`, `Outcome::reject(reason)`.
- **Effect Builders**: `.emit(effect)` and `.emit_all(effects)` append effects on `To` and `Stay`. Calling either on `Reject` triggers a `debug_assert!` in debug builds and is a no-op in release builds so a rejected transition can never carry effects.
- **Accessors**: `is_to()`, `is_stay()`, `is_reject()`, `state() -> Option<&S>`, `effects() -> &[Fx]`, `rejection_reason() -> Option<&str>`, `into_next_state(prev: S) -> S`.

### `Machine` Trait

```rust
pub trait Machine {
    type State: Clone + PartialEq + Eq;
    type Event: Clone;
    type Effect: Clone;
    type Ctx;
    type Phase: Clone + PartialEq + Eq + core::hash::Hash;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> Outcome<Self::State, Self::Effect>;

    fn phase(state: &Self::State) -> Self::Phase;

    fn is_terminal(_state: &Self::State) -> bool {
        false
    }
}
```

## Out of Scope for v0.1

Rule engines, property/reachability verifiers, persistence/effect runners, and declarative DSL frontends are intentionally deferred to separate crates layered on top of `spectre-core`.
