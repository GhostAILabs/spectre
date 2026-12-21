# Spectre Core Spec (v0.1)

`spectre-core` defines the minimal state-machine primitive that rules, verification engines, and language frontends build on top of.

## Model

A machine is a pure, deterministic transition function:

```text
(&State, &Event, &Ctx) -> Outcome<State, Effect>
```

- **States** hold the current mode and domain data.
- **Events** represent inputs to the machine.
- **Effects** are data returned by transitions describing external work to perform. Transitions never execute I/O directly.
- **Context (`Ctx`)** provides read-only inputs to a transition (e.g. configuration, timestamps).
- **Phase** is a coarse, hashable projection of `State` (e.g. the enum discriminant) used for graph analysis, coverage, and trace formatting.

## `Outcome<S, Fx = ()>`

```rust
pub enum Outcome<S, Fx = ()> {
    To { state: S, effects: Vec<Fx> },
    Stay { effects: Vec<Fx> },
    Reject { reason: Cow<'static, str> },
}
```

- `Outcome::to(state)` — move to a new state.
- `Outcome::stay()` — remain in the current state (e.g. idempotent duplicate event).
- `Outcome::reject(reason)` — refuse the event; state is unchanged and no effects are emitted.
- `.emit(effect)` / `.emit_all(effects)` — attach effects to `To` or `Stay` outcomes.

## `Machine`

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

## Out of Scope (v0.1)

Rules/constraints, verification engines, effect runners, and language frontends live in separate crates built on top of `spectre-core`.
