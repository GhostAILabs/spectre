# Spectre Core Spec (v0.1)

`spectre-core` defines the minimal state-machine primitive and proof harness for verifiable programs.

## Model

A machine is a pure, deterministic transition function:

```text
(&State, &Event, &Ctx) -> (State, Vec<Effect>)
```

- **States** hold the current mode and domain data.
- **Events** represent inputs to the machine.
- **Effects** are data returned by transitions describing external work to perform. Transitions never execute I/O directly.
- **Context (`Ctx`)** provides read-only inputs to a transition (e.g. configuration, bounds, timestamps).
- **Phase** is a coarse, hashable projection of `State` (e.g. an enum discriminant) used for graph analysis, coverage, and trace formatting.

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
    ) -> (Self::State, Vec<Self::Effect>);

    fn phase(state: &Self::State) -> Self::Phase;

    fn is_terminal(_state: &Self::State) -> bool {
        false
    }
}
```

## Proofs (`ProofSuite`)

`spectre-core` provides three rule types grouped in a `ProofSuite<M>`:

- **`Invariant<M>`**: `fn(&M::State) -> Result<(), &'static str>` — must hold for every reachable state.
- **`PreCondition<M>`**: `fn(&M::State, &M::Event, &M::Ctx) -> Result<(), &'static str>` — checked before each transition.
- **`PostCondition<M>`**: `fn(&M::State, &M::Event, &M::State, &[M::Effect]) -> Result<(), &'static str>` — checked after each transition.

### Verification

- `ProofSuite::check_step(&self, state, event, ctx)` executes a single transition and verifies pre-conditions, post-conditions, and state invariants on the resulting state.
- `ProofSuite::verify_bfs(&self, init, events, ctx, max_states)` explores reachable states from `init` using bounded breadth-first search. It returns `Ok(ProofReport)` (states explored, transitions checked, whether exploration was exhaustive) or `Err(Violation)` with the failing rule and event trace.
