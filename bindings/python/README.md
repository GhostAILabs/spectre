# Spectre for Python

Write a state machine in Python and check its event sequences with the Rust verifier in the same process. For Python 3.9+, install `spectre-fsm` and import `spectre`.

```sh
pip install spectre-fsm==0.0.1a3
```

Prebuilt wheels target Linux (x64 & arm64, glibc & Alpine/musl), macOS (arm64), and Windows (x64). To build from source, install Rust and run `python -m pip install ./bindings/python` from the repository root in a virtual environment.

## Check a retry limit

The example targets [the current checkout](https://github.com/GhostAILabs/spectre/blob/main/docs/getting-started.md#install), which may be ahead of PyPI. A job can retry twice. Once it finishes, another retry must leave it unchanged.

```python
import spectre


def transition(job, event):
    if event == "finish":
        return {**job, "done": True}, []
    if event == "retry" and not job["done"] and job["retries"] < 2:
        return {**job, "retries": job["retries"] + 1}, []
    return None


machine = (
    spectre.Machine(
        {"retries": 0, "done": False},
        transition=transition,
        events=["retry", "finish"],
        phase=lambda job: "done" if job["done"] else "running",
        terminal=lambda job: job["done"],
    )
    .invariant("retry_limit", lambda job: job["retries"] <= 2)
    .post("stay_done", lambda old, event, new, effects: not old["done"] or new == old)
)
report = machine.verify(100).assert_ok()

actor = machine.actor()
assert actor.step("retry").accepted
assert actor.step("retry").accepted
assert not actor.step("retry").accepted
```

`report.assert_ok()` fails if a rule breaks, the search hits `max_states` before covering every reachable state, or any lint warning fires. Change `< 2` to `<= 2` to see the three retries that break the limit.

## State identity

By default, the verifier preserves dictionary insertion order. `{"a": 1, "b": 2}` and `{"b": 2, "a": 1}` can count as different states. If order never affects transitions or rules, build dictionaries in a consistent order or supply a [state key](https://github.com/GhostAILabs/spectre/blob/main/docs/verification.md#state-abstraction).

## Running and inspecting the machine

- `machine.actor()` returns an `Actor`. `step(event)` returns a `StepOutcome` with `accepted`, `state` and `effects`. Like Rust's `Actor`, it only runs transitions; pass `machine.actor(check_rules=True)` to check safety rules on every step. Use `post_accepted` instead of `post` to skip rejected events.
- `await machine.actor(driver)` runs the same machine with a `Driver` that supplies events via `next_event(state)` and performs effects via `handle(effect)`.
- `machine.graph()` extracts a `PhaseGraph` with `.to_mermaid()`, `.to_dot()`, and `.to_latex()`.
- `spectre.check_lock_order` returns a `LockOrderReport` with `ok`, `cycle`, `states_explored` and `is_exhaustive`. Require both `ok` and `is_exhaustive` to rule out cycles in the model.

[Repository](https://github.com/GhostAILabs/spectre) · [Verification](https://github.com/GhostAILabs/spectre/blob/main/docs/verification.md) · [Tutorials](https://github.com/GhostAILabs/spectre/blob/main/docs/tutorials.md) · [Documentation](https://github.com/GhostAILabs/spectre/blob/main/docs/README.md)
