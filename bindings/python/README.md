# Spectre for Python

Spectre runs its Rust verifier in your Python process. Install `spectre-fsm` for Python 3.9+ and import it as `spectre`. The `spectre` package on PyPI is unrelated.

```sh
pip install spectre-fsm==0.0.1a3
```

Prebuilt wheels target Linux (x64 & arm64, glibc & Alpine/musl), macOS (arm64), and Windows (x64). To build from source, install Rust and run `python -m pip install ./bindings/python` from the repository root in a virtual environment.

## Quickstart

A job can retry twice. Finishing the job must stop further retries.

```python
import spectre


def transition(job, event):
    if event == "finish":
        return {**job, "done": True}, []
    if not job["done"] and job["retries"] < 2:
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

By default, the verifier preserves dictionary insertion order. `{"a": 1, "b": 2}` and `{"b": 2, "a": 1}` can count as different states. If order never affects transitions or rules, build dictionaries in a consistent order or supply a [state key](https://github.com/GhostAILabs/spectre/blob/main/docs/guide.md#state-abstraction).

## Running and inspecting the machine

- `machine.actor()` returns an `Actor`. `step(event)` returns a `StepOutcome` with `accepted`, `state` and `effects`. Use `post_accepted` instead of `post` to skip rejected events.
- `await machine.actor(driver)` runs the same machine with a `Driver` that supplies events via `next_event(state)` and performs effects via `handle(effect)`.
- `machine.graph()` extracts a `PhaseGraph` with `.to_mermaid()`, `.to_dot()`, and `.to_latex()`.
- `spectre.util.concurrency.check_lock_order` returns a `LockOrderReport` with `ok`, `cycle`, `states_explored` and `is_exhaustive`. Require both `ok` and `is_exhaustive` to rule out cycles in the model.

[Repository](https://github.com/GhostAILabs/spectre) · [Writing proofs](https://github.com/GhostAILabs/spectre/blob/main/docs/guide.md)
