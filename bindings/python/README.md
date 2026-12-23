# Spectre for Python

Check a Python state machine with Spectre’s Rust verifier in the same process.

```sh
pip install spectre-fsm==0.0.1a1
```

Install `spectre-fsm` (the unrelated `spectre` package on PyPI is a different project).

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


model = (
    spectre.Model(
        {"retries": 0, "done": False},
        transition=transition,
        events=["retry", "finish"],
        phase=lambda job: "done" if job["done"] else "running",
        terminal=lambda job: job["done"],
    )
    .invariant("retry_limit", lambda job: job["retries"] <= 2)
    .post("stay_done", lambda old, event, new, effects: not old["done"] or new == old)
)
report = model.verify(100).assert_ok()
```

`report.assert_ok()` fails if a rule breaks, the search hits `max_states` before covering every reachable state, or any lint warning fires. Change `< 2` to `<= 2` to see the three retries that break the limit.

## Production and lock checks

- `await model.actor(driver)` runs your verified model with a `Driver` object; `spectre.AsyncioDriver` runs your transition on events from an `asyncio.Queue` with `on_tick(interval_seconds, make_event)` for periodic events.
- `model.graph()` extracts a `PhaseGraph` with `.to_mermaid()`, `.to_dot()`, and `.to_latex()`.
- `spectre.check_lock_order` returns a `LockOrderReport` with `ok`, `cycle`, `states_explored` and `is_exhaustive`. Require both `ok` and `is_exhaustive` to rule out cycles in the model.

[Repository](https://github.com/GhostAILabs/spectre) · [Writing proofs](https://github.com/GhostAILabs/spectre/blob/main/docs/guide.md)
