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
    return job, []


model = spectre.Model(
    transition=transition,
    events=["retry", "finish"],
    phase=lambda job: "done" if job["done"] else "running",
    invariants={"retry_limit": lambda job: job["retries"] <= 2},
    post={"stay_done": lambda old, event, new, effects: not old["done"] or new == old},
)
report = model.verify({"retries": 0, "done": False}, max_states=100, fuzz=False)
report.assert_ok(exhaustive=True)
```

The assertion fails if a rule breaks or the search stops before covering every reachable state. Change `< 2` to `<= 2` to see the three retries that break the limit.

## Production and lock checks

- `spectre.AsyncioDriver` runs your transition on events from an `asyncio.Queue`. Use `on_tick(interval_seconds, make_event)` for periodic events.
- `spectre.check_lock_order` returns a `LockOrderReport` with `ok`, `cycle`, `states_explored` and `is_exhaustive`. Require both `ok` and `is_exhaustive` to rule out cycles in the model.

[Repository](https://github.com/GhostAILabs/spectre) · [Writing proofs](https://github.com/GhostAILabs/spectre/blob/main/docs/guide.md)
