# Spectre for Python

Check a Python state machine with Spectre’s Rust verifier in the same process.

```sh
python -m pip install spectre-fsm
```

## Quickstart

A job can retry twice. Finishing the job must stop further retries.

```python
import spectre_py


def transition(job, event):
    if event == "finish":
        return {**job, "done": True}, []
    if not job["done"] and job["retries"] < 2:
        return {**job, "retries": job["retries"] + 1}, []
    return job, []


model = spectre_py.Model(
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

[Repository](https://github.com/GhostAILabs/spectre) · [Writing proofs](https://github.com/GhostAILabs/spectre/blob/main/docs/guide.md)
