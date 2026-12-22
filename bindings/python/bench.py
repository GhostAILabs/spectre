"""Median seconds for one medium_grid search, consumed by scripts/bench.sh."""
from statistics import median
from time import perf_counter

from spectre_py import verify


def transition(state, axis):
    next_state = state.copy()
    next_state[axis] = (next_state[axis] + 1) % 64
    return next_state, []


def sample():
    start = perf_counter()
    report = verify(
        [0, 0],
        transition=transition,
        events=lambda _: [0, 1],
        phase=lambda state: state,
        max_states=4096,
        fuzz=False,
    )
    elapsed = perf_counter() - start
    if not (report.ok and report.exhaustive and report.states_explored == 4096
            and report.transitions_explored == 8192):
        raise RuntimeError(f"unexpected medium_grid result: {report}")
    return elapsed


if __name__ == "__main__":
    sample()  # warm up
    print(median(sample() for _ in range(5)))
