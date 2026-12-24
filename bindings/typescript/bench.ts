// Median seconds for one medium_grid search, consumed by scripts/bench.sh.
import { Machine } from "./index";

function sample(): number {
  const start = performance.now();
  const report = new Machine<number[], number>({
    init: [0, 0],
    transition(state, axis) {
      const next = [...state];
      next[axis] = (next[axis] + 1) % 64;
      return [next, []];
    },
    events: () => [0, 1],
    phase: (state) => state,
  }).verify({
    maxStates: 4096,
    fuzz: false,
  });
  const elapsed = (performance.now() - start) / 1000;
  if (
    !report.ok ||
    !report.exhaustive ||
    report.statesExplored !== 4096 ||
    report.transitionsExplored !== 8192
  ) {
    throw new Error(`unexpected medium_grid result: ${JSON.stringify(report)}`);
  }
  return elapsed;
}

sample(); // warm up
console.log(Array.from({ length: 5 }, sample).sort((a, b) => a - b)[2]);
