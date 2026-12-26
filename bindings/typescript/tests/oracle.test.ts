/**
 * Independent naive BFS oracle differential test suite (TypeScript / Bun).
 *
 * Implements the exact same deliberately naive standalone BFS oracle and
 * deterministic seeded random small machine generator as
 * `crates/spectre/tests/independent_oracle.rs` and
 * `bindings/python/tests/test_oracle.py`, and asserts exact agreement on
 * `ok`, `violation.kind`, `exhaustive`, and `statesExplored` across 60 seeded
 * small random machines.
 */

import { describe, expect, test } from "bun:test";
import { Machine, type VerifyOptions, type ViolationKind } from "../index";

// ---------------------------------------------------------------------------
// 1. Deliberately Naive Reference BFS Oracle (zero shared engine code)
// ---------------------------------------------------------------------------

interface OracleResult {
  ok: boolean;
  uniqueStates: number;
  exhaustive: boolean;
  violationKind: ViolationKind | null;
}

interface MachineSpec {
  seed: number;
  category: number;
  numStates: number;
  init: number;
  phases: number[];
  terminals: boolean[];
  offeredEvents: number[][];
  transitions: (number | null)[][];
  invForbidden: number | null;
  phaseInv: [number, number] | null;
  preForbidden: [number, number] | null;
  postForbidden: [number, number, number] | null;
  phaseOnEnterForbidden: [number, number] | null;
  reachTarget: boolean[] | null;
  reachTerminal: boolean;
  maxStates: number;
  maxDepth: number | null;
}

function checkInvariants(spec: MachineSpec, state: number): boolean {
  if (spec.invForbidden === state) return false;
  if (
    spec.phaseInv !== null &&
    spec.phases[state] === spec.phaseInv[0] &&
    state === spec.phaseInv[1]
  ) {
    return false;
  }
  return true;
}

function checkPre(spec: MachineSpec, state: number, ev: number): boolean {
  if (
    spec.preForbidden !== null &&
    spec.preForbidden[0] === state &&
    spec.preForbidden[1] === ev
  ) {
    return false;
  }
  return true;
}

function checkPost(
  spec: MachineSpec,
  prev: number,
  ev: number,
  next: number
): boolean {
  if (
    spec.postForbidden !== null &&
    spec.postForbidden[0] === prev &&
    spec.postForbidden[1] === ev &&
    spec.postForbidden[2] === next
  ) {
    return false;
  }
  if (
    spec.phaseOnEnterForbidden !== null &&
    spec.phases[prev] !== spec.phaseOnEnterForbidden[0] &&
    spec.phases[next] === spec.phaseOnEnterForbidden[0] &&
    ev === spec.phaseOnEnterForbidden[1]
  ) {
    return false;
  }
  return true;
}

function naiveBfsOracle(spec: MachineSpec): OracleResult {
  if (!checkInvariants(spec, spec.init)) {
    return {
      ok: false,
      uniqueStates: 0,
      exhaustive: false,
      violationKind: "invariant",
    };
  }
  if (spec.maxStates === 0) {
    return {
      ok: true,
      uniqueStates: 0,
      exhaustive: false,
      violationKind: null,
    };
  }

  const visited = new Set<number>([spec.init]);
  const revEdges = new Map<number, number[]>([[spec.init, []]]);
  const queue: [number, number][] = [[spec.init, 0]];
  let head = 0;
  let exhaustive = true;
  let uniqueStates = 0;

  while (head < queue.length) {
    const [state, depth] = queue[head++]!;
    uniqueStates += 1;
    const events = spec.offeredEvents[state]!;

    if (spec.maxDepth !== null && depth >= spec.maxDepth) {
      if (events.length > 0) exhaustive = false;
      continue;
    }

    for (const ev of events) {
      if (!checkPre(spec, state, ev)) {
        return {
          ok: false,
          uniqueStates,
          exhaustive: false,
          violationKind: "pre",
        };
      }
      const step = spec.transitions[state]![ev]!;
      const nextRef = step === null ? state : step;
      if (!checkPost(spec, state, ev, nextRef)) {
        return {
          ok: false,
          uniqueStates,
          exhaustive: false,
          violationKind: "post",
        };
      }
      if (step === null) continue;
      if (!checkInvariants(spec, step)) {
        return {
          ok: false,
          uniqueStates,
          exhaustive: false,
          violationKind: "invariant",
        };
      }
      if (visited.has(step)) {
        revEdges.get(step)!.push(state);
      } else if (visited.size < spec.maxStates) {
        visited.add(step);
        revEdges.set(step, [state]);
        queue.push([step, depth + 1]);
      } else {
        exhaustive = false;
      }
    }
  }

  if (exhaustive) {
    const masks: boolean[][] = [];
    if (spec.reachTarget !== null) masks.push(spec.reachTarget);
    if (spec.reachTerminal) masks.push(spec.terminals);

    for (const targetMask of masks) {
      const canReach = new Set<number>();
      const rq: number[] = [];
      let rhead = 0;
      for (const s of visited) {
        if (targetMask[s]) {
          canReach.add(s);
          rq.push(s);
        }
      }
      while (rhead < rq.length) {
        const dst = rq[rhead++]!;
        for (const src of revEdges.get(dst) ?? []) {
          if (!canReach.has(src)) {
            canReach.add(src);
            rq.push(src);
          }
        }
      }
      if (canReach.size < visited.size) {
        return {
          ok: false,
          uniqueStates,
          exhaustive: true,
          violationKind: "reachability",
        };
      }
    }
  }

  return {
    ok: true,
    uniqueStates,
    exhaustive,
    violationKind: null,
  };
}

// ---------------------------------------------------------------------------
// 2. Deterministic Seeded Random Small Machine Generator (bit-identical to Rust)
// ---------------------------------------------------------------------------

class Rng {
  private state: number;

  constructor(seed: number) {
    const s = Math.imul((seed + 1) >>> 0, 0x9e3779b1) >>> 0;
    this.state = s === 0 ? 0x6d2b79f5 : s;
  }

  nextU32(): number {
    let x = this.state;
    x = (x ^ (x << 13)) >>> 0;
    x = (x ^ (x >>> 17)) >>> 0;
    x = (x ^ (x << 5)) >>> 0;
    this.state = x;
    return x;
  }

  range(lo: number, hiInclusive: number): number {
    return lo + (this.nextU32() % (hiInclusive - lo + 1));
  }

  chance(num: number, den: number): boolean {
    return this.nextU32() % den < num;
  }
}

function generateMachine(seed: number): MachineSpec {
  const rng = new Rng(seed);
  const category = seed % 10;
  const numStates = rng.range(4, 24);
  const numEvents = rng.range(2, 5);
  const numPhases = rng.range(2, 4);
  const init = 0;

  const phases: number[] = [];
  for (let s = 0; s < numStates; s++) {
    phases.push(rng.range(0, numPhases - 1));
  }

  const terminals: boolean[] = Array(numStates).fill(false);
  if (category === 1 || category === 8) {
    terminals[numStates - 1] = true;
  } else {
    for (let s = 1; s < numStates; s++) {
      terminals[s] = rng.chance(1, 6);
    }
  }

  const reachablePool =
    category === 1 ? numStates : rng.range(Math.min(3, numStates), numStates);

  let trapState = -1;
  if (category === 8) {
    const candidate = reachablePool - 1;
    trapState = candidate === numStates - 1 ? reachablePool - 2 : candidate;
    terminals[trapState] = false;
  }

  const transitions: (number | null)[][] = Array.from({ length: numStates }, () =>
    Array<number | null>(numEvents).fill(null)
  );

  for (let s = 1; s < reachablePool; s++) {
    if (category === 8 && s === numStates - 1) continue;
    let parent = rng.range(0, s - 1);
    if (parent === trapState || terminals[parent]) parent = 0;
    const startEv = rng.range(0, numEvents - 1);
    let ev = startEv;
    for (let offset = 0; offset < numEvents; offset++) {
      const candidate = (startEv + offset) % numEvents;
      if (transitions[parent]![candidate] === null) {
        ev = candidate;
        break;
      }
    }
    transitions[parent]![ev] = s;
  }

  if (category === 1) {
    for (let s = 0; s < numStates - 1; s++) {
      transitions[s]![0] = s + 1;
    }
  }

  for (let s = 0; s < numStates; s++) {
    if (terminals[s]) {
      transitions[s]!.fill(null);
      continue;
    }
    if (s === trapState) {
      transitions[s]!.fill(null);
      if (rng.chance(1, 2)) transitions[s]![0] = trapState;
      continue;
    }
    for (let e = 0; e < numEvents; e++) {
      if (transitions[s]![e] === null && rng.chance(1, 2)) {
        let dst = rng.range(0, reachablePool - 1);
        if (category === 8 && terminals[dst]) dst = trapState;
        transitions[s]![e] = dst;
      }
    }
  }

  const offeredEvents: number[][] = Array.from({ length: numStates }, () => []);
  for (let s = 0; s < numStates; s++) {
    if (terminals[s]) continue;
    if (s === trapState) {
      if (transitions[s]![0] !== null) offeredEvents[s]!.push(0);
      continue;
    }
    for (let e = 0; e < numEvents; e++) {
      if (transitions[s]![e] !== null || rng.chance(1, 3)) {
        offeredEvents[s]!.push(e);
      }
    }
  }

  let invForbidden: number | null = null;
  let phaseInv: [number, number] | null = null;
  let preForbidden: [number, number] | null = null;
  let postForbidden: [number, number, number] | null = null;
  let phaseOnEnterForbidden: [number, number] | null = null;
  let reachTarget: boolean[] | null = null;
  let reachTerminal = false;
  let maxStates = 1000;
  let maxDepth: number | null = null;

  switch (category) {
    case 0:
      invForbidden = numStates;
      phaseInv = [phases[0]!, numStates];
      preForbidden = [numStates, 0];
      postForbidden = [numStates, 0, 0];
      phaseOnEnterForbidden = [phases[0]!, numEvents];
      break;
    case 1:
      reachTarget = [...terminals];
      reachTerminal = true;
      break;
    case 2:
      invForbidden = rng.range(0, reachablePool - 1);
      break;
    case 3: {
      const bad = rng.range(0, reachablePool - 1);
      phaseInv = [phases[bad]!, bad];
      break;
    }
    case 4: {
      let s = rng.range(0, reachablePool - 1);
      if (offeredEvents[s]!.length === 0) {
        s = 0;
        if (offeredEvents[0]!.length === 0) offeredEvents[0]!.push(0);
      }
      const ev = offeredEvents[s]![rng.range(0, offeredEvents[s]!.length - 1)]!;
      preForbidden = [s, ev];
      break;
    }
    case 5: {
      let s = rng.range(0, reachablePool - 1);
      if (offeredEvents[s]!.length === 0) {
        s = 0;
        if (offeredEvents[0]!.length === 0) offeredEvents[0]!.push(0);
      }
      const ev = offeredEvents[s]![rng.range(0, offeredEvents[s]!.length - 1)]!;
      const next = transitions[s]![ev] ?? s;
      postForbidden = [s, ev, next];
      break;
    }
    case 6: {
      let found: [number, number] | null = null;
      outer: for (let s = 0; s < reachablePool; s++) {
        for (const ev of offeredEvents[s]!) {
          const next = transitions[s]![ev]!;
          if (next !== null && phases[s] !== phases[next]) {
            found = [phases[next]!, ev];
            break outer;
          }
        }
      }
      if (found !== null) {
        phaseOnEnterForbidden = found;
      } else {
        phases[0] = 0;
        phases[1] = 1;
        terminals[0] = false;
        transitions[0]![0] = 1;
        if (!offeredEvents[0]!.includes(0)) offeredEvents[0]!.push(0);
        phaseOnEnterForbidden = [1, 0];
      }
      break;
    }
    case 7: {
      const mask = Array<boolean>(numStates).fill(false);
      for (let s = reachablePool; s < numStates; s++) mask[s] = true;
      reachTarget = mask;
      break;
    }
    case 8:
      reachTerminal = true;
      break;
    case 9:
      reachTerminal = true;
      if (Math.floor(seed / 10) % 2 === 0) {
        maxDepth = rng.range(1, 3);
        if (rng.chance(1, 2)) invForbidden = reachablePool - 1;
      } else {
        maxStates = rng.range(1, Math.max(1, reachablePool - 1));
      }
      break;
  }

  return {
    seed,
    category,
    numStates,
    init,
    phases,
    terminals,
    offeredEvents,
    transitions,
    invForbidden,
    phaseInv,
    preForbidden,
    postForbidden,
    phaseOnEnterForbidden,
    reachTarget,
    reachTerminal,
    maxStates,
    maxDepth,
  };
}

// ---------------------------------------------------------------------------
// 3. Differential Check: Naive BFS Oracle vs TypeScript Machine.verify()
// ---------------------------------------------------------------------------

function runSpectre(spec: MachineSpec) {
  let model = new Machine<number, number, never, undefined, number>({
    init: spec.init,
    phase: (s) => spec.phases[s]!,
    terminal: (s) => spec.terminals[s]!,
    events: (s) => spec.offeredEvents[s]!,
    transition: (s, ev) => {
      const next = spec.transitions[s]![ev]!;
      return next === null ? null : [next, []];
    },
  });

  if (spec.invForbidden !== null) {
    const bad = spec.invForbidden;
    model = model.invariant("inv_not_forbidden", (s) => s !== bad);
  }
  if (spec.phaseInv !== null) {
    const [phase, bad] = spec.phaseInv;
    model = model.inPhase(phase, "phase_inv_not_bad", (s) => s !== bad);
  }
  if (spec.preForbidden !== null) {
    const [bs, be] = spec.preForbidden;
    model = model.pre("pre_not_forbidden", (s, ev) => !(s === bs && ev === be));
  }
  if (spec.postForbidden !== null) {
    const [bp, be, bn] = spec.postForbidden;
    model = model.post(
      "post_not_forbidden",
      (prev, ev, next) => !(prev === bp && ev === be && next === bn)
    );
  }
  if (spec.phaseOnEnterForbidden !== null) {
    const [targetPhase, badEv] = spec.phaseOnEnterForbidden;
    model = model.onEnter(
      targetPhase,
      "on_enter_no_bad_event",
      (_prev, ev) => ev !== badEv
    );
  }
  if (spec.reachTarget !== null) {
    const mask = spec.reachTarget;
    model = model.canAlwaysReach("reach_target", (s) => mask[s]!);
  }
  if (spec.reachTerminal) {
    model = model.canAlwaysReachTerminal();
  }

  const opts: VerifyOptions<number> = { maxStates: spec.maxStates };
  if (spec.maxDepth !== null) opts.maxDepth = spec.maxDepth;
  return model.verify(opts);
}

describe("Independent naive BFS oracle (TypeScript)", () => {
  test("matches Spectre Machine.verify across 60 deterministic seeded random machines", () => {
    const NUM_CASES = 60;
    let passExhaustive = 0;
    let passBounded = 0;
    let failInvariant = 0;
    let failPre = 0;
    let failPost = 0;
    let failReachability = 0;

    for (let seed = 0; seed < NUM_CASES; seed++) {
      const spec = generateMachine(seed);
      const expected = naiveBfsOracle(spec);
      const report = runSpectre(spec);

      expect(report.ok, `seed ${seed} (cat ${spec.category}): ok mismatch`).toBe(
        expected.ok
      );

      const actualKind = report.ok ? null : (report.violation?.kind ?? null);
      expect(
        actualKind,
        `seed ${seed} (cat ${spec.category}): violation kind mismatch`
      ).toBe(expected.violationKind);

      if (report.ok) {
        expect(
          report.exhaustive,
          `seed ${seed} (cat ${spec.category}): exhaustive mismatch`
        ).toBe(expected.exhaustive);
        expect(
          report.statesExplored,
          `seed ${seed} (cat ${spec.category}): unique_states mismatch`
        ).toBe(expected.uniqueStates);
        if (expected.exhaustive) passExhaustive++;
        else passBounded++;
      } else {
        if (expected.violationKind === "invariant") failInvariant++;
        else if (expected.violationKind === "pre") failPre++;
        else if (expected.violationKind === "post") failPost++;
        else if (expected.violationKind === "reachability") failReachability++;
      }
    }

    expect(passExhaustive).toBeGreaterThanOrEqual(10);
    expect(passBounded).toBeGreaterThanOrEqual(3);
    expect(failInvariant).toBeGreaterThanOrEqual(10);
    expect(failPre).toBeGreaterThanOrEqual(5);
    expect(failPost).toBeGreaterThanOrEqual(10);
    expect(failReachability).toBeGreaterThanOrEqual(10);
  });
});
