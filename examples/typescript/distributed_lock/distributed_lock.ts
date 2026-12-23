/**
 * Distributed lock / lease state machine with monotonic fencing tokens
 * (TypeScript mirror of examples/rust/distributed_lock/distributed_lock.rs).
 *
 * Models lock acquisition, renewal, lease expiry, and fenced writes across workers,
 * proves mutual exclusion, strictly monotonic fencing tokens, and no stale writes,
 * and checks multi-resource lock acquisition ordering with `checkLockOrder`.
 */

import assert from "node:assert/strict";
import {
  assertVerified,
  checkLockOrder,
  defineMachine,
  type InvariantFn,
  type PhaseTransitions,
  type PostConditionFn,
} from "../../../bindings/typescript";

type LockPhase = "Unlocked" | "Held";

interface LockState {
  status: LockPhase;
  owner: number | null;
  token: number;
  expiresAt: number;
  now: number;
  lastToken: number;
  leaseTtl: number;
}

type LockEvent =
  | { type: "Acquire"; owner: number }
  | { type: "Renew"; owner: number; token: number }
  | { type: "Release"; owner: number; token: number }
  | { type: "Tick" }
  | { type: "Write"; owner: number; token: number };

type LockEffect = { type: "ApplyWrite"; owner: number; token: number };

const makeLockState = (leaseTtl = 2): LockState => ({
  status: "Unlocked",
  owner: null,
  token: 0,
  expiresAt: 0,
  now: 0,
  lastToken: 0,
  leaseTtl,
});

function activeOwner(state: LockState): [number, number] | null {
  if (state.status === "Held" && state.owner !== null && state.now < state.expiresAt) {
    return [state.owner, state.token];
  }
  return null;
}

function sameOwner(a: [number, number] | null, b: [number, number] | null): boolean {
  if (a === null || b === null) return a === b;
  return a[0] === b[0] && a[1] === b[1];
}

function grantLease(state: LockState, owner: number): LockState {
  const lastToken = state.lastToken + 1;
  return {
    ...state,
    lastToken,
    status: "Held",
    owner,
    token: lastToken,
    expiresAt: state.now + state.leaseTtl,
  };
}

function onUnlocked(
  state: LockState,
  event: LockEvent
): [LockState, LockEffect[]] {
  if (event.type === "Tick") {
    return [{ ...state, now: state.now + 1 }, []];
  }
  if (event.type === "Acquire" && state.leaseTtl > 0) {
    return [grantLease(state, event.owner), []];
  }
  return [state, []];
}

function onHeld(
  state: LockState,
  event: LockEvent
): [LockState, LockEffect[]] {
  if (event.type === "Tick") {
    return [{ ...state, now: state.now + 1 }, []];
  }
  if (event.type === "Acquire" && state.leaseTtl > 0 && activeOwner(state) === null) {
    return [grantLease(state, event.owner), []];
  }
  if (event.type === "Renew" && sameOwner(activeOwner(state), [event.owner, event.token])) {
    return [{ ...state, expiresAt: state.now + state.leaseTtl }, []];
  }
  if (
    event.type === "Release" &&
    state.owner === event.owner &&
    state.token === event.token
  ) {
    return [
      { ...state, status: "Unlocked", owner: null, token: 0, expiresAt: 0 },
      [],
    ];
  }
  if (event.type === "Write" && sameOwner(activeOwner(state), [event.owner, event.token])) {
    return [state, [{ type: "ApplyWrite", owner: event.owner, token: event.token }]];
  }
  return [state, []];
}

const TRANSITIONS: PhaseTransitions<LockState, LockEvent, LockEffect, LockPhase> = {
  Unlocked: onUnlocked,
  Held: onHeld,
};

const INVARIANTS: Record<string, InvariantFn<LockState>> = {
  held_token_valid: (s) =>
    s.status !== "Held" ||
    (s.token > 0 && s.token === s.lastToken) ||
    "held lease token must be positive and equal to lastToken",
};

const POST_CONDITIONS: Record<string, PostConditionFn<LockState, LockEvent, LockEffect>> = {
  single_owner_mutual_exclusion: (old, ev, next) => {
    if (
      old.status === "Held" &&
      old.owner !== null &&
      old.now < old.expiresAt &&
      next.now < old.expiresAt &&
      !(ev.type === "Release" && ev.owner === old.owner && ev.token === old.token)
    ) {
      if (!sameOwner(activeOwner(next), [old.owner, old.token])) {
        return "active unexpired lease was stolen or cleared";
      }
    }
    return true;
  },
  fencing_token_strictly_monotonic: (old, _ev, next) => {
    if (next.lastToken < old.lastToken) {
      return "fencing token decreased";
    }
    const oldActive = activeOwner(old);
    const nextActive = activeOwner(next);
    if (
      nextActive !== null &&
      !sameOwner(nextActive, oldActive) &&
      next.lastToken <= old.lastToken
    ) {
      return "new lease grant did not strictly increment fencing token";
    }
    return true;
  },
  no_stale_write_effect: (old, _ev, _next, fx) => {
    const oldActive = activeOwner(old);
    for (const effect of fx) {
      if (
        !sameOwner(oldActive, [effect.owner, effect.token]) ||
        effect.token !== old.lastToken
      ) {
        return "ApplyWrite emitted for stale, expired, or non-owner worker";
      }
    }
    return true;
  },
  clock_monotonic: (old, _ev, next) =>
    next.now >= old.now || "logical clock moved backwards",
};

function eventsFor(
  state: LockState,
  workers: number[],
  tick: boolean,
  grant: boolean
): LockEvent[] {
  const evs: LockEvent[] = tick ? [{ type: "Tick" }] : [];
  const stale = Math.max(0, state.lastToken - 1);
  const tokens = [stale, state.lastToken];
  for (const owner of workers) {
    if (grant || activeOwner(state) !== null) {
      evs.push({ type: "Acquire", owner });
    }
    for (const token of tokens) {
      evs.push({ type: "Renew", owner, token });
      evs.push({ type: "Release", owner, token });
      evs.push({ type: "Write", owner, token });
    }
  }
  return evs;
}

const bfsEvents = (s: LockState): LockEvent[] =>
  eventsFor(s, [1, 2], s.now < 6, s.lastToken < 3);

const fuzzEvents = (s: LockState): LockEvent[] =>
  eventsFor(s, [1, 2, 3], true, true);

type Resource = "Lease" | "Storage";
interface LockOrderState {
  w1: Resource[];
  w2: Resource[];
}
type LockOrderEvent = { worker: "w1" | "w2"; action: Resource | "release" };

function runLockOrderCheck(reverseWorker2: boolean) {
  const canAcquire = (
    worker: "w1" | "w2",
    resource: Resource,
    heldLocks: Resource[]
  ): boolean => {
    if (heldLocks.includes(resource)) return false;
    if (worker === "w2" && reverseWorker2) {
      return (
        (resource === "Storage" && heldLocks.length === 0) ||
        (resource === "Lease" && heldLocks.length === 1 && heldLocks[0] === "Storage")
      );
    }
    return (
      (resource === "Lease" && heldLocks.length === 0) ||
      (resource === "Storage" && heldLocks.length === 1 && heldLocks[0] === "Lease")
    );
  };

  return checkLockOrder<LockOrderState, LockOrderEvent, never, Resource>({
    init: { w1: [], w2: [] },
    events: () => [
      { worker: "w1", action: "Lease" },
      { worker: "w1", action: "Storage" },
      { worker: "w2", action: "Lease" },
      { worker: "w2", action: "Storage" },
      { worker: "w1", action: "release" },
      { worker: "w2", action: "release" },
    ],
    phase: (s) => `${s.w1.length}:${s.w2.length}`,
    transition: (s, ev) => {
      const next: LockOrderState = { w1: [...s.w1], w2: [...s.w2] };
      if (ev.action === "release") {
        next[ev.worker] = [];
      } else if (canAcquire(ev.worker, ev.action, s[ev.worker])) {
        next[ev.worker].push(ev.action);
      }
      return [next, []];
    },
    held: (s, ev) => (ev.action === "release" ? [] : [...s[ev.worker]]),
    requested: (s, ev) =>
      ev.action !== "release" && canAcquire(ev.worker, ev.action, s[ev.worker])
        ? [ev.action]
        : [],
    maxStates: 1_000,
  });
}

console.log("=== Distributed Lock / Fencing Tokens (TypeScript) ===");

// 1. Exhaustive BFS verification using defineMachine
const bfsModel = defineMachine<LockState, LockEvent, LockEffect, LockPhase>({
  transitions: TRANSITIONS,
  events: bfsEvents,
  phase: (s) => s.status,
  invariants: INVARIANTS,
  post: POST_CONDITIONS,
});
const bfs = assertVerified(
  bfsModel.verify(makeLockState(2), { maxStates: 20_000, fuzz: false }),
  { exhaustive: true }
);
assert.equal(bfs.phasesReached, 2);
console.log(
  `PASS [Exhaustive BFS]: ${bfs.statesExplored} states, ${bfs.transitionsExplored} transitions, ${bfs.phasesReached} phases, exhaustive=${bfs.exhaustive}`
);

// 2. Hybrid BFS + coverage-guided fuzzing
const fuzzModel = defineMachine<LockState, LockEvent, LockEffect, LockPhase>({
  transitions: TRANSITIONS,
  events: fuzzEvents,
  phase: (s) => s.status,
  invariants: INVARIANTS,
  post: POST_CONDITIONS,
});
const hybrid = assertVerified(
  fuzzModel.verify(makeLockState(3), {
    maxStates: 256,
    fuzz: { iterations: 500, maxSteps: 24, rngSeed: 0x5eed2002 },
  })
);
assert.equal(hybrid.exhaustive, false);
assert.equal(hybrid.phasesReached, 2);
console.log(
  `PASS [Hybrid BFS+Fuzz]: ${hybrid.statesExplored} states, ${hybrid.transitionsExplored} transitions, ${hybrid.phasesReached} phases, exhaustive=${hybrid.exhaustive}`
);

// 3. Negative proof: deliberately broken post-condition is caught and shrunk to 2 steps
const brokenModel = defineMachine<LockState, LockEvent, LockEffect, LockPhase>({
  transitions: TRANSITIONS,
  events: fuzzEvents,
  phase: (s) => s.status,
  invariants: INVARIANTS,
  post: {
    ...POST_CONDITIONS,
    forbid_writes_bug: (_old, _ev, _next, fx) =>
      !fx.some((e) => e.type === "ApplyWrite") || "ApplyWrite unexpectedly emitted",
  },
});
const neg = brokenModel.verify(makeLockState(2), {
  maxStates: 32,
  fuzz: { iterations: 2_000, maxSteps: 24, rngSeed: 42 },
});
assert.equal(neg.ok, false);
assert.ok(neg.violation, "broken post-condition must be caught");
assert.equal(neg.violation.kind, "PostCondition");
assert.equal(neg.violation.rule, "forbid_writes_bug");
assert.equal(neg.violation.trace.length, 2);
console.log(
  `PASS [Negative Proof]: caught ${neg.violation.kind} \`${neg.violation.rule}\` and shrunk trace to ${neg.violation.trace.length} steps: ${JSON.stringify(neg.violation.trace)}`
);

// 4. Lock acquisition ordering: acyclic passes, reversed order catches deadlock cycle
const acyclic = runLockOrderCheck(false);
assert.equal(acyclic.ok, true);
const cyclic = runLockOrderCheck(true);
assert.equal(cyclic.ok, false);
if (!cyclic.ok) {
  assert.deepEqual(cyclic.cycle, ["Lease", "Storage", "Lease"]);
  console.log(
    `PASS [Lock Order]: acyclic order verified; reversed order caught cycle ${JSON.stringify(cyclic.cycle)}`
  );
}
