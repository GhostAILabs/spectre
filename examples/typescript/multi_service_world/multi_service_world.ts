/**
 * Multi-service distributed world state machine (TypeScript).
 *
 * Models Service A and Service B contending on a shared store protected by a
 * lease manager issuing monotonic fencing tokens under process pauses (GC /
 * network partitions), crashes, delayed in-flight writes, and duplicate deliveries.
 *
 * Part 1 (Buggy — no fencing token check):
 * - Exhaustive BFS finds the exact 5-step split-brain / stale-overwrite counterexample:
 *   AcquireLease(A) -> Pause(A) -> AcquireLease(B) -> Write(B) -> Write(A).
 *
 * Part 2 (Fixed — monotonic fencing token + convergence):
 * - Proves Safety: store.lastToken is strictly monotonic; no stale write overwrites
 *   a higher-token commit; rejected stale writes never mutate the store.
 * - Proves Convergence Reachability (canAlwaysReach): from every reachable state — despite
 *   arbitrary pauses, crashes, lease expirations, delayed/duplicate deliveries, and retries —
 *   there is always a finite recovery path where both services' views converge to the same
 *   consistent committed store state (no deadlock or irrecoverable split-brain).
 */

import assert from "node:assert/strict";
import { Machine, type Driver, type TransitionResult } from "../../../bindings/typescript";

type ServiceId = "A" | "B";
type WorldPhase = "Idle" | "Leased" | "SplitBrainRisk" | "Committed" | "Converged";
type EventKind =
  | "AcquireLease"
  | "Pause"
  | "Write"
  | "DelayWrite"
  | "DeliverDelayed"
  | "DeliverDuplicate"
  | "ReleaseLease"
  | "Crash"
  | "SyncView";
type WorldEvent = `${EventKind}(${ServiceId})`;

type WorldEffect =
  | { kind: "Committed"; svc: ServiceId; token: number }
  | { kind: "RejectedStale"; svc: ServiceId; token: number };

interface ServiceState {
  heldToken: number;
  paused: boolean;
  seenVersion: number;
  seenValue: number;
}

interface SharedStore {
  version: number;
  lastWriter: ServiceId | null;
  lastToken: number;
  committedValue: number;
}

interface WorldState {
  svcA: ServiceState;
  svcB: ServiceState;
  leaseHolder: ServiceId | null;
  issuedTokens: number;
  store: SharedStore;
  inflightA: number | null;
  inflightB: number | null;
}

const MAX_TOKEN = 2;
const ALL_PHASES: readonly WorldPhase[] = [
  "Idle",
  "Leased",
  "SplitBrainRisk",
  "Committed",
  "Converged",
];
const EVENTS: readonly WorldEvent[] = [
  "AcquireLease(A)",
  "AcquireLease(B)",
  "Pause(A)",
  "Pause(B)",
  "Write(A)",
  "Write(B)",
  "DelayWrite(A)",
  "DelayWrite(B)",
  "DeliverDelayed(A)",
  "DeliverDelayed(B)",
  "DeliverDuplicate(A)",
  "DeliverDuplicate(B)",
  "ReleaseLease(A)",
  "ReleaseLease(B)",
  "Crash(A)",
  "Crash(B)",
  "SyncView(A)",
  "SyncView(B)",
];

const makeService = (): ServiceState => ({
  heldToken: 0,
  paused: false,
  seenVersion: 0,
  seenValue: 0,
});

const makeWorld = (): WorldState => ({
  svcA: makeService(),
  svcB: makeService(),
  leaseHolder: null,
  issuedTokens: 0,
  store: {
    version: 0,
    lastWriter: null,
    lastToken: 0,
    committedValue: 0,
  },
  inflightA: null,
  inflightB: null,
});

const cloneWorld = (s: WorldState): WorldState => ({
  svcA: { ...s.svcA },
  svcB: { ...s.svcB },
  leaseHolder: s.leaseHolder,
  issuedTokens: s.issuedTokens,
  store: { ...s.store },
  inflightA: s.inflightA,
  inflightB: s.inflightB,
});

const getService = (s: WorldState, svc: ServiceId): ServiceState =>
  svc === "A" ? s.svcA : s.svcB;

const getInflight = (s: WorldState, svc: ServiceId): number | null =>
  svc === "A" ? s.inflightA : s.inflightB;

const setInflight = (s: WorldState, svc: ServiceId, token: number | null): void => {
  if (svc === "A") s.inflightA = token;
  else s.inflightB = token;
};

const writeValue = (svc: ServiceId): number => (svc === "A" ? 1 : 2);

const isConverged = (s: WorldState): boolean =>
  s.inflightA === null &&
  s.inflightB === null &&
  !s.svcA.paused &&
  !s.svcB.paused &&
  s.svcA.seenVersion === s.store.version &&
  s.svcA.seenValue === s.store.committedValue &&
  s.svcB.seenVersion === s.store.version &&
  s.svcB.seenValue === s.store.committedValue;

const phaseOf = (s: WorldState): WorldPhase => {
  const hasInflight = s.inflightA !== null || s.inflightB !== null;
  const hasPaused = s.svcA.paused || s.svcB.paused;
  const staleHolder =
    s.leaseHolder === "A"
      ? s.svcB.heldToken > 0
      : s.leaseHolder === "B"
        ? s.svcA.heldToken > 0
        : s.svcA.heldToken > 0 || s.svcB.heldToken > 0;

  if (hasInflight || hasPaused || staleHolder) return "SplitBrainRisk";
  if (s.leaseHolder !== null) return "Leased";
  if (s.store.version === 0) return "Idle";
  if (isConverged(s)) return "Converged";
  return "Committed";
};

const storesEqual = (a: SharedStore, b: SharedStore): boolean =>
  a.version === b.version &&
  a.lastWriter === b.lastWriter &&
  a.lastToken === b.lastToken &&
  a.committedValue === b.committedValue;

const applyStoreWrite = (
  next: WorldState,
  svc: ServiceId,
  token: number,
  enforceFencing: boolean,
): WorldEffect[] => {
  const st = getService(next, svc);
  if (enforceFencing) {
    if (token > next.store.lastToken) {
      next.store.version += 1;
      next.store.lastToken = token;
      next.store.lastWriter = svc;
      next.store.committedValue = writeValue(svc);
      if (!st.paused && st.heldToken === token) {
        st.heldToken = 0;
        if (next.leaseHolder === svc) next.leaseHolder = null;
      }
      return [{ kind: "Committed", svc, token }];
    }
    if (!st.paused && st.heldToken === token) {
      st.heldToken = 0;
      if (next.leaseHolder === svc) next.leaseHolder = null;
    }
    return [{ kind: "RejectedStale", svc, token }];
  }

  // Buggy store: deduplicates identical retries, but omits the monotonic fencing-token
  // check (`token > store.lastToken`), allowing a stale writer to overwrite a newer commit.
  if (next.store.lastToken === token && next.store.lastWriter === svc) {
    if (!st.paused && st.heldToken === token) {
      st.heldToken = 0;
      if (next.leaseHolder === svc) next.leaseHolder = null;
    }
    return [{ kind: "RejectedStale", svc, token }];
  }

  next.store.version += 1;
  next.store.lastToken = token;
  next.store.lastWriter = svc;
  next.store.committedValue = writeValue(svc);
  if (!st.paused && st.heldToken === token) {
    st.heldToken = 0;
    if (next.leaseHolder === svc) next.leaseHolder = null;
  }
  return [{ kind: "Committed", svc, token }];
};

const transition = (
  state: WorldState,
  ev: WorldEvent,
  enforceFencing: boolean,
): TransitionResult<WorldState, WorldEffect> => {
  const open = ev.indexOf("(");
  const kind = ev.slice(0, open) as EventKind;
  const svc = ev.slice(open + 1, -1) as ServiceId;
  const cur = getService(state, svc);

  if (kind === "AcquireLease") {
    if (state.leaseHolder === null && !cur.paused && state.issuedTokens < MAX_TOKEN) {
      const next = cloneWorld(state);
      next.issuedTokens += 1;
      const token = next.issuedTokens;
      next.leaseHolder = svc;
      getService(next, svc).heldToken = token;
      return [next, []];
    }
    return null;
  }

  if (kind === "Pause") {
    if (cur.heldToken > 0 && !cur.paused) {
      const next = cloneWorld(state);
      getService(next, svc).paused = true;
      if (next.leaseHolder === svc) next.leaseHolder = null;
      return [next, []];
    }
    return null;
  }

  if (kind === "Write") {
    if (cur.heldToken > 0) {
      const next = cloneWorld(state);
      getService(next, svc).paused = false;
      const fx = applyStoreWrite(next, svc, cur.heldToken, enforceFencing);
      return [next, fx];
    }
    return null;
  }

  if (kind === "DelayWrite") {
    if (cur.heldToken > 0 && !cur.paused && getInflight(state, svc) === null) {
      const next = cloneWorld(state);
      setInflight(next, svc, cur.heldToken);
      return [next, []];
    }
    return null;
  }

  if (kind === "DeliverDelayed") {
    const token = getInflight(state, svc);
    if (token !== null) {
      const next = cloneWorld(state);
      setInflight(next, svc, null);
      const fx = applyStoreWrite(next, svc, token, enforceFencing);
      return [next, fx];
    }
    return null;
  }

  if (kind === "DeliverDuplicate") {
    const token = getInflight(state, svc);
    if (token !== null) {
      const next = cloneWorld(state);
      const fx = applyStoreWrite(next, svc, token, enforceFencing);
      return [next, fx];
    }
    return null;
  }

  if (kind === "ReleaseLease") {
    if (state.leaseHolder === svc && !cur.paused) {
      const next = cloneWorld(state);
      next.leaseHolder = null;
      getService(next, svc).heldToken = 0;
      return [next, []];
    }
    return null;
  }

  if (kind === "Crash") {
    if (cur.heldToken > 0 || cur.paused || cur.seenVersion !== 0 || cur.seenValue !== 0) {
      const next = cloneWorld(state);
      if (svc === "A") next.svcA = makeService();
      else next.svcB = makeService();
      if (next.leaseHolder === svc) next.leaseHolder = null;
      return [next, []];
    }
    return null;
  }

  if (kind === "SyncView") {
    if (
      !cur.paused &&
      (cur.seenVersion !== state.store.version || cur.seenValue !== state.store.committedValue)
    ) {
      const next = cloneWorld(state);
      const st = getService(next, svc);
      st.seenVersion = state.store.version;
      st.seenValue = state.store.committedValue;
      return [next, []];
    }
    return null;
  }

  return null;
};

const makeModel = (enforceFencing: boolean) =>
  new Machine<WorldState, WorldEvent, WorldEffect, undefined, WorldPhase>({
    init: makeWorld(),
    transition: (s, ev) => transition(s, ev, enforceFencing),
    events: () => [...EVENTS],
    phase: phaseOf,
    phases: ALL_PHASES,
  })
    .invariant(
      "store token never exceeds issued tokens",
      (s) => s.store.lastToken <= s.issuedTokens,
    )
    .invariant("active lease holder is awake and holds a valid token", (s) => {
      if (s.leaseHolder === null) return true;
      const st = getService(s, s.leaseHolder);
      return st.heldToken > 0 && !st.paused;
    })
    .post(
      "store fencing token is strictly monotonic",
      (prev, _ev, next) => next.store.lastToken >= prev.store.lastToken,
    )
    .post("no stale write overwrites a newer commit", (prev, _ev, next) =>
      next.store.version !== prev.store.version
        ? next.store.lastToken > prev.store.lastToken &&
          next.store.version === prev.store.version + 1
        : next.store.lastToken === prev.store.lastToken &&
          next.store.committedValue === prev.store.committedValue,
    )
    .effectRequires(
      "Committed only on strictly newer fencing token",
      (fx) => fx.kind === "Committed",
      (prev, _ev, next) => next.store.lastToken > prev.store.lastToken,
    )
    .effectRequires(
      "RejectedStale never mutates committed store",
      (fx) => fx.kind === "RejectedStale",
      (prev, _ev, next) => storesEqual(next.store, prev.store),
    )
    .canAlwaysReach("services can always converge to a consistent committed state", isConverged)
    .requirePhases(ALL_PHASES);

const buggyModel = makeModel(false);
const fencedModel = makeModel(true);

const buggyReport = buggyModel.verify(50_000);
assert.equal(buggyReport.ok, false);
const violation = buggyReport.violation;
if (!violation) {
  throw new Error("expected buggy store without fencing check to produce a violation");
}
assert.equal(violation.rule, "store fencing token is strictly monotonic");
assert.deepEqual(violation.trace, [
  "AcquireLease(A)",
  "Pause(A)",
  "AcquireLease(B)",
  "Write(B)",
  "Write(A)",
]);
console.log(`EXPECTED FAIL [Buggy Store — No Fencing]: ${buggyReport.formatCompact()}`);

const report = fencedModel.verify(50_000).assertOk();
assert.equal(report.exhaustive, true);
assert.equal(report.phasesReached, ALL_PHASES.length);
console.log(`PASS [Fenced Multi-Service World]: ${report.formatCompact()}`);

const script: WorldEvent[] = [
  "AcquireLease(A)",
  "Pause(A)",
  "AcquireLease(B)",
  "Write(B)",
  "Write(A)",
  "SyncView(A)",
  "SyncView(B)",
];
const effects: WorldEffect[] = [];
const driver: Driver<WorldState, WorldEvent, WorldEffect> = {
  nextEvent: () => script.shift() ?? null,
  handle(fx) {
    effects.push(fx);
  },
};

const finalState = await fencedModel.actor(driver);
assert.equal(phaseOf(finalState), "Converged");
assert.deepEqual(finalState.store, {
  version: 1,
  lastWriter: "B",
  lastToken: 2,
  committedValue: 2,
});
assert.deepEqual(effects, [
  { kind: "Committed", svc: "B", token: 2 },
  { kind: "RejectedStale", svc: "A", token: 1 },
]);
console.log(`Actor finished: ${phaseOf(finalState)} (effects=${JSON.stringify(effects)})`);
