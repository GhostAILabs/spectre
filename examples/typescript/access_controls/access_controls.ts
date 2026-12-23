/**
 * Access controls state machine (TypeScript).
 *
 * Proves that a read-only entrypoint can never escalate to write permissions,
 * and that revoked sessions never mutate or emit actions.
 */

import assert from "node:assert/strict";
import { assertVerified, defineMachine, type Driver, type PhaseTransitions } from "../../../bindings/typescript";

type SessionPhase = "Anonymous" | "ReadOnly" | "ReadWrite" | "Revoked";
type Entrypoint = "none" | "read_only" | "full";
type SessionEvent = "LoginReadOnly" | "LoginFull" | "ElevateWrite" | "Read" | "Write" | "Logout" | "Revoke";
type SessionEffect = "AllowRead" | "AllowWrite";

interface SessionState {
  phase: SessionPhase;
  entrypoint: Entrypoint;
  canWrite: boolean;
}

const ALL_PHASES: readonly SessionPhase[] = ["Anonymous", "ReadOnly", "ReadWrite", "Revoked"];
const EVENTS: readonly SessionEvent[] = [
  "LoginReadOnly", "LoginFull", "ElevateWrite", "Read", "Write", "Logout", "Revoke",
];

const makeSession = (): SessionState => ({ phase: "Anonymous", entrypoint: "none", canWrite: false });
const revoked = (): SessionState => ({ phase: "Revoked", entrypoint: "none", canWrite: false });

const TRANSITIONS: PhaseTransitions<SessionState, SessionEvent, SessionEffect, SessionPhase> = {
  Anonymous(s, ev) {
    if (ev === "LoginReadOnly") return [{ phase: "ReadOnly", entrypoint: "read_only", canWrite: false }, []];
    if (ev === "LoginFull") return [{ phase: "ReadOnly", entrypoint: "full", canWrite: false }, []];
    if (ev === "Revoke") return [revoked(), []];
    return [s, []];
  },
  ReadOnly(s, ev) {
    if (ev === "Read") return [s, ["AllowRead"]];
    if (ev === "ElevateWrite" && s.entrypoint === "full") {
      return [{ ...s, phase: "ReadWrite", canWrite: true }, []];
    }
    if (ev === "Logout") return [makeSession(), []];
    if (ev === "Revoke") return [revoked(), []];
    return [s, []];
  },
  ReadWrite(s, ev) {
    if (ev === "Read") return [s, ["AllowRead"]];
    if (ev === "Write") return [s, ["AllowWrite"]];
    if (ev === "Logout") return [makeSession(), []];
    if (ev === "Revoke") return [revoked(), []];
    return [s, []];
  },
};

const model = defineMachine<SessionState, SessionEvent, SessionEffect, SessionPhase>({
  transitions: TRANSITIONS,
  events: () => [...EVENTS],
  phase: (s) => s.phase,
  isTerminal: (s) => s.phase === "Revoked",
  invariants: {
    "read-only sessions never gain write access": (s) =>
      s.entrypoint !== "read_only" || (s.phase !== "ReadWrite" && !s.canWrite) ||
      "read-only entrypoint escalated to write permissions",
    "write access requires full login": (s) =>
      !s.canWrite || (s.phase === "ReadWrite" && s.entrypoint === "full") ||
      "write permission granted without full entrypoint",
  },
  post: {
    "write actions require an authorized ReadWrite session": (old, _e, _n, fx) =>
      !fx.includes("AllowWrite") || (old.phase === "ReadWrite" && old.entrypoint === "full") ||
      "AllowWrite emitted outside authorized ReadWrite session",
    "revoked sessions never emit actions": (old, _e, next, fx) =>
      old.phase !== "Revoked" || (JSON.stringify(next) === JSON.stringify(old) && fx.length === 0) ||
      "revoked session mutated or emitted actions",
  },
  canAlwaysReachTerminal: true,
  requirePhases: ALL_PHASES,
});

const report = assertVerified(model.verify(makeSession(), { maxStates: 10_000, fuzz: false }), {
  exhaustive: true,
});
assert.equal(report.phasesReached, 4);
assert.equal(report.hasLints, false);
console.log(`PASS [Access Controls]: ${report.formatCompact()}`);

const script: SessionEvent[] = ["LoginReadOnly", "ElevateWrite", "Write", "Read", "Revoke", "Write"];
const effects: SessionEffect[] = [];
const driver: Driver<SessionState, SessionEvent, SessionEffect> = {
  nextEvent: () => script.shift() ?? null,
  handle(fx) {
    effects.push(fx);
  },
};

const finalState = await model.actor(makeSession(), driver);
assert.equal(finalState.phase, "Revoked");
assert.deepEqual(effects, ["AllowRead"]);
console.log(`Actor finished: ${finalState.phase} (effects=${JSON.stringify(effects)})`);
