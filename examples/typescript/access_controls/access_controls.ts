/**
 * Step-up auth & access-control state machine (TypeScript).
 *
 * Models expiring step-up grants and failure lockout, proving secret-reveal
 * authorization, TTL/failure bounds, terminal lockout, and read-only isolation.
 */

import assert from "node:assert/strict";
import { assertVerified, defineMachine, type Driver, type PhaseTransitions } from "../../../bindings/typescript";

const MAX_TTL = 2;
const MAX_FAILURES = 2;

type SessionPhase = "SignedOut" | "ReadOnly" | "StepUpPending" | "Elevated" | "Locked";
type SessionEvent =
  | "LoginReadOnly"
  | "LoginOwner"
  | "Read"
  | "RequestStepUp"
  | "StepUpOk"
  | "StepUpFail"
  | "RevealSecret"
  | "Tick"
  | "DropPrivilege"
  | "Revoke";
type SessionEffect = "ReadAllowed" | "SecretRevealed";

type SessionState =
  | { phase: "SignedOut" }
  | { phase: "ReadOnly"; canStepUp: boolean }
  | { phase: "StepUpPending"; failures: number }
  | { phase: "Elevated"; ttl: number }
  | { phase: "Locked" };

const ALL_PHASES: readonly SessionPhase[] = [
  "SignedOut",
  "ReadOnly",
  "StepUpPending",
  "Elevated",
  "Locked",
];
const EVENTS: readonly SessionEvent[] = [
  "LoginReadOnly",
  "LoginOwner",
  "Read",
  "RequestStepUp",
  "StepUpOk",
  "StepUpFail",
  "RevealSecret",
  "Tick",
  "DropPrivilege",
  "Revoke",
];

const signedOut = (): SessionState => ({ phase: "SignedOut" });
const readOnly = (canStepUp: boolean): SessionState => ({ phase: "ReadOnly", canStepUp });
const stepUpPending = (failures: number): SessionState => ({ phase: "StepUpPending", failures });
const elevated = (ttl: number): SessionState => ({ phase: "Elevated", ttl });
const locked = (): SessionState => ({ phase: "Locked" });

const TRANSITIONS: PhaseTransitions<SessionState, SessionEvent, SessionEffect, SessionPhase> = {
  SignedOut(s, ev) {
    if (ev === "LoginReadOnly") return [readOnly(false), []];
    if (ev === "LoginOwner") return [readOnly(true), []];
    if (ev === "Revoke") return [locked(), []];
    return [s, []];
  },
  ReadOnly(s, ev) {
    if (s.phase !== "ReadOnly") return [s, []];
    if (ev === "Read") return [s, ["ReadAllowed"]];
    if (ev === "RequestStepUp" && s.canStepUp) return [stepUpPending(0), []];
    if (ev === "Revoke") return [locked(), []];
    return [s, []];
  },
  StepUpPending(s, ev) {
    if (s.phase !== "StepUpPending") return [s, []];
    if (ev === "StepUpOk") return [elevated(MAX_TTL), []];
    if (ev === "StepUpFail") {
      const nextFailures = s.failures + 1;
      return [nextFailures >= MAX_FAILURES ? locked() : stepUpPending(nextFailures), []];
    }
    if (ev === "DropPrivilege") return [readOnly(true), []];
    if (ev === "Revoke") return [locked(), []];
    return [s, []];
  },
  Elevated(s, ev) {
    if (s.phase !== "Elevated") return [s, []];
    if (ev === "Read") return [s, ["ReadAllowed"]];
    if (ev === "RevealSecret" && s.ttl > 0) return [s, ["SecretRevealed"]];
    if (ev === "Tick") return [s.ttl <= 1 ? readOnly(true) : elevated(s.ttl - 1), []];
    if (ev === "DropPrivilege") return [readOnly(true), []];
    if (ev === "Revoke") return [locked(), []];
    return [s, []];
  },
};

const baseInvariants = {
  "step-up TTL never exceeds MAX_TTL": (s: SessionState) =>
    s.phase !== "Elevated" || (s.ttl > 0 && s.ttl <= MAX_TTL) || "Elevated TTL out of bounds (1..=MAX_TTL)",
  "step-up failures stay below MAX_FAILURES before lockout": (s: SessionState) =>
    s.phase !== "StepUpPending" ||
    s.failures < MAX_FAILURES ||
    "StepUpPending failures reached or exceeded MAX_FAILURES",
};

const basePost = {
  "sensitive actions require an active, non-expired step-up grant": (
    old: SessionState,
    _e: SessionEvent,
    _n: SessionState,
    fx: SessionEffect[],
  ) =>
    !fx.includes("SecretRevealed") ||
    (old.phase === "Elevated" && old.ttl > 0) ||
    "SecretRevealed emitted without an active Elevated grant",
  "locked sessions never emit actions": (
    old: SessionState,
    _e: SessionEvent,
    next: SessionState,
    fx: SessionEffect[],
  ) =>
    old.phase !== "Locked" ||
    (JSON.stringify(next) === JSON.stringify(old) && fx.length === 0) ||
    "locked session mutated or emitted actions",
};

const model = defineMachine<SessionState, SessionEvent, SessionEffect, SessionPhase>({
  transitions: TRANSITIONS,
  events: () => [...EVENTS],
  phase: (s) => s.phase,
  isTerminal: (s) => s.phase === "Locked",
  invariants: baseInvariants,
  post: basePost,
  canAlwaysReachTerminal: true,
  requirePhases: ALL_PHASES,
});

const readOnlyModel = defineMachine<SessionState, SessionEvent, SessionEffect, SessionPhase>({
  transitions: TRANSITIONS,
  events: () => [...EVENTS],
  phase: (s) => s.phase,
  isTerminal: (s) => s.phase === "Locked",
  invariants: baseInvariants,
  post: {
    ...basePost,
    "read-only sessions never escalate to Elevated or reveal secrets": (_o, _e, next, fx) =>
      (next.phase !== "StepUpPending" && next.phase !== "Elevated" && !fx.includes("SecretRevealed")) ||
      "read-only session escalated or revealed a secret",
  },
  canAlwaysReachTerminal: true,
});

const report = assertVerified(model.verify(signedOut(), { maxStates: 1_000, fuzz: false }), {
  exhaustive: true,
});
assert.equal(report.phasesReached, ALL_PHASES.length);
assert.equal(report.hasLints, false);
console.log(`PASS [Access Controls]: ${report.formatCompact()}`);

const roReport = assertVerified(readOnlyModel.verify(readOnly(false), { maxStates: 1_000, fuzz: false }), {
  exhaustive: true,
});
assert.equal(roReport.hasLints, false);
console.log(`PASS [Read-Only Isolation]: ${roReport.formatCompact()}`);

const script: SessionEvent[] = [
  "LoginOwner",
  "Read",
  "RequestStepUp",
  "StepUpOk",
  "RevealSecret",
  "Tick",
  "Tick",
  "RevealSecret",
  "RequestStepUp",
  "StepUpFail",
  "StepUpFail",
  "Read",
];
const effects: SessionEffect[] = [];
const driver: Driver<SessionState, SessionEvent, SessionEffect> = {
  nextEvent: () => script.shift() ?? null,
  handle(fx) {
    effects.push(fx);
  },
};

const finalState = await model.actor(signedOut(), driver);
assert.equal(finalState.phase, "Locked");
assert.deepEqual(effects, ["ReadAllowed", "SecretRevealed"]);
console.log(`Actor finished: ${finalState.phase} (effects=${JSON.stringify(effects)})`);
