/**
 * Minimal role-based access-control state machine (TypeScript).
 * Proves viewers never escalate to Editor or write, and revoked sessions stay silent.
 */

import assert from "node:assert/strict";
import { assertVerified, defineMachine, type Driver, type PhaseTransitions } from "../../../bindings/typescript";

type SessionPhase = "SignedOut" | "Viewer" | "Editor" | "Revoked";
type SessionEvent = "LoginViewer" | "LoginEditor" | "Read" | "Write" | "DropToViewer" | "Revoke";
type SessionEffect = "ReadOk" | "WriteOk";

const ALL_PHASES: readonly SessionPhase[] = ["SignedOut", "Viewer", "Editor", "Revoked"];
const EVENTS: readonly SessionEvent[] = [
  "LoginViewer",
  "LoginEditor",
  "Read",
  "Write",
  "DropToViewer",
  "Revoke",
];

const TRANSITIONS: PhaseTransitions<SessionPhase, SessionEvent, SessionEffect, SessionPhase> = {
  SignedOut(s, ev) {
    if (ev === "LoginViewer") return ["Viewer", []];
    if (ev === "LoginEditor") return ["Editor", []];
    return ev === "Revoke" ? ["Revoked", []] : [s, []];
  },
  Viewer(s, ev) {
    if (ev === "Read") return [s, ["ReadOk"]];
    return ev === "Revoke" ? ["Revoked", []] : [s, []];
  },
  Editor(s, ev) {
    if (ev === "Read") return [s, ["ReadOk"]];
    if (ev === "Write") return [s, ["WriteOk"]];
    if (ev === "DropToViewer") return ["Viewer", []];
    return ev === "Revoke" ? ["Revoked", []] : [s, []];
  },
};

const post = {
  "viewers never escalate to Editor or emit WriteOk": (
    o: SessionPhase,
    _e: SessionEvent,
    n: SessionPhase,
    fx: SessionEffect[],
  ) =>
    o !== "Viewer" ||
    (n !== "Editor" && !fx.includes("WriteOk")) ||
    "viewer escalated to Editor or emitted WriteOk",
  "revoked sessions never emit actions": (
    o: SessionPhase,
    _e: SessionEvent,
    n: SessionPhase,
    fx: SessionEffect[],
  ) => o !== "Revoked" || (n === o && fx.length === 0) || "revoked session mutated or emitted actions",
};

const baseConfig = {
  transitions: TRANSITIONS,
  events: () => [...EVENTS],
  phase: (s: SessionPhase) => s,
  isTerminal: (s: SessionPhase) => s === "Revoked",
  post,
  canAlwaysReachTerminal: true,
};

const model = defineMachine<SessionPhase, SessionEvent, SessionEffect, SessionPhase>({
  ...baseConfig,
  requirePhases: ALL_PHASES,
});
const viewerModel = defineMachine<SessionPhase, SessionEvent, SessionEffect, SessionPhase>(baseConfig);

const report = assertVerified(model.verify("SignedOut", { maxStates: 100, fuzz: false }), { exhaustive: true });
assert.equal(report.phasesReached, ALL_PHASES.length);
assert.equal(report.hasLints, false);
console.log(`PASS [Access Controls]: ${report.formatCompact()}`);

const viewerReport = assertVerified(viewerModel.verify("Viewer", { maxStates: 100, fuzz: false }), {
  exhaustive: true,
});
assert.equal(viewerReport.hasLints, false);
console.log(`PASS [Viewer Isolation]: ${viewerReport.formatCompact()}`);

const script: SessionEvent[] = ["LoginEditor", "Read", "Write", "DropToViewer", "Write", "Read", "Revoke", "Read"];
const effects: SessionEffect[] = [];
const driver: Driver<SessionPhase, SessionEvent, SessionEffect> = {
  nextEvent: () => script.shift() ?? null,
  handle(fx) {
    effects.push(fx);
  },
};

const finalState = await model.actor("SignedOut", driver);
assert.equal(finalState, "Revoked");
assert.deepEqual(effects, ["ReadOk", "WriteOk", "ReadOk"]);
console.log(`Actor finished: ${finalState} (effects=${JSON.stringify(effects)})`);
