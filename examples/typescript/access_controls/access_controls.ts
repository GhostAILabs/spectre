/**
 * Minimal role-based access-control state machine (TypeScript).
 * Proves viewers never escalate to Editor or write, and revoked sessions stay silent.
 */

import assert from "node:assert/strict";
import { defineMachine, type Driver, type PhaseTransitions } from "../../../bindings/typescript";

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

const baseConfig = {
  transitions: TRANSITIONS,
  events: () => [...EVENTS],
  phase: (s: SessionPhase) => s,
  phases: ALL_PHASES,
  isTerminal: (s: SessionPhase) => s === "Revoked",
  canAlwaysReachTerminal: true,
};

const model = defineMachine<SessionPhase, SessionEvent, SessionEffect, SessionPhase>({
  ...baseConfig,
  requirePhases: ALL_PHASES,
})
  .forbidTransition("Viewer", "Editor")
  .forbidEffectIn("Viewer", "viewers never emit WriteOk", (fx) => fx === "WriteOk")
  .effectRequires(
    "WriteOk only in Editor on Write",
    (fx) => fx === "WriteOk",
    (prev, ev) => prev === "Editor" && ev === "Write",
  )
  .terminalImmutable();
const viewerModel = defineMachine<SessionPhase, SessionEvent, SessionEffect, SessionPhase>(baseConfig)
  .forbidPhase("Editor")
  .forbidEffectIn("Viewer", "viewers never emit WriteOk", (fx) => fx === "WriteOk")
  .terminalImmutable();

const report = model.check("SignedOut", 100);
assert.equal(report.phasesReached, ALL_PHASES.length);
console.log(`PASS [Access Controls]: ${report.formatCompact()}`);

const viewerReport = viewerModel.check("Viewer", 100);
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
