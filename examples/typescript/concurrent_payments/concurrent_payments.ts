/**
 * Concurrent payments and refund state machine (TypeScript).
 *
 * Proves no double-charge, no over-refund, exact full refund, and terminal immutability.
 */

import assert from "node:assert/strict";
import { assertVerified, defineMachine, type Driver, type PhaseTransitions } from "../../../bindings/typescript";

type PaymentPhase = "Draft" | "Authorizing" | "Captured" | "Refunding" | "Refunded" | "Cancelled";

interface PaymentState {
  status: PaymentPhase;
  pendingCents: number;
  amountCents: number;
  capturedCents: number;
  refundedCents: number;
  chargesEmitted: number;
}

type PaymentEvent =
  | { type: "Submit" }
  | { type: "ChargeSucceeded" }
  | { type: "ChargeFailed" }
  | { type: "RequestRefund"; cents: number }
  | { type: "RefundSucceeded" }
  | { type: "RefundFailed" }
  | { type: "Cancel" };

type PaymentEffect = { type: "Charge"; cents: number } | { type: "Refund"; cents: number };

const ALL_PHASES: readonly PaymentPhase[] = [
  "Draft", "Authorizing", "Captured", "Refunding", "Refunded", "Cancelled",
];

const makePayment = (amountCents = 100): PaymentState => ({
  status: "Draft", pendingCents: 0, amountCents, capturedCents: 0, refundedCents: 0, chargesEmitted: 0,
});

const isTerminal = (s: PaymentState): boolean => s.status === "Refunded" || s.status === "Cancelled";

const TRANSITIONS: PhaseTransitions<PaymentState, PaymentEvent, PaymentEffect, PaymentPhase> = {
  Draft(s, ev) {
    if (ev.type === "Submit" && s.amountCents > 0) {
      return [
        { ...s, status: "Authorizing", chargesEmitted: s.chargesEmitted + 1 },
        [{ type: "Charge", cents: s.amountCents }],
      ];
    }
    return ev.type === "Cancel" ? [{ ...s, status: "Cancelled" }, []] : [s, []];
  },
  Authorizing(s, ev) {
    if (ev.type === "ChargeSucceeded") return [{ ...s, status: "Captured", capturedCents: s.amountCents }, []];
    if (ev.type === "ChargeFailed" || ev.type === "Cancel") return [{ ...s, status: "Cancelled" }, []];
    return [s, []];
  },
  Captured(s, ev) {
    if (ev.type === "RequestRefund" && ev.cents > 0 && ev.cents <= s.capturedCents - s.refundedCents) {
      return [{ ...s, status: "Refunding", pendingCents: ev.cents }, [{ type: "Refund", cents: ev.cents }]];
    }
    return [s, []];
  },
  Refunding(s, ev) {
    if (ev.type === "RefundSucceeded") {
      const refundedCents = s.refundedCents + s.pendingCents;
      const status = refundedCents === s.capturedCents ? "Refunded" : "Captured";
      return [{ ...s, status, refundedCents, pendingCents: 0 }, []];
    }
    return ev.type === "RefundFailed" ? [{ ...s, status: "Captured", pendingCents: 0 }, []] : [s, []];
  },
};

const EVENTS: PaymentEvent[] = [
  { type: "Submit" },
  { type: "ChargeSucceeded" },
  { type: "ChargeFailed" },
  { type: "RefundSucceeded" },
  { type: "RefundFailed" },
  { type: "Cancel" },
  ...[0, 20, 40, 60, 100, 150].map((cents): PaymentEvent => ({ type: "RequestRefund", cents })),
];

const model = defineMachine<PaymentState, PaymentEvent, PaymentEffect, PaymentPhase>({
  transitions: TRANSITIONS,
  events: () => EVENTS,
  phase: (s) => s.status,
  isTerminal,
  invariants: {
    "at most one charge is ever emitted": (s) => s.chargesEmitted <= 1 || "more than one charge",
    "refunded amount never exceeds captured amount": (s) =>
      s.refundedCents + s.pendingCents <= s.capturedCents || "refund exceeds captured amount",
  },
  inPhase: [{ phase: "Refunded", name: "refunded payments match the full captured amount", check: (s) => s.refundedCents === s.capturedCents }],
  onTransition: [{
    from: "Captured",
    to: "Refunding",
    name: "refund effect matches the pending refund amount",
    check: (_o, _e, next, fx) =>
      fx.length === 1 && fx[0]?.type === "Refund" && fx[0].cents === next.pendingCents,
  }],
  post: {
    "payments are never double-charged": (old, _e, next, fx) =>
      next.chargesEmitted <= 1 &&
      (!fx.some((e) => e.type === "Charge") || (old.status === "Draft" && old.chargesEmitted === 0)),
    "terminal states never change or emit effects": (old, _e, next, fx) =>
      !isTerminal(old) || (JSON.stringify(next) === JSON.stringify(old) && fx.length === 0),
  },
  canAlwaysReachTerminal: true,
  requirePhases: ALL_PHASES,
});

const report = assertVerified(model.verify(makePayment(100), { maxStates: 10_000, fuzz: false }), {
  exhaustive: true,
});
assert.equal(report.phasesReached, 6);
assert.equal(report.hasLints, false);
console.log(`PASS [Concurrent Payments]: ${report.formatCompact()}`);

const script: PaymentEvent[] = [
  { type: "Submit" },
  { type: "Submit" },
  { type: "RequestRefund", cents: 40 },
  { type: "RequestRefund", cents: 80 },
  { type: "RequestRefund", cents: 60 },
];
const effects: PaymentEffect[] = [];
const driver: Driver<PaymentState, PaymentEvent, PaymentEffect> = {
  nextEvent: () => script.shift() ?? null,
  handle(fx) {
    effects.push(fx);
    if (fx.type === "Charge") return { type: "ChargeSucceeded" };
    if (fx.type === "Refund") return { type: "RefundSucceeded" };
  },
};

const finalState = await model.actor(makePayment(100), driver);
assert.equal(finalState.status, "Refunded");
assert.equal(finalState.refundedCents, 100);
assert.equal(effects.length, 3);
console.log(`Actor finished: ${finalState.status} (${effects.length} effects)`);
