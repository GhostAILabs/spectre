/**
 * Concurrent payments and refund state machine (TypeScript).
 *
 * Proves:
 * - At most one `Charge` effect is emitted per payment (only on initial `Submit` from `Draft`).
 * - Cancelling an in-flight authorization emits a compensating `Void` effect.
 * - Refunded + pending amounts never exceed the captured amount, and `Refunded` equals the full capture.
 * - Every reachable state can reach `Refunded` or `Cancelled`, and terminal states are immutable.
 */

import assert from "node:assert/strict";
import { Model, type Driver, type PhaseTransitions } from "../../../bindings/typescript";

type PaymentPhase = "Draft" | "Authorizing" | "Cancelling" | "Captured" | "Refunding" | "Refunded" | "Cancelled";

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
  | { type: "VoidSucceeded" }
  | { type: "VoidFailed" }
  | { type: "RequestRefund"; cents: number }
  | { type: "RefundSucceeded" }
  | { type: "RefundFailed" }
  | { type: "Cancel" };

type PaymentEffect =
  | { type: "Charge"; cents: number }
  | { type: "Void"; cents: number }
  | { type: "Refund"; cents: number };

const ALL_PHASES: readonly PaymentPhase[] = [
  "Draft", "Authorizing", "Cancelling", "Captured", "Refunding", "Refunded", "Cancelled",
];

const makePayment = (amountCents = 100): PaymentState => ({
  status: "Draft", pendingCents: 0, amountCents, capturedCents: 0, refundedCents: 0, chargesEmitted: 0,
});

const terminal = (s: PaymentState): boolean => s.status === "Refunded" || s.status === "Cancelled";

const TRANSITIONS: PhaseTransitions<PaymentState, PaymentEvent, PaymentEffect, undefined, PaymentPhase> = {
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
    if (ev.type === "ChargeFailed") return [{ ...s, status: "Cancelled" }, []];
    if (ev.type === "Cancel") {
      return [{ ...s, status: "Cancelling" }, [{ type: "Void", cents: s.amountCents }]];
    }
    return [s, []];
  },
  Cancelling(s, ev) {
    if (ev.type === "VoidSucceeded") return [{ ...s, status: "Cancelled" }, []];
    if (ev.type === "VoidFailed") return [s, [{ type: "Void", cents: s.amountCents }]];
    if (ev.type === "ChargeSucceeded") return [{ ...s, status: "Captured", capturedCents: s.amountCents }, []];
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
  { type: "VoidSucceeded" },
  { type: "VoidFailed" },
  { type: "RefundSucceeded" },
  { type: "RefundFailed" },
  { type: "Cancel" },
  ...[0, 20, 40, 60, 100, 150].map((cents): PaymentEvent => ({ type: "RequestRefund", cents })),
];

const model = new Model<PaymentState, PaymentEvent, PaymentEffect, undefined, PaymentPhase>({
  init: makePayment(100),
  transitions: TRANSITIONS,
  events: () => EVENTS,
  phase: (s) => s.status,
  phases: ALL_PHASES,
  terminal,
})
  .inPhase(
    "Refunded",
    "refunded payments match the full captured amount",
    (s) => s.refundedCents === s.capturedCents,
  )
  .onTransition(
    "Captured",
    "Refunding",
    "refund effect matches the pending refund amount",
    (_o, _e, next, fx) =>
      fx.length === 1 && fx[0]?.type === "Refund" && fx[0].cents === next.pendingCents,
  )
  .onTransition(
    "Authorizing",
    "Cancelling",
    "cancelling in-flight authorization emits compensating Void",
    (old, ev, _next, fx) =>
      ev.type !== "Cancel" ||
      (fx.length === 1 && fx[0]?.type === "Void" && fx[0].cents === old.amountCents),
  )
  .post(
    "at most one Charge per transition",
    (_o, _e, _n, fx) => fx.filter((e) => e.type === "Charge").length <= 1,
  )
  .never("more than one charge is ever emitted", (s) => s.chargesEmitted > 1)
  .never(
    "refunded amount exceeds captured amount",
    (s) => s.refundedCents + s.pendingCents > s.capturedCents,
  )
  .effectRequires(
    "payments are never double-charged",
    (e) => e.type === "Charge",
    (old, _e, next) =>
      (next.chargesEmitted <= 1 && old.status === "Draft" && old.chargesEmitted === 0) ||
      "duplicate Charge effect",
  )
  .terminalImmutable()
  .canAlwaysReachTerminal()
  .requirePhases(ALL_PHASES);

const report = model.verify(10_000).assertOk();
assert.equal(report.phasesReached, 7);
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

const finalState = await model.actor(driver);
assert.equal(finalState.status, "Refunded");
assert.equal(finalState.refundedCents, 100);
assert.equal(effects.length, 3);
console.log(`Actor finished: ${finalState.status} (${effects.length} effects)`);
