/**
 * Payment and refund saga state machine (TypeScript mirror of examples/rust/payment_saga/payment_saga.rs).
 *
 * Models payment submission, authorization, capture, partial/full refunds, and cancellation,
 * and proves no double-charge, no over-refund, exact full refund, and terminal immutability.
 */

import assert from "node:assert/strict";
import {
  assertVerified,
  defineMachine,
  verify,
  type InvariantFn,
  type PhaseRule,
  type PhaseTransitions,
  type PostConditionFn,
  type TransitionRule,
} from "../../../bindings/typescript";

type PaymentPhase =
  | "Draft"
  | "Authorizing"
  | "Captured"
  | "Refunding"
  | "Refunded"
  | "Cancelled";

const ALL_PHASES: readonly PaymentPhase[] = [
  "Draft",
  "Authorizing",
  "Captured",
  "Refunding",
  "Refunded",
  "Cancelled",
];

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

type PaymentEffect =
  | { type: "Charge"; cents: number }
  | { type: "Refund"; cents: number };

const makePayment = (amountCents = 100): PaymentState => ({
  status: "Draft",
  pendingCents: 0,
  amountCents,
  capturedCents: 0,
  refundedCents: 0,
  chargesEmitted: 0,
});

const isTerminal = (s: PaymentState): boolean =>
  s.status === "Refunded" || s.status === "Cancelled";

function onDraft(
  state: PaymentState,
  event: PaymentEvent
): [PaymentState, PaymentEffect[]] {
  if (event.type === "Submit" && state.amountCents > 0) {
    return [
      {
        ...state,
        status: "Authorizing",
        chargesEmitted: state.chargesEmitted + 1,
      },
      [{ type: "Charge", cents: state.amountCents }],
    ];
  }
  if (event.type === "Cancel") {
    return [{ ...state, status: "Cancelled" }, []];
  }
  return [state, []];
}

function onAuthorizing(
  state: PaymentState,
  event: PaymentEvent
): [PaymentState, PaymentEffect[]] {
  if (event.type === "ChargeSucceeded") {
    return [
      { ...state, status: "Captured", capturedCents: state.amountCents },
      [],
    ];
  }
  if (event.type === "ChargeFailed" || event.type === "Cancel") {
    return [{ ...state, status: "Cancelled" }, []];
  }
  return [state, []];
}

function onCaptured(
  state: PaymentState,
  event: PaymentEvent
): [PaymentState, PaymentEffect[]] {
  if (
    event.type === "RequestRefund" &&
    event.cents > 0 &&
    event.cents <= state.capturedCents - state.refundedCents
  ) {
    return [
      { ...state, status: "Refunding", pendingCents: event.cents },
      [{ type: "Refund", cents: event.cents }],
    ];
  }
  return [state, []];
}

function onRefunding(
  state: PaymentState,
  event: PaymentEvent
): [PaymentState, PaymentEffect[]] {
  if (event.type === "RefundSucceeded") {
    const refundedCents = state.refundedCents + state.pendingCents;
    return [
      {
        ...state,
        refundedCents,
        pendingCents: 0,
        status: refundedCents === state.capturedCents ? "Refunded" : "Captured",
      },
      [],
    ];
  }
  if (event.type === "RefundFailed") {
    return [{ ...state, pendingCents: 0, status: "Captured" }, []];
  }
  return [state, []];
}

const TRANSITIONS: PhaseTransitions<
  PaymentState,
  PaymentEvent,
  PaymentEffect,
  PaymentPhase
> = {
  Draft: onDraft,
  Authorizing: onAuthorizing,
  Captured: onCaptured,
  Refunding: onRefunding,
};

const INVARIANTS: Record<string, InvariantFn<PaymentState>> = {
  charges_at_most_once: (s) =>
    s.chargesEmitted <= 1 || "more than one charge emitted",
  refund_never_exceeds_captured: (s) =>
    s.refundedCents + s.pendingCents <= s.capturedCents ||
    "refunded or pending refund exceeds captured amount",
};

const IN_PHASE: Array<PhaseRule<PaymentPhase, InvariantFn<PaymentState>>> = [
  {
    phase: "Refunded",
    name: "refunded_is_exact",
    check: (s) =>
      s.refundedCents === s.capturedCents ||
      "Refunded phase reached without exact full refund",
  },
];

const ON_ENTER: Array<
  PhaseRule<PaymentPhase, PostConditionFn<PaymentState, PaymentEvent, PaymentEffect>>
> = [
  {
    phase: "Authorizing",
    name: "charge_emitted_once_on_authorize",
    check: (old, _ev, next, fx) =>
      (old.chargesEmitted === 0 &&
        next.chargesEmitted === 1 &&
        fx.length === 1 &&
        fx[0]?.type === "Charge" &&
        fx[0].cents === old.amountCents) ||
      "entering Authorizing must emit exact Charge effect once",
  },
];

const ON_TRANSITION: Array<
  TransitionRule<
    PaymentPhase,
    PostConditionFn<PaymentState, PaymentEvent, PaymentEffect>
  >
> = [
  {
    from: "Captured",
    to: "Refunding",
    name: "refund_effect_matches_pending",
    check: (_old, _ev, next, fx) =>
      (fx.length === 1 &&
        fx[0]?.type === "Refund" &&
        fx[0].cents === next.pendingCents) ||
      "Captured -> Refunding must emit matching Refund effect",
  },
];

const POST_CONDITIONS: Record<
  string,
  PostConditionFn<PaymentState, PaymentEvent, PaymentEffect>
> = {
  no_double_charge: (old, _ev, next, fx) =>
    (next.chargesEmitted <= 1 &&
      (!fx.some((e) => e.type === "Charge") ||
        (old.status === "Draft" && old.chargesEmitted === 0))) ||
    "Charge effect emitted after payment already authorized or captured",
  terminal_immutable: (old, _ev, next, fx) =>
    !isTerminal(old) ||
    (JSON.stringify(next) === JSON.stringify(old) && fx.length === 0) ||
    "terminal payment mutated or emitted effects",
};

function eventsFor(refunds: number[]): PaymentEvent[] {
  return [
    { type: "Submit" },
    { type: "ChargeSucceeded" },
    { type: "ChargeFailed" },
    { type: "RefundSucceeded" },
    { type: "RefundFailed" },
    { type: "Cancel" },
    ...refunds.map((cents): PaymentEvent => ({ type: "RequestRefund", cents })),
  ];
}

const BFS_EVENTS = eventsFor([0, 20, 40, 60, 100, 150]);
const FUZZ_EVENTS = eventsFor([0, 1, 15, 25, 40, 50, 60, 100, 200]);

const paymentModel = defineMachine<
  PaymentState,
  PaymentEvent,
  PaymentEffect,
  PaymentPhase
>({
  transitions: TRANSITIONS,
  events: () => BFS_EVENTS,
  phase: (s) => s.status,
  isTerminal,
  invariants: INVARIANTS,
  inPhase: IN_PHASE,
  onEnter: ON_ENTER,
  onTransition: ON_TRANSITION,
  post: POST_CONDITIONS,
  canAlwaysReachTerminal: true,
  requirePhases: ALL_PHASES,
});

console.log("=== Payment & Refund Saga (TypeScript) ===");

// 0. Runtime AsyncDriver demo (mirrors Rust Driver::drive and Python AsyncDriver)
const driver = paymentModel.driver(makePayment(100));
const handledEffects: PaymentEffect[] = [];
const handleEffect = async (
  effect: PaymentEffect
): Promise<PaymentEvent | undefined> => {
  handledEffects.push(effect);
  if (effect.type === "Charge") return { type: "ChargeSucceeded" };
  if (effect.type === "Refund") return { type: "RefundSucceeded" };
  return undefined;
};

for (const event of [
  { type: "Submit" },
  { type: "Submit" },
  { type: "RequestRefund", cents: 40 },
  { type: "RequestRefund", cents: 80 },
  { type: "RequestRefund", cents: 60 },
] as const) {
  await driver.dispatch(event, handleEffect);
  console.log(
    `  after ${event.type} -> ${driver.phase} (captured=${driver.state.capturedCents}, refunded=${driver.state.refundedCents}, charges=${driver.state.chargesEmitted})`
  );
}
assert.equal(driver.phase, "Refunded");
assert.equal(driver.isTerminal, true);
assert.equal(driver.state.refundedCents, 100);
assert.equal(handledEffects.length, 3);

// 1. Exhaustive BFS verification (fuzz: false) with liveness & phase coverage
const bfs = assertVerified(
  paymentModel.verify(makePayment(100), {
    maxStates: 10_000,
    fuzz: false,
  }),
  { exhaustive: true }
);
assert.equal(bfs.phasesReached, 6);
assert.equal(bfs.hasLints, false);
console.log(`=== Exhaustive BFS ===\n${bfs.formatPretty()}`);

// 2. Hybrid BFS + coverage-guided fuzzing
const hybrid = assertVerified(
  verify<PaymentState, PaymentEvent, PaymentEffect, PaymentPhase>({
    init: makePayment(100),
    transitions: TRANSITIONS,
    events: () => FUZZ_EVENTS,
    phase: (s) => s.status,
    isTerminal,
    invariants: INVARIANTS,
    inPhase: IN_PHASE,
    onEnter: ON_ENTER,
    onTransition: ON_TRANSITION,
    post: POST_CONDITIONS,
    canAlwaysReachTerminal: true,
    requirePhases: ALL_PHASES,
    maxStates: 8,
    fuzz: { iterations: 500, maxSteps: 24, rngSeed: 0x5eed1001 },
  })
);
assert.equal(hybrid.exhaustive, false);
assert.equal(hybrid.phasesReached, 6);
console.log(`=== Hybrid BFS+Fuzz ===\n${hybrid.formatPretty()}`);

// 3. Negative proof: deliberately broken invariant is caught and shrunk to 4 steps
const neg = verify<PaymentState, PaymentEvent, PaymentEffect, PaymentPhase>({
  init: makePayment(100),
  transitions: TRANSITIONS,
  events: () => FUZZ_EVENTS,
  phase: (s) => s.status,
  isTerminal,
  invariants: {
    ...INVARIANTS,
    forbid_refunded_bug: (s) =>
      s.status !== "Refunded" || "unexpectedly reached Refunded",
  },
  inPhase: IN_PHASE,
  onEnter: ON_ENTER,
  onTransition: ON_TRANSITION,
  post: POST_CONDITIONS,
  maxStates: 5,
  fuzz: { iterations: 2_000, maxSteps: 24, rngSeed: 42 },
});
assert.equal(neg.ok, false);
assert.ok(neg.violation);
assert.equal(neg.violation.kind, "Invariant");
assert.equal(neg.violation.rule, "forbid_refunded_bug");
assert.equal(neg.violation.trace.length, 4);
console.log(
  `=== Negative Proof (shrunk to ${neg.violation.trace.length} steps) ===\n${neg.formatPretty()}`
);
