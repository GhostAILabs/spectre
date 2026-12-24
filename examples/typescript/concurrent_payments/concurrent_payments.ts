/**
 * Concurrent payments and refund state machine (TypeScript).
 *
 * Part 1 — Exhaustive BFS (`Machine`):
 * - At most one `Charge` effect is emitted per payment (only on initial `Submit` from `Draft`).
 * - Cancelling an in-flight authorization emits a compensating `Void` effect.
 * - Refunded + pending amounts never exceed the captured amount, and `Refunded` equals the full capture.
 * - Every reachable state can reach `Refunded` or `Cancelled`, and terminal states are immutable.
 *
 * Part 2 — Unbounded-Length SMT Inductive Proof (`SmtProof`):
 * - Zero-install `BuiltIn` proves $10B per-variable balance bounds by interval refinement.
 * - `Z3` and `Cvc5` prove the relational conservation invariant
 *   `available + reserved + settled == total_deposited` over $10B balances for unbounded execution
 *   lengths, and refute a buggy unguarded `settle_unguarded` transition with a concrete
 *   counterexample.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  BuiltIn,
  Cvc5,
  Machine,
  SmtProof,
  Z3,
  smt,
  type Driver,
  type PhaseTransitions,
  type SmtProofBuilder,
} from "../../../bindings/typescript";

const MAX_CENTS = 1_000_000_000_000; // $10,000,000,000.00 in integer cents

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
    return ev.type === "Cancel" ? [{ ...s, status: "Cancelled" }, []] : null;
  },
  Authorizing(s, ev) {
    if (ev.type === "ChargeSucceeded") return [{ ...s, status: "Captured", capturedCents: s.amountCents }, []];
    if (ev.type === "ChargeFailed") return [{ ...s, status: "Cancelled" }, []];
    if (ev.type === "Cancel") {
      return [{ ...s, status: "Cancelling" }, [{ type: "Void", cents: s.amountCents }]];
    }
    return null;
  },
  Cancelling(s, ev) {
    if (ev.type === "VoidSucceeded") return [{ ...s, status: "Cancelled" }, []];
    if (ev.type === "VoidFailed") return [s, [{ type: "Void", cents: s.amountCents }]];
    if (ev.type === "ChargeSucceeded") return [{ ...s, status: "Captured", capturedCents: s.amountCents }, []];
    return null;
  },
  Captured(s, ev) {
    if (ev.type === "RequestRefund" && ev.cents > 0 && ev.cents <= s.capturedCents - s.refundedCents) {
      return [{ ...s, status: "Refunding", pendingCents: ev.cents }, [{ type: "Refund", cents: ev.cents }]];
    }
    return null;
  },
  Refunding(s, ev) {
    if (ev.type === "RefundSucceeded") {
      const refundedCents = s.refundedCents + s.pendingCents;
      const status = refundedCents === s.capturedCents ? "Refunded" : "Captured";
      return [{ ...s, status, refundedCents, pendingCents: 0 }, []];
    }
    return ev.type === "RefundFailed" ? [{ ...s, status: "Captured", pendingCents: 0 }, []] : null;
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

const model = new Machine<PaymentState, PaymentEvent, PaymentEffect, undefined, PaymentPhase>({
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

// Part 1: Exhaustive BFS + Actor execution
const report = model.verify(10_000).assertOk();
assert.equal(report.phasesReached, 7);
console.log(`PASS [Concurrent Payments BFS]: ${report.formatCompact()}`);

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

// ============================================================================
// Part 2: Machine-Derived SMT Inductive Proofs ($10B Ledger Conservation)
// ============================================================================

const escrowMachine = new Machine<{ balance: smt.U64 }, "credit_dollar" | "debit_dollar">({
  init: { balance: smt.U64(0) },
  transition: (s, ev) =>
    smt.run(
      ev === "credit_dollar"
        ? smt.when(s.balance.le(MAX_CENTS - 100), { balance: s.balance.add(100) })
        : smt.when(s.balance.ge(100), { balance: s.balance.sub(100) }),
    ),
});

interface LedgerState {
  available: smt.U64;
  reserved: smt.U64;
  settled: smt.U64;
  total_deposited: smt.U64;
}
type LedgerEvent = { type: string; amount: smt.U64 };

const ledgerMachine = new Machine<LedgerState, LedgerEvent>({
  init: {
    available: smt.U64(0),
    reserved: smt.U64(0),
    settled: smt.U64(0),
    total_deposited: smt.U64(0),
  },
  transition: (s, ev) =>
    smt.run(
      ev.type === "deposit"
        ? smt.when(ev.amount.ge(1).and(s.total_deposited.add(ev.amount).le(MAX_CENTS)), {
            ...s,
            available: s.available.add(ev.amount),
            total_deposited: s.total_deposited.add(ev.amount),
          })
        : ev.type === "place_hold"
          ? smt.when(ev.amount.ge(1).and(s.available.ge(ev.amount)), {
              ...s,
              available: s.available.sub(ev.amount),
              reserved: s.reserved.add(ev.amount),
            })
          : ev.type === "settle_hold"
            ? smt.when(ev.amount.ge(1).and(s.reserved.ge(ev.amount)), {
                ...s,
                reserved: s.reserved.sub(ev.amount),
                settled: s.settled.add(ev.amount),
              })
            : ev.type === "release_hold"
              ? smt.when(ev.amount.ge(1).and(s.reserved.ge(ev.amount)), {
                  ...s,
                  reserved: s.reserved.sub(ev.amount),
                  available: s.available.add(ev.amount),
                })
              : // BUG: omits `reserved >= amount` guard before debiting `reserved`!
                smt.when(
                  s.available
                    .ge(100)
                    .and(s.available.le(MAX_CENTS - 100))
                    .and(ev.amount.ge(1))
                    .and(s.settled.add(ev.amount).le(MAX_CENTS)),
                  { ...s, reserved: s.reserved.sub(ev.amount), settled: s.settled.add(ev.amount) },
                ),
    ),
});

function paymentBalanceBoundsProof(): SmtProofBuilder<{ balance: smt.U64 }> {
  return SmtProof.forMachine(escrowMachine, {
    events: { credit_dollar: "credit_dollar", debit_dollar: "debit_dollar" },
  }).invariant("balance stays within 0..=$10B", (s) => s.balance.le(MAX_CENTS));
}

function paymentLedgerConservationProof(): SmtProofBuilder<LedgerState> {
  return SmtProof.forMachine(ledgerMachine, {
    events: {
      deposit: { type: "deposit", amount: smt.U64 },
      place_hold: { type: "place_hold", amount: smt.U64 },
      settle_hold: { type: "settle_hold", amount: smt.U64 },
      release_hold: { type: "release_hold", amount: smt.U64 },
    },
  }).invariant("ledger conservation: available + reserved + settled == total_deposited", (s) =>
    s.available.add(s.reserved).add(s.settled).eq(s.total_deposited),
  );
}

function buggyPaymentSettleProof(): SmtProofBuilder<LedgerState> {
  return SmtProof.forMachine(ledgerMachine, {
    events: { settle_unguarded: { type: "settle_unguarded", amount: smt.U64 } },
  }).invariant("ledger conservation: available + reserved + settled == total_deposited", (s) =>
    s.available.add(s.reserved).add(s.settled).eq(s.total_deposited),
  );
}

function isRunnable(binary: string): boolean {
  const probe = spawnSync(binary, ["--version"], { stdio: "ignore", timeout: 5_000 });
  return !probe.error && probe.status === 0;
}

function verifyRelationalBackend(backend: Z3 | Cvc5, expectedMethod: "z3" | "cvc5"): void {
  const proved = paymentLedgerConservationProof()
    .verify(backend, { timeoutMs: 5_000 })
    .assertOk();
  assert.equal(proved.isProved, true);
  assert.equal(proved.method, expectedMethod);
  console.log(`PASS [SMT ${expectedMethod} conservation]: ${proved.formatCompact()}`);

  const refuted = buggyPaymentSettleProof().verify(backend, { timeoutMs: 5_000 });
  assert.equal(refuted.isCounterexample, true);
  assert.equal(refuted.phase, "step:settle_unguarded");
  assert.notEqual(refuted.counterexample, null);
  const amtKey = Object.keys(refuted.counterexample!).find((k) => k.endsWith("amount"))!;
  assert.ok(
    Number(refuted.counterexample!.reserved) < Number(refuted.counterexample![amtKey]),
    `${expectedMethod} counterexample must violate reserved >= amount`,
  );
  console.log(`PASS [SMT ${expectedMethod} bug refutation]: ${refuted.formatCompact()}`);
}

const boundsReport = paymentBalanceBoundsProof().verify(new BuiltIn()).assertOk();
assert.equal(boundsReport.isProved, true);
assert.equal(boundsReport.method, "interval-refinement");
console.log(`PASS [SMT BuiltIn bounds]: ${boundsReport.formatCompact()}`);

const relationalBuiltin = paymentLedgerConservationProof().verify(new BuiltIn());
assert.equal(relationalBuiltin.isUnknown, true);
const buggyBuiltin = buggyPaymentSettleProof().verify(new BuiltIn());
assert.equal(buggyBuiltin.isUnknown, true);
console.log(`INFO [SMT BuiltIn relational boundary]: ${relationalBuiltin.formatCompact()}`);

const defaultZ3 = new Z3();
if (isRunnable(defaultZ3.binary)) {
  verifyRelationalBackend(defaultZ3, "z3");
} else if (process.env.SPECTRE_REQUIRE_Z3 === "1") {
  verifyRelationalBackend(Z3.ensureInstalled(), "z3");
} else {
  console.log("SKIP [SMT z3]: `z3` not found (set SPECTRE_REQUIRE_Z3=1 to auto-install)");
}

const defaultCvc5 = new Cvc5();
if (isRunnable(defaultCvc5.binary)) {
  verifyRelationalBackend(defaultCvc5, "cvc5");
} else if (process.env.SPECTRE_REQUIRE_CVC5 === "1") {
  verifyRelationalBackend(Cvc5.ensureInstalled(), "cvc5");
} else {
  console.log("SKIP [SMT cvc5]: `cvc5` not found (set SPECTRE_REQUIRE_CVC5=1 to auto-install)");
}
