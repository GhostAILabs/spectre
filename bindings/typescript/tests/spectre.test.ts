import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import * as spectre from "../index";
import { checkLockOrder, Machine } from "../index";

// ---------------------------------------------------------------------------
// Realistic Payment State Machine
// ---------------------------------------------------------------------------

type PaymentStatus = "Draft" | "Authorized" | "Captured" | "Refunded" | "Voided";

interface PaymentState {
  status: PaymentStatus;
  authorized: number;
  captured: number;
  refunded: number;
}

type PaymentEvent =
  | { type: "Authorize"; amount: number }
  | { type: "Capture"; amount: number }
  | { type: "Refund"; amount: number }
  | { type: "Void" };

type PaymentEffect =
  | { type: "EmitLedger"; delta: number }
  | { type: "NotifyCustomer"; status: PaymentStatus };

function paymentTransition(
  state: PaymentState,
  event: PaymentEvent,
  buggyOverRefund = false
): [PaymentState, PaymentEffect[]] {
  switch (event.type) {
    case "Authorize":
      if (state.status === "Draft" && event.amount > 0) {
        return [
          { ...state, status: "Authorized", authorized: event.amount },
          [{ type: "NotifyCustomer", status: "Authorized" }],
        ];
      }
      return [state, []];

    case "Capture":
      if (
        state.status === "Authorized" &&
        event.amount > 0 &&
        event.amount <= state.authorized
      ) {
        return [
          { ...state, status: "Captured", captured: event.amount },
          [
            { type: "EmitLedger", delta: event.amount },
            { type: "NotifyCustomer", status: "Captured" },
          ],
        ];
      }
      return [state, []];

    case "Refund":
      if (state.status === "Captured" && event.amount > 0) {
        const nextRefunded = state.refunded + event.amount;
        if (buggyOverRefund || nextRefunded <= state.captured) {
          const fullyRefunded = nextRefunded >= state.captured;
          const nextStatus: PaymentStatus = fullyRefunded ? "Refunded" : "Captured";
          return [
            { ...state, status: nextStatus, refunded: nextRefunded },
            [
              { type: "EmitLedger", delta: -event.amount },
              { type: "NotifyCustomer", status: nextStatus },
            ],
          ];
        }
      }
      return [state, []];

    case "Void":
      if (state.status === "Authorized") {
        return [
          { ...state, status: "Voided", authorized: 0 },
          [{ type: "NotifyCustomer", status: "Voided" }],
        ];
      }
      return [state, []];
  }
}

const PAYMENT_INIT: PaymentState = {
  status: "Draft",
  authorized: 0,
  captured: 0,
  refunded: 0,
};

const PAYMENT_EVENTS: PaymentEvent[] = [
  { type: "Authorize", amount: 10 },
  { type: "Authorize", amount: 20 },
  { type: "Capture", amount: 10 },
  { type: "Capture", amount: 20 },
  { type: "Refund", amount: 10 },
  { type: "Refund", amount: 20 },
  { type: "Void" },
];

describe("spectre-fsm", () => {
  test("public exports are strictly minimal (Machine, Actor, checkLockOrder, and SMT prover)", () => {
    const exportedKeys = Object.keys(spectre)
      .filter((k) => k !== "default")
      .sort();
    expect(exportedKeys).toEqual([
      "Actor",
      "BuiltIn",
      "Cvc5",
      "Machine",
      "Network",
      "SmtBackend",
      "SmtProof",
      "SmtProofBuilder",
      "SmtReport",
      "System",
      "Z3",
      "checkLockOrder",
      "smt",
      "util",
    ]);
  });

  test("Machine.verify exhaustively verifies a valid Payment state machine", () => {
    const model = new Machine<PaymentState, PaymentEvent, PaymentEffect, undefined, PaymentStatus>({
      init: PAYMENT_INIT,
      transition: (s, e) => paymentTransition(s, e, false),
      events: () => PAYMENT_EVENTS,
      phase: (s) => s.status,
      terminal: (s) => s.status === "Refunded" || s.status === "Voided",
    })
      .invariant(
        "nonNegativeAmounts",
        (s) =>
          (s.authorized >= 0 && s.captured >= 0 && s.refunded >= 0) ||
          "amounts must never be negative"
      )
      .invariant(
        "capturedWithinAuthorized",
        (s) =>
          s.captured <= s.authorized ||
          `captured (${s.captured}) exceeded authorized (${s.authorized})`
      )
      .invariant(
        "refundedWithinCaptured",
        (s) =>
          s.refunded <= s.captured ||
          `refunded (${s.refunded}) exceeded captured (${s.captured})`
      )
      .post("ledgerMatchesBalanceDelta", (prev, _ev, next, effects) => {
        const prevNet = prev.captured - prev.refunded;
        const nextNet = next.captured - next.refunded;
        const ledgerSum = effects
          .filter((fx): fx is { type: "EmitLedger"; delta: number } => fx.type === "EmitLedger")
          .reduce((acc, fx) => acc + fx.delta, 0);
        return (
          nextNet - prevNet === ledgerSum ||
          `ledger delta ${ledgerSum} did not match balance delta ${nextNet - prevNet}`
        );
      });

    const report = model.verify({ maxStates: 1000, fuzz: false });

    expect(report.ok).toBe(true);
    expect(report.exhaustive).toBe(true);
    expect(report.phasesReached).toBe(5);
    expect(report.statesExplored).toBeGreaterThan(5);
    expect(report.transitionsExplored).toBeGreaterThan(10);
    expect(report.violation).toBeUndefined();
    expect("pretty" in report).toBe(false);
    expect("compact" in report).toBe(false);
    expect("json" in report).toBe(false);
  });

  test("Machine.verify seamlessly fuzzes when BFS cap is reached and is deterministic with rngSeed", () => {
    const model = new Machine<PaymentState, PaymentEvent, PaymentEffect>({
      init: PAYMENT_INIT,
      transition: (s, e) => paymentTransition(s, e, false),
      events: () => PAYMENT_EVENTS,
      phase: (s) => s.status,
      terminal: (s) => s.status === "Refunded" || s.status === "Voided",
    }).invariant("refundedWithinCaptured", (s) => s.refunded <= s.captured);

    const cappedBfs = model.verify({ maxStates: 3, fuzz: false });
    expect(cappedBfs.ok).toBe(true);
    expect(cappedBfs.exhaustive).toBe(false);
    expect(cappedBfs.statesExplored).toBe(3);

    const fuzzOpts = {
      maxStates: 3,
      fuzz: { iterations: 200, maxSteps: 16, rngSeed: 0x12345678 },
    };
    const r1 = model.verify(fuzzOpts);
    const r2 = model.verify(fuzzOpts);

    expect(r1.ok).toBe(true);
    expect(r1.exhaustive).toBe(false);
    // Unique BFS states only (Rust `Mode::Auto` parity); fuzz steps show up as transitions.
    expect(r1.statesExplored).toBe(cappedBfs.statesExplored);
    expect(r1.transitionsExplored).toBeGreaterThan(20);
    expect(r1.statesExplored).toBe(r2.statesExplored);
    expect(r1.transitionsExplored).toBe(r2.transitionsExplored);
    expect(r1.violation).toBeUndefined();
  });

  test("Machine.verify supports multiple seeds and validates missing init/empty seeds", () => {
    const midSeed: PaymentState = {
      status: "Captured",
      authorized: 20,
      captured: 10,
      refunded: 0,
    };
    const okModel = new Machine<PaymentState, PaymentEvent, PaymentEffect>({
      init: PAYMENT_INIT,
      transition: (s, e) => paymentTransition(s, e, false),
      events: () => PAYMENT_EVENTS,
      phase: (s) => s.status,
    }).invariant("refundedWithinCaptured", (s) => s.refunded <= s.captured);

    const ok = okModel.verify({ seeds: [PAYMENT_INIT, midSeed], fuzz: false });
    expect(ok.ok).toBe(true);
    expect(ok.exhaustive).toBe(true);

    // Bug reachable in 1 step from midSeed
    const buggyModel = new Machine<PaymentState, PaymentEvent, PaymentEffect>({
      init: PAYMENT_INIT,
      transition: (s, e) => paymentTransition(s, e, true),
      events: () => PAYMENT_EVENTS,
      phase: (s) => s.status,
    }).invariant(
      "refundedWithinCaptured",
      (s) =>
        s.refunded <= s.captured || `over-refunded: ${s.refunded} > ${s.captured}`
    );
    const buggy = buggyModel.verify({ seeds: [PAYMENT_INIT, midSeed] });
    expect(buggy.ok).toBe(false);
    expect(buggy.violation!.rule).toBe("refundedWithinCaptured");
    expect(buggy.violation!.seedIndex).toBe(1);
    expect(buggy.violation!.trace).toEqual([{ type: "Refund", amount: 20 }]);

    expect(() => okModel.verify({ seeds: [] })).toThrow(TypeError);
    expect(() =>
      // @ts-expect-error testing missing init
      new Machine({
        transition: (s: PaymentState) => [s, []],
        events: () => [],
        phase: (s: PaymentState) => s.status,
      })
    ).toThrow(TypeError);
  });

  test("buggy Payment machine fails with minimal native TS counterexample trace", () => {
    const report = new Machine<PaymentState, PaymentEvent, PaymentEffect>({
      init: PAYMENT_INIT,
      transition: (s, e) => paymentTransition(s, e, true),
      events: () => PAYMENT_EVENTS,
      phase: (s) => s.status,
    })
      .invariant(
        "refundedWithinCaptured",
        (s) =>
          s.refunded <= s.captured ||
          `over-refunded: ${s.refunded} > ${s.captured}`
      )
      .verify({ maxStates: 1000, fuzz: false });

    expect(report.ok).toBe(false);
    expect(report.violation).toBeDefined();
    expect(report.violation!.kind).toBe("invariant");
    expect(report.violation!.rule).toBe("refundedWithinCaptured");
    expect(report.violation!.message).toContain("over-refunded");

    const trace = report.violation!.trace;
    expect(trace.length).toBe(3);
    expect(trace[0].type).toBe("Authorize");
    expect(trace[1].type).toBe("Capture");
    expect(trace[2]).toEqual({ type: "Refund", amount: 20 });
  });

  test("verify catches bug during fuzzing and shrinks counterexample trace", () => {
    interface CounterState {
      count: number;
      noise: number;
    }
    type CounterEvent = { kind: "Inc" } | { kind: "Noise" };

    const report = new Machine<CounterState, CounterEvent, never>({
      init: { count: 0, noise: 0 },
      transition: (s, e) => {
        if (e.kind === "Inc") {
          return [{ count: s.count + 1, noise: s.noise }, []];
        }
        return [{ count: s.count, noise: (s.noise + 1) % 3 }, []];
      },
      events: () => [{ kind: "Noise" }, { kind: "Inc" }],
      phase: (s) => `c=${s.count}`,
    })
      .invariant(
        "belowThree",
        (s) => s.count < 3 || `count reached ${s.count}`
      )
      .verify({
        maxDepth: 1,
        fuzz: { iterations: 200, maxSteps: 12, rngSeed: 42 },
      });

    expect(report.ok).toBe(false);
    expect(report.violation).toBeDefined();
    expect(report.violation!.kind).toBe("invariant");
    expect(report.violation!.rule).toBe("belowThree");
    expect(report.violation!.message).toBe("count reached 3");
    expect(report.violation!.trace).toEqual([
      { kind: "Inc" },
      { kind: "Inc" },
      { kind: "Inc" },
    ]);
  });

  test("pre-condition and post-condition failures report exact lowercase kind, rule, and trace", () => {
    const preReport = new Machine<{ x: number }, { step: number }, string>({
      init: { x: 0 },
      transition: (s, e) => [{ x: s.x + e.step }, ["stepped"]],
      events: () => [{ step: 1 }, { step: -1 }],
      phase: (s) => s.x,
    })
      .pre(
        "positiveStepOnly",
        (_s, e) => e.step > 0 || "negative step rejected"
      )
      .verify({ maxStates: 10, fuzz: false });

    expect(preReport.ok).toBe(false);
    expect(preReport.violation!.kind).toBe("pre");
    expect(preReport.violation!.rule).toBe("positiveStepOnly");
    expect(preReport.violation!.message).toBe("negative step rejected");
    expect(preReport.violation!.trace).toEqual([{ step: -1 }]);

    const postReport = new Machine<{ x: number }, { step: number }, string>({
      init: { x: 0 },
      transition: (s, e) => [{ x: s.x + e.step }, []],
      events: () => [{ step: 1 }],
      phase: (s) => s.x,
    })
      .post("mustEmitEffect", (_prev, _ev, _next, fx) => fx.length > 0)
      .verify({ maxStates: 10, fuzz: false });

    expect(postReport.ok).toBe(false);
    expect(postReport.violation!.kind).toBe("post");
    expect(postReport.violation!.rule).toBe("mustEmitEffect");
    expect(postReport.violation!.trace).toEqual([{ step: 1 }]);
  });

  test("checkLockOrder passes on acyclic lock ordering and catches reversed lock cycle", () => {
    type Lock = "A" | "B" | "C";
    interface WorkerState {
      w1: Lock[];
      w2: Lock[];
    }
    type LockEvent =
      | { worker: 1 | 2; op: "Acquire"; lock: Lock }
      | { worker: 1 | 2; op: "ReleaseAll" };

    const transition = (
      s: WorkerState,
      e: LockEvent
    ): [WorkerState, never[]] => {
      if (e.op === "ReleaseAll") {
        return [
          e.worker === 1 ? { ...s, w1: [] } : { ...s, w2: [] },
          [],
        ];
      }
      const held = e.worker === 1 ? s.w1 : s.w2;
      if (held.includes(e.lock)) return [s, []];
      return [
        e.worker === 1
          ? { ...s, w1: [...s.w1, e.lock] }
          : { ...s, w2: [...s.w2, e.lock] },
        [],
      ];
    };

    const held = (s: WorkerState, e: LockEvent): Lock[] =>
      e.op === "Acquire" ? (e.worker === 1 ? s.w1 : s.w2) : [];

    const requested = (_s: WorkerState, e: LockEvent): Lock[] =>
      e.op === "Acquire" ? [e.lock] : [];

    const acyclic = checkLockOrder<WorkerState, LockEvent, never, Lock>({
      init: { w1: [], w2: [] },
      transition,
      events: (s) => {
        const out: LockEvent[] = [];
        for (const worker of [1, 2] as const) {
          const cur = worker === 1 ? s.w1 : s.w2;
          if (cur.length === 0) out.push({ worker, op: "Acquire", lock: "A" });
          else if (cur.length === 1 && cur[0] === "A")
            out.push({ worker, op: "Acquire", lock: "B" });
          else if (cur.length === 2 && cur[1] === "B")
            out.push({ worker, op: "Acquire", lock: "C" });
          else out.push({ worker, op: "ReleaseAll" });
        }
        return out;
      },
      phase: (s) => `${s.w1.join("")}|${s.w2.join("")}`,
      held,
      requested,
      maxStates: 500,
    });

    expect(acyclic.ok).toBe(true);
    expect(acyclic.statesExplored).toBeGreaterThan(0);
    expect(acyclic.isExhaustive).toBe(true);
    if (acyclic.ok) {
      expect(acyclic.edges).toEqual([
        ["A", "B"],
        ["A", "C"],
        ["B", "C"],
      ]);
    }

    const truncated = checkLockOrder<WorkerState, LockEvent, never, Lock>({
      init: { w1: [], w2: [] },
      transition,
      events: (s) => {
        const out: LockEvent[] = [];
        for (const worker of [1, 2] as const) {
          const cur = worker === 1 ? s.w1 : s.w2;
          if (cur.length === 0) out.push({ worker, op: "Acquire", lock: "A" });
          else if (cur.length === 1 && cur[0] === "A")
            out.push({ worker, op: "Acquire", lock: "B" });
          else if (cur.length === 2 && cur[1] === "B")
            out.push({ worker, op: "Acquire", lock: "C" });
          else out.push({ worker, op: "ReleaseAll" });
        }
        return out;
      },
      phase: (s) => `${s.w1.join("")}|${s.w2.join("")}`,
      held,
      requested,
      maxStates: 2,
    });
    expect(truncated.ok).toBe(true);
    expect(truncated.statesExplored).toBe(2);
    expect(truncated.isExhaustive).toBe(false);

    const cyclic = checkLockOrder<WorkerState, LockEvent, never, Lock>({
      init: { w1: [], w2: [] },
      transition,
      events: (s) => {
        const out: LockEvent[] = [];
        if (s.w1.length === 0) out.push({ worker: 1, op: "Acquire", lock: "A" });
        else if (s.w1.length === 1)
          out.push({ worker: 1, op: "Acquire", lock: "B" });
        else out.push({ worker: 1, op: "ReleaseAll" });

        if (s.w2.length === 0) out.push({ worker: 2, op: "Acquire", lock: "B" });
        else if (s.w2.length === 1)
          out.push({ worker: 2, op: "Acquire", lock: "A" });
        else out.push({ worker: 2, op: "ReleaseAll" });

        return out;
      },
      phase: (s) => `${s.w1.join("")}|${s.w2.join("")}`,
      held,
      requested,
      maxStates: 500,
    });

    expect(cyclic.ok).toBe(false);
    expect(cyclic.statesExplored).toBeGreaterThan(0);
    expect(cyclic.isExhaustive).toBe(false);
    if (!cyclic.ok) {
      expect(cyclic.cycle).toEqual(["A", "B", "A"]);
    }
  });

  test("JS exceptions inside callbacks propagate cleanly without poisoning runtime", () => {
    expect(() =>
      new Machine({
        init: { n: 0 },
        transition: () => {
          throw new Error("boom in transition");
        },
        events: () => ["go"],
        phase: () => "p",
      }).verify()
    ).toThrow("boom in transition");

    const ok = new Machine({
      init: { n: 0 },
      transition: (s) => [s, []],
      events: () => ["noop"],
      phase: () => "p",
    }).verify();
    expect(ok.ok).toBe(true);
  });

  test("report.formatPretty() renders human-scannable PASS and FAIL output", () => {
    const passReport = new Machine({
      init: { n: 0 },
      transition: (s) => [s, []],
      events: () => ["noop"],
      phase: () => "p",
    }).verify({ fuzz: false });
    const passText = passReport.formatPretty();
    expect(passText).toMatch(
      /^PASS \(exhaustive\): \d+ states, \d+ transitions, \d+ phases$/
    );

    const failReport = new Machine<{ n: number }, string>({
      init: { n: 0 },
      transition: (s, ev) => [ev === "inc" ? { n: s.n + 1 } : s, []],
      events: () => ["inc"],
      phase: (s) => (s.n === 0 ? "Zero" : "Pos"),
    })
      .invariant("max_one", (s) => (s.n <= 1 ? true : "n exceeded 1"))
      .verify({ fuzz: false });
    expect(failReport.ok).toBe(false);
    const failText = failReport.formatPretty();
    expect(failText).toContain("FAIL [invariant] max_one: n exceeded 1");
    expect(failText).toContain('init: {"n":0} [phase: "Zero"]');
    expect(failText).toContain('1. "inc" -> {"n":1} [phase: "Pos"]');
    expect(failText).toContain(
      '2. "inc" -> {"n":2} [phase: "Pos"]  <-- violated `max_one`'
    );
  });

  test("report.assertOk() handles passing, truncated, lints, fuzzing, and failing reports with seedIndex", () => {
    const okReport = new Machine({
      init: { n: 0 },
      transition: (s) => [{ n: Math.min(s.n + 1, 2) }, []],
      events: () => ["inc"],
      phase: (s) => s.n,
    }).verify(100);
    expect(okReport.assertOk()).toBe(okReport);
    expect(okReport.assertOk({ exhaustive: true })).toBe(okReport);

    const boundedReport = new Machine({
      init: { n: 0 },
      transition: (s) => [{ n: s.n + 1 }, []],
      events: () => ["inc"],
      phase: (s) => s.n,
    }).verify(3);
    expect(() => boundedReport.assertOk()).toThrow(
      "Spectre: exhaustive verification required"
    );
    expect(boundedReport.assertOk({ exhaustive: false })).toBe(boundedReport);

    const fuzzReport = new Machine({
      init: { n: 0 },
      transition: (s) => [{ n: s.n + 1 }, []],
      events: () => ["inc"],
      phase: (s) => s.n,
    }).verify({ maxStates: 0, fuzz: { iterations: 10, maxSteps: 5, rngSeed: 1 } });
    expect(() => fuzzReport.assertOk()).toThrow(
      "Spectre: exhaustive verification required"
    );
    expect(fuzzReport.assertOk({ exhaustive: false })).toBe(fuzzReport);

    const lintReport = new Machine({
      init: { n: 0 },
      transition: (s) => [{ n: Math.min(s.n + 1, 2) }, []],
      events: () => ["inc"],
      phase: (s) => s.n,
    })
      .lint("always_warn", () => "synthetic lint")
      .verify(100);
    expect(() => lintReport.assertOk()).toThrow("lint warning");
    expect(lintReport.assertOk({ allowLints: true })).toBe(lintReport);

    const failReport = new Machine<{ n: number; bad: boolean }, string>({
      init: { n: 0, bad: false },
      transition: (s) => [{ n: s.bad ? s.n + 1 : 0, bad: s.bad }, []],
      events: () => ["step"],
      phase: (s) => `${s.bad}:${s.n}`,
    })
      .invariant("max_one", (s) => (s.n <= 1 ? true : "n exceeded 1"))
      .verify({
        seeds: [
          { n: 0, bad: false },
          { n: 0, bad: true },
        ],
        maxStates: 100,
        fuzz: false,
      });
    expect(failReport.ok).toBe(false);
    expect(failReport.violation?.seedIndex).toBe(1);
    expect(() => failReport.assertOk()).toThrow(
      /FAIL \[invariant\] max_one: n exceeded 1[\s\S]*seed #1[\s\S]*1\. "step"[\s\S]*2\. "step"/
    );
  });

  test("Machine supports static & dynamic events, ctx, verify, replay, and checked runner", () => {
    const staticEvents: PaymentEvent[] = [...PAYMENT_EVENTS];
    const paymentModel = new Machine<PaymentState, PaymentEvent, PaymentEffect>({
      init: PAYMENT_INIT,
      transition: (s, ev) => paymentTransition(s, ev, false),
      events: staticEvents,
      phase: (s) => s.status,
      terminal: (s) => s.status === "Refunded" || s.status === "Voided",
    }).invariant("refunded_le_captured", (s) =>
      s.refunded <= s.captured ? true : "refunded exceeded captured"
    );
    staticEvents.length = 0;

    const report = paymentModel
      .verify({ fuzz: false })
      .assertOk({ exhaustive: true });
    expect(report.phasesReached).toBe(5);

    const replayed = paymentModel.replay([
      { type: "Authorize", amount: 10 },
      { type: "Capture", amount: 10 },
      { type: "Refund", amount: 10 },
    ]);
    expect(replayed.state.status).toBe("Refunded");
    expect(replayed.effects.length).toBe(5);

    const emptyReplay = paymentModel.replay([]);
    expect(emptyReplay.state).toEqual(PAYMENT_INIT);
    expect(emptyReplay.effects).toEqual([]);

    // Dynamic events function + ctx + checked runner
    const makeBuggyModel = (init: PaymentState) =>
      new Machine<PaymentState, PaymentEvent, PaymentEffect, { buggy: boolean }>({
        init,
        ctx: { buggy: true },
        transition: (s, ev, ctx) => paymentTransition(s, ev, ctx.buggy),
        events: () => PAYMENT_EVENTS,
        phase: (s) => s.status,
      })
        .invariant("refunded_le_captured", (s) =>
          s.refunded <= s.captured ? true : "refunded exceeded captured"
        )
        .pre("non_negative_amount", (_s, ev) =>
          !("amount" in ev) || ev.amount >= 0
            ? true
            : "amount must be non-negative"
        )
        .post("capture_emits_ledger", (_prev, ev, _next, fx) =>
          ev.type !== "Capture" || fx.some((f) => f.type === "EmitLedger")
            ? true
            : "capture must emit ledger"
        );

    expect(() =>
      makeBuggyModel({
        status: "Captured",
        authorized: 10,
        captured: 10,
        refunded: 20,
      }).actor({ checkRules: true })
    ).toThrow(/FAIL \[invariant\] refunded_le_captured/);

    const buggyModel = makeBuggyModel(PAYMENT_INIT);
    const runner = buggyModel.actor({ checkRules: true });
    expect(runner.phase).toBe("Draft");
    expect(runner.trace).toEqual([]);

    const step1 = runner.step({ type: "Authorize", amount: 10 });
    expect(step1.state.status).toBe("Authorized");
    expect(step1.effects.length).toBe(1);

    const step2 = runner.step({ type: "Capture", amount: 10 });
    expect(step2.state.captured).toBe(10);

    const traceCopy = runner.trace;
    traceCopy.push({ type: "Void" });
    expect(runner.trace.length).toBe(2);

    expect(() => runner.step({ type: "Refund", amount: -5 })).toThrow(
      /FAIL \[pre\] non_negative_amount: amount must be non-negative/
    );
    expect(runner.state.refunded).toBe(0);
    expect(runner.trace.length).toBe(2);

    expect(() => runner.step({ type: "Refund", amount: 15 })).toThrow(
      /FAIL \[invariant\] refunded_le_captured: refunded exceeded captured[\s\S]*trace \(3 steps\):/
    );
    expect(runner.state.refunded).toBe(0);
    expect(runner.trace.length).toBe(2);

    const step3 = runner.step({ type: "Refund", amount: 10 });
    expect(step3.state.status).toBe("Refunded");
    expect(runner.trace.length).toBe(3);

    expect(() =>
      buggyModel.replay([
        { type: "Authorize", amount: 10 },
        { type: "Capture", amount: 10 },
        { type: "Refund", amount: 15 },
      ])
    ).toThrow(/FAIL \[invariant\] refunded_le_captured/);
  });

  test("state hashing preserves undefined properties and prevents special-type collisions", () => {
    type S = Record<string, unknown>;
    const m = new Machine<S, string>({
      init: {},
      transition: (s) => {
        if ("bad" in s) return [s, []];
        if ("x" in s) return [{ bad: true }, []];
        return [{ x: undefined }, []];
      },
      events: () => ["step"],
      phase: (s) => ("bad" in s ? "bad" : "x" in s ? "has_x" : "empty"),
    }).invariant("safe", (s) => !("bad" in s));

    const report = m.verify({ fuzz: false });
    expect(report.ok).toBe(false);
    expect(report.violation).toBeDefined();
    expect(report.violation!.kind).toBe("invariant");
    expect(report.violation!.rule).toBe("safe");
    expect(report.violation!.trace).toEqual(["step", "step"]);

    // Verify through the BFS engine that NaN and { __spectre_num: "NaN" } do not collide
    const mSpecial = new Machine<unknown, string>({
      init: NaN,
      transition: (s) => {
        if (typeof s === "number" && Number.isNaN(s)) {
          return [{ __spectre_num: "NaN" }, []];
        }
        if (typeof s === "object" && s !== null && "__spectre_num" in s) {
          return [{ bad: true }, []];
        }
        return [s, []];
      },
      events: () => ["step"],
      phase: (s) => typeof s,
    }).invariant(
      "safe",
      (s) => !(typeof s === "object" && s !== null && "bad" in s)
    );
    const specialReport = mSpecial.verify({ fuzz: false });
    expect(specialReport.ok).toBe(false);
    expect(specialReport.violation!.rule).toBe("safe");
    expect(specialReport.violation!.trace).toEqual(["step", "step"]);
  });

  test("Machine + Actor work without events and without loading native addon", async () => {
    const runtimeModel = new Machine<{ count: number; done: boolean }, "inc" | "finish", string>({
      init: { count: 0, done: false },
      transition: (s, ev) => {
        if (s.done) return [s, []];
        if (ev === "inc") return [{ count: s.count + 1, done: false }, ["tick"]];
        return [{ count: s.count, done: true }, ["done"]];
      },
      phase: (s) => (s.done ? "Done" : "Active"),
      terminal: (s) => s.done,
    }).invariant("non_negative", (s) => s.count >= 0);

    // Sync Actor works without `events`
    const r = runtimeModel.actor();
    expect(r.step("inc")).toEqual({
      accepted: true,
      state: { count: 1, done: false },
      effects: ["tick"],
    });
    expect(r.step("finish").state.done).toBe(true);

    // Actor works without `events`
    const pending: Array<"inc" | "finish"> = ["inc", "inc", "finish"];
    const seenEffects: string[] = [];
    const finalState = await runtimeModel.actor({
      nextEvent: () => pending.shift(),
      handle: (fx) => {
        seenEffects.push(fx);
      },
    });
    expect(finalState).toEqual({ count: 2, done: true });
    expect(seenEffects).toEqual(["tick", "tick", "done"]);

    // verify() and graph() require `events`
    expect(() => runtimeModel.verify()).toThrow(/`events` is required/);
    expect(() => runtimeModel.graph()).toThrow(/`events` is required/);

    // Importing spectre and running Machine/Actor must NOT load spectre_js.node
    const proc = Bun.spawnSync(
      [
        process.execPath,
        "-e",
        `
          const { Machine } = require("./index.js");
          const m = new Machine({
            init: 0,
            transition: (s, e) => [s + e, []],
          });
          const r = m.actor();
          r.step(1);
          const loadedNative = Object.keys(require.cache).some((k) =>
            k.endsWith("spectre_js.node") || k.includes("libspectre_js")
          );
          if (loadedNative) process.exit(2);
          console.log("pure-js-ok:" + r.state);
        `,
      ],
      { cwd: path.join(__dirname, "..") }
    );
    expect(proc.exitCode).toBe(0);
    expect(proc.stdout.toString().trim()).toBe("pure-js-ok:1");
  });

  test("Actor supports bounded historyLimit, checkRules, preview, commit, rollback, validate", () => {
    const model = new Machine<{ count: number }, "inc" | "dec" | "bad", string>({
      init: { count: 0 },
      transition: (s, ev) => {
        if (ev === "inc") return [{ count: s.count + 1 }, ["inc_fx"]];
        if (ev === "dec") return [{ count: s.count - 1 }, ["dec_fx"]];
        return [{ count: -1 }, []];
      },
      phase: (s) => (s.count >= 0 ? "Valid" : "Invalid"),
    }).invariant("non_negative", (s) => s.count >= 0);

    // historyLimit: 0 disables history recording completely
    const noHist = model.actor({ historyLimit: 0 });
    noHist.step("inc");
    noHist.step("inc");
    expect(noHist.state.count).toBe(2);
    expect(noHist.trace).toEqual([]);

    // Bounded historyLimit retains only the last N events
    const bounded = model.actor({ historyLimit: 2 });
    bounded.step("inc");
    bounded.step("inc");
    bounded.step("dec");
    expect(bounded.state.count).toBe(1);
    expect(bounded.trace).toEqual(["inc", "dec"]);

    // Transactional preview -> commit / rollback + validate
    const tx = model.actor({ init: { count: 5 }, checkRules: true });
    expect(tx.state.count).toBe(5);
    const prev = tx.state;
    const p1 = tx.preview("inc");
    expect(p1.next).toEqual({ count: 6 });
    expect(p1.effects).toEqual(["inc_fx"]);
    expect(p1.event).toBe("inc");
    expect(p1.revision).toBe(0);
    // preview must not mutate state or trace
    expect(tx.state).toEqual({ count: 5 });
    expect(tx.trace).toEqual([]);

    tx.commit(p1);
    expect(tx.state).toEqual({ count: 6 });
    expect(tx.trace).toEqual(["inc"]);

    // Second preview + commit records both events and produces replayable violation trace
    const p2 = tx.preview("inc");
    expect(p2.revision).toBe(1);
    tx.commit(p2);
    expect(tx.state).toEqual({ count: 7 });
    expect(tx.trace).toEqual(["inc", "inc"]);

    expect(() => tx.preview("bad")).toThrow(
      /FAIL \[invariant\] non_negative[\s\S]*1\. "inc"[\s\S]*2\. "inc"[\s\S]*3\. "bad"/
    );
    expect(tx.state).toEqual({ count: 7 });

    // Replaying trace from init reproduces the committed state
    const replayRunner = model.actor({ init: { count: 5 } });
    for (const ev of tx.trace) {
      replayRunner.step(ev);
    }
    expect(replayRunner.state).toEqual(tx.state);

    // Stale preview must be rejected by commit, and rollback must clear trace history
    const stale = tx.preview("dec");
    tx.rollback(prev);
    expect(tx.state).toEqual({ count: 5 });
    expect(tx.trace).toEqual([]);
    expect(() => tx.commit(stale)).toThrow(/stale Preview/);

    // Preview from a different Actor (even at matching revision 0) must be rejected
    const r1 = model.actor({ init: { count: 5 } });
    const r2 = model.actor({ init: { count: 5 } });
    const foreignPreview = r1.preview("inc");
    expect(() => r2.commit(foreignPreview)).toThrow(/different Actor/);
    expect(r2.state).toEqual({ count: 5 });
    expect(r2.trace).toEqual([]);

    // Post-rollback steps and violations must only contain post-rollback events
    tx.step("dec");
    expect(tx.trace).toEqual(["dec"]);
    expect(() => tx.preview("bad")).toThrow(
      /FAIL \[invariant\] non_negative[\s\S]*trace \(2 steps\):[\s\S]*1\. "dec"[\s\S]*2\. "bad"/
    );

    // historyLimit is respected by commit
    const boundedTx = model.actor({ init: { count: 5 }, historyLimit: 1 });
    boundedTx.commit(boundedTx.preview("inc"));
    boundedTx.commit(boundedTx.preview("dec"));
    expect(boundedTx.trace).toEqual(["dec"]);

    expect(() => tx.validate({ count: 0 })).not.toThrow();
    expect(() => tx.validate({ count: -1 })).toThrow(/FAIL \[invariant\] non_negative/);

    // Like Rust, an actor skips rule checks unless asked: `checkRules` defaults to false
    const unchecked = model.actor();
    expect(unchecked.preview("bad").next).toEqual({ count: -1 });
    expect(unchecked.step("bad").state).toEqual({ count: -1 });
  });

  test("transition returning null skips state change, checks post rules, and rejects undefined", () => {
    const model = new Machine({
      init: { phase: "open", n: 0 },
      transition: (s, ev) => {
        if (s.phase === "open" && ev === "inc" && s.n < 2) {
          return [{ phase: "open", n: s.n + 1 }, ["inc_fx"]];
        }
        if (s.phase === "open" && ev === "close") {
          return [{ phase: "closed", n: s.n }, []];
        }
        return null;
      },
      events: () => ["inc", "close", "ignored"],
      phase: (s) => s.phase,
      terminal: (s) => s.phase === "closed",
    }).invariant("bounded", (s) => s.n <= 2);

    const rep = model.verify(100);
    expect(rep.ok).toBe(true);
    expect(rep.exhaustive).toBe(true);
    expect(rep.statesExplored).toBe(6);
    expect(rep.transitionsExplored).toBe(5);

    const actor = model.actor();
    expect(actor.step("ignored")).toEqual({
      accepted: false,
      state: { phase: "open", n: 0 },
      effects: [],
    });
    expect(actor.step("inc")).toEqual({
      accepted: true,
      state: { phase: "open", n: 1 },
      effects: ["inc_fx"],
    });

    // Soundness: post rules still run when transition returns null
    const strict = model.post(
      "must_handle_ignored",
      (prev, ev, next) => ev !== "ignored" || next !== prev
    );
    const failRep = strict.verify(100);
    expect(failRep.ok).toBe(false);
    expect(failRep.violation?.kind).toBe("post");
    expect(failRep.violation?.rule).toBe("must_handle_ignored");
    expect(() => strict.actor({ checkRules: true }).step("ignored")).toThrow(/FAIL \[post\] must_handle_ignored/);

    // Soundness: returning undefined MUST throw (never silently treated as rejection)
    const buggyUndef = new Machine({
      init: 0,
      transition: (_s, _ev) => undefined as unknown as [number, never[]],
      events: () => ["go"],
      phase: (s) => String(s),
    });
    expect(() => buggyUndef.verify(10)).toThrow(TypeError);
    expect(() => buggyUndef.actor().step("go")).toThrow(TypeError);
  });

  test("sparse array holes and explicit undefined are distinct states", () => {
    for (const len of [1, 2, 3]) {
      const holes = new Array<undefined>(len);
      const explicit = new Array<undefined>(len).fill(undefined);
      const m = new Machine<undefined[], string>({
        init: holes,
        transition: (s) => [0 in s ? s : explicit, []],
        events: () => ["fill"],
      });
      // Colliding encodings would dedupe `explicit` into `holes` and report 1 state.
      expect(m.verify({ fuzz: false }).statesExplored).toBe(2);
    }
  });

  test("canonicalize preserves Set and Map insertion order", () => {
    const model = new Machine({
      init: new Set<string>(),
      transition: (s, ev: string) => {
        if (s.has(ev)) return null;
        const next = new Set(s);
        next.add(ev);
        return [next, []];
      },
      events: () => ["a", "b"],
      phase: (s) => Array.from(s).join(","),
    });
    // States: {}, {a}, {b}, {a,b}, {b,a} => 5 distinct states (NOT 4!)
    const rep = model.verify(100);
    expect(rep.ok).toBe(true);
    expect(rep.exhaustive).toBe(true);
    expect(rep.statesExplored).toBe(5);
  });

  test("empty_exploration lint fires in default batched BFS without stateKey", () => {
    const emptyModel = new Machine({
      init: "idle",
      transition: (s) => [s, []],
      events: () => [],
      phase: (s) => s,
    });
    const rep = emptyModel.verify(100);
    expect(rep.ok).toBe(true);
    expect(rep.transitionsExplored).toBe(0);
    expect(rep.hasLints).toBe(true);
    expect(rep.lints.map((w) => w.rule)).toEqual(["empty_exploration"]);
    expect(() => rep.assertOk()).toThrow(/empty_exploration/);

    // Terminal initial state must NOT emit empty_exploration
    const termModel = new Machine({
      init: "done",
      transition: (s) => [s, []],
      events: () => [],
      phase: (s) => s,
      terminal: (s) => s === "done",
    });
    const termRep = termModel.verify(100);
    expect(termRep.ok).toBe(true);
    expect(termRep.hasLints).toBe(false);
    expect(() => termRep.assertOk()).not.toThrow();
  });

  test("canonicalize preserves JS object insertion order", () => {
    const model = new Machine({
      init: {} as Record<string, number | boolean>,
      transition: (s, ev: string) => {
        if (ev === "ab") return [{ a: 1, b: 1 }, []];
        if (ev === "ba") return [{ b: 1, a: 1 }, []];
        if (ev === "boom") {
          const keys = Object.keys(s);
          if (keys.length === 2 && keys[0] === "b" && keys[1] === "a") {
            return [{ boom: true }, []];
          }
          return [s, []];
        }
        return [s, []];
      },
      events: () => ["ab", "ba", "boom"],
      phase: (s) => ("boom" in s ? "boom" : "ok"),
    }).invariant("no_boom", (s) => !("boom" in s));

    const rep = model.verify(100);
    expect(rep.ok).toBe(false);
    expect(rep.violation?.rule).toBe("no_boom");
    expect(rep.violation?.trace).toEqual(["ba", "boom"]);
  });

  test("transition mutating input state in place throws TypeError", () => {
    const mutatingTransition = (s: number[], e: number): [number[], never[]] => {
      s[e] += 1;
      return [s, []];
    };

    // 1. Batched fast path
    const fastModel = new Machine({
      init: [0, 0],
      transition: mutatingTransition,
      events: () => [0, 1],
      phase: (s) => `${s[0]},${s[1]}`,
    }).invariant("bounded", (s) => s[0] < 5 && s[1] < 5);

    expect(() => fastModel.verify(100)).toThrow(/mutated input state in place/);

    // 2. Rust BFS / keyed path
    const keyedModel = new Machine({
      init: [0, 0],
      transition: mutatingTransition,
      events: () => [0, 1],
      phase: (s) => `${s[0]},${s[1]}`,
      stateKey: (s) => `${s[0]},${s[1]}`,
    });

    expect(() => keyedModel.verify(100)).toThrow(/mutated input state in place/);
  });

  test("custom class instances (including #private fields and identical shapes) are rejected loudly", () => {
    class ClassA {
      x: number;
      constructor(x: number) {
        this.x = x;
      }
    }
    class ClassB {
      x: number;
      constructor(x: number) {
        this.x = x;
      }
    }
    class WithPrivate {
      #secret: number;
      x: number;
      constructor(x: number, secret: number) {
        this.x = x;
        this.#secret = secret;
      }
      getSecret(): number {
        return this.#secret;
      }
    }

    const sameShapeModel = new Machine<ClassA | ClassB, string>({
      init: new ClassA(1),
      transition: (_s, ev) => (ev === "b" ? [new ClassB(1), []] : null),
      events: () => ["b"],
      phase: () => "p",
    });
    expect(() => sameShapeModel.verify(100)).toThrow(TypeError);
    expect(() => sameShapeModel.verify(100)).toThrow(/custom class instance/);

    const privateFieldModel = new Machine<WithPrivate, string>({
      init: new WithPrivate(1, 0),
      transition: (s, ev) =>
        ev === "bump" ? [new WithPrivate(s.x, s.getSecret() + 1), []] : null,
      events: () => ["bump"],
      phase: () => "p",
    });
    expect(() => privateFieldModel.verify(100)).toThrow(TypeError);
    expect(() => privateFieldModel.verify(100)).toThrow(/custom class instance/);

    // Built-in RegExp and typed arrays continue to canonicalize cleanly
    const builtinModel = new Machine({
      init: { re: /abc/i, bytes: new Uint8Array([1, 2]) },
      transition: (s, ev: string) =>
        ev === "flip"
          ? [{ re: /abc/g, bytes: new Uint8Array([1, 3]) }, []]
          : null,
      events: () => ["flip"],
      phase: (s) => s.re.flags,
    });
    const rep = builtinModel.verify(100).assertOk();
    expect(rep.statesExplored).toBe(2);
  });

  test("fast-path shrinking respects enabled events (arm -> fire)", () => {
    const model = new Machine<string, string>({
      init: "safe",
      transition: (s, ev) => {
        if (s === "safe" && ev === "arm") return ["armed", []];
        if (ev === "fire") return ["exploded", []];
        return null;
      },
      events: (s) => {
        if (s === "safe") return ["arm"];
        if (s === "armed") return ["fire"];
        return [];
      },
      phase: (s) => s,
    }).invariant("no_explosion", (s) => s !== "exploded");

    const rep = model.verify(100);
    expect(rep.ok).toBe(false);
    expect(rep.violation?.rule).toBe("no_explosion");
    expect(rep.violation?.trace).toEqual(["arm", "fire"]);
  });

  test("maxDepth dead-end counting matches Rust BFS", () => {
    const model = new Machine<string, string>({
      init: "start",
      transition: (s, ev) => {
        if (s === "start" && ev === "to_leaf") return ["leaf", []];
        if (s === "start" && ev === "to_cont") return ["cont", []];
        if (s === "cont" && ev === "step") return ["next", []];
        return null;
      },
      events: (s) => {
        if (s === "start") return ["to_leaf", "to_cont"];
        if (s === "cont") return ["step"];
        return [];
      },
      phase: (s) => s,
    });

    const rep = model.verify({ maxStates: 100, maxDepth: 1 });
    expect(rep.ok).toBe(true);
    expect(rep.exhaustive).toBe(false);
    expect(rep.deadEndStates).toBe(1);
  });

  test("symbol-keyed plain object state throws TypeError instead of false pass", () => {
    const SECRET = Symbol("secret");
    const model = new Machine<Record<symbol, number>, string>({
      init: { [SECRET]: 0 },
      transition: (s, ev) => {
        if (ev === "inc") return [{ [SECRET]: s[SECRET] + 1 }, []];
        return null;
      },
      events: ["inc"],
    }).invariant("under_limit", (s) => s[SECRET] < 2);

    expect(() => model.verify(100)).toThrow(TypeError);
    expect(() => model.verify(100)).toThrow(
      "symbol-keyed properties cannot be safely canonicalized; use string keys or a custom stateKey"
    );
  });

  test("allowPhaseTransitions matches Rust semantics on same-phase effect and rejected steps", () => {
    // Effect-emitting A -> A must fail when only [A -> B] is allowed (tuple form)
    const mEffectTuple = new Machine<string, string, string>({
      init: "A",
      transition: (s, ev) => {
        if (s === "A" && ev === "emit") return ["A", ["ping"]];
        if (s === "A" && ev === "go") return ["B", []];
        return null;
      },
      events: (s) => (s === "A" ? ["emit", "go"] : []),
      phase: (s) => s,
    }).allowPhaseTransitions([["A", "B"]]);
    const repEffectTuple = mEffectTuple.verify(100);
    expect(repEffectTuple.ok).toBe(false);
    expect(repEffectTuple.violation?.kind).toBe("post");
    expect(repEffectTuple.violation?.rule).toBe("allow_phase_transitions");
    expect(repEffectTuple.violation?.trace).toEqual(["emit"]);

    // Effect-emitting A -> A must also fail in predicate form
    const mEffectPred = new Machine<string, string, string>({
      init: "A",
      transition: (s, ev) => {
        if (s === "A" && ev === "emit") return ["A", ["ping"]];
        if (s === "A" && ev === "go") return ["B", []];
        return null;
      },
      events: (s) => (s === "A" ? ["emit", "go"] : []),
      phase: (s) => s,
    }).allowPhaseTransitions((from, to) => from === "A" && to === "B");
    const repEffectPred = mEffectPred.verify(100);
    expect(repEffectPred.ok).toBe(false);
    expect(repEffectPred.violation?.rule).toBe("allow_phase_transitions");

    // Rejected event in A (returns null -> post sees A -> A) must fail when only [A -> B] is allowed
    const mRejectTuple = new Machine<string, string>({
      init: "A",
      transition: (s, ev) => (s === "A" && ev === "go" ? ["B", []] : null),
      events: (s) => (s === "A" ? ["noop", "go"] : []),
      phase: (s) => s,
    }).allowPhaseTransitions([["A", "B"]]);
    const repRejectTuple = mRejectTuple.verify(100);
    expect(repRejectTuple.ok).toBe(false);
    expect(repRejectTuple.violation?.kind).toBe("post");
    expect(repRejectTuple.violation?.rule).toBe("allow_phase_transitions");
    expect(repRejectTuple.violation?.trace).toEqual(["noop"]);

    // Rejected event in A must also fail in predicate form
    const mRejectPred = new Machine<string, string>({
      init: "A",
      transition: (s, ev) => (s === "A" && ev === "go" ? ["B", []] : null),
      events: (s) => (s === "A" ? ["noop", "go"] : []),
      phase: (s) => s,
    }).allowPhaseTransitions((from, to) => from === "A" && to === "B");
    const repRejectPred = mRejectPred.verify(100);
    expect(repRejectPred.ok).toBe(false);
    expect(repRejectPred.violation?.rule).toBe("allow_phase_transitions");
  });

  test("numeric phases work cleanly with transitions map", () => {
    const model = new Machine<number, string, never, undefined, number>({
      init: 0,
      phases: [0, 1],
      phase: (s) => s,
      terminal: (s) => s === 1,
      events: ["advance"],
      transitions: {
        0: (_s, ev) => (ev === "advance" ? [1, []] : null),
        1: () => null,
      },
    }).requirePhases([0, 1]);

    const rep = model.verify(100).assertOk();
    expect(rep.statesExplored).toBe(2);

    // Unknown numeric phase in transitions map still throws
    expect(
      () =>
        new Machine<number, string, never, undefined, number>({
          init: 0,
          phases: [0, 1],
          phase: (s) => s,
          events: ["advance"],
          transitions: {
            0: () => [1, []],
            2: () => null,
          },
        })
    ).toThrow("unknown phase '2'");
  });

  test("verify validates maxStates and maxDepth and throws RangeError on invalid values", () => {
    const model = new Machine<number, string>({
      init: 0,
      transition: (s) => [s, []],
      events: ["noop"],
    });

    expect(() => model.verify(-1)).toThrow(RangeError);
    expect(() => model.verify(0)).toThrow(RangeError);
    expect(() => model.verify(2.9)).toThrow(RangeError);
    expect(() => model.verify(Number.NaN)).toThrow(RangeError);
    expect(() => model.verify(Number.POSITIVE_INFINITY)).toThrow(RangeError);
    expect(() => model.verify({ maxStates: 0, fuzz: false })).toThrow(RangeError);
    expect(() => model.verify({ maxStates: 10, maxDepth: -1 })).toThrow(RangeError);
    expect(() => model.verify({ maxStates: 10, maxDepth: 1.5 })).toThrow(RangeError);
    expect(() => model.graph(0)).toThrow(RangeError);
    expect(() => model.graph(-5)).toThrow(RangeError);
  });

  test("getNative wraps native load failure with friendly platform guidance", () => {
    const fs = require("node:fs");
    const os = require("node:os");
    const path = require("node:path");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "spectre-native-test-"));
    try {
      fs.copyFileSync(path.join(__dirname, "..", "index.js"), path.join(tmpDir, "index.js"));
      fs.mkdirSync(path.join(tmpDir, "core"));
      for (const f of ["machine.js", "system.js", "smt.js"]) {
        fs.copyFileSync(path.join(__dirname, "..", "core", f), path.join(tmpDir, "core", f));
      }
      fs.mkdirSync(path.join(tmpDir, "util"));
      for (const f of ["network.js", "concurrency.js"]) {
        fs.copyFileSync(path.join(__dirname, "..", "util", f), path.join(tmpDir, "util", f));
      }
      fs.writeFileSync(path.join(tmpDir, "spectre_js.node"), "not a valid ELF/Mach-O binary");
      const proc = Bun.spawnSync(
        [
          process.execPath,
          "-e",
          `
            const { Machine } = require("./index.js");
            const m = new Machine({ init: 0, transition: (s) => [s, []], events: ["noop"] });
            try {
              m.verify(10);
              process.exit(2);
            } catch (err) {
              console.log(err.message);
            }
          `,
        ],
        { cwd: tmpDir }
      );
      expect(proc.exitCode).toBe(0);
      const msg = proc.stdout.toString();
      expect(msg).toMatch(/Linux x64/);
      expect(msg).toMatch(/macOS arm64/);
      expect(msg).toMatch(/Machine/);
      expect(msg).toMatch(/Actor/);
      expect(msg).toMatch(/replay/);

      // Platform-specific filename takes precedence over generic spectre_js.node
      const platformFilename = `spectre_js.${process.platform}-${process.arch}.node`;
      fs.writeFileSync(path.join(tmpDir, platformFilename), "not a valid platform binary");
      const proc2 = Bun.spawnSync(
        [
          process.execPath,
          "-e",
          `
            const { Machine } = require("./index.js");
            const m = new Machine({ init: 0, transition: (s) => [s, []], events: ["noop"] });
            try {
              m.verify(10);
              process.exit(2);
            } catch (err) {
              console.log(err.message);
            }
          `,
        ],
        { cwd: tmpDir }
      );
      expect(proc2.exitCode).toBe(0);
      expect(proc2.stdout.toString()).toContain(platformFilename);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("Actor.step and Actor.preview throw TypeError on in-place state mutation", () => {
    const model = new Machine<{ count: number }, string>({
      init: { count: 0 },
      transition: (s) => {
        s.count += 1;
        return [s, []];
      },
      events: ["inc"],
    });

    const r1 = model.actor();
    expect(() => r1.preview("inc")).toThrow(TypeError);
    expect(() => r1.preview("inc")).toThrow(/mutated input state in place/);

    const r2 = model.actor({ count: 0 });
    expect(() => r2.step("inc")).toThrow(TypeError);
    expect(() => r2.step("inc")).toThrow(/mutated input state in place/);
  });

  test("Actor onCommit rollback and pendingEffects resume after error/cancellation", async () => {
    interface BatchState {
      step: number;
      done: boolean;
    }
    type BatchEvent = "emit_two" | "finish";
    type BatchEffect = "eff1" | "eff2";

    const model = new Machine<BatchState, BatchEvent, BatchEffect>({
      init: { step: 0, done: false },
      transition(s, ev) {
        if (s.done) return null;
        if (ev === "emit_two") {
          return [{ step: s.step + 1, done: false }, ["eff1", "eff2"]];
        }
        if (ev === "finish") {
          return [{ step: s.step + 1, done: true }, []];
        }
        return null;
      },
      terminal: (s) => s.done,
    });

    // 1. onCommit failure leaves state untouched and skips handle
    const handled1: BatchEffect[] = [];
    const evs1: BatchEvent[] = ["emit_two"];
    const actor1 = model.actor({
      nextEvent: () => evs1.shift() ?? null,
      async onCommit() {
        throw new Error("tx failed");
      },
      handle(fx) {
        handled1.push(fx);
      },
    });
    await expect(actor1.run()).rejects.toThrow("tx failed");
    expect(actor1.state).toEqual({ step: 0, done: false });
    expect(actor1.pendingEffects).toEqual([]);
    expect(handled1).toEqual([]);

    // 2. onCommit runs before handle with exact (nextState, effects)
    const log: string[] = [];
    const evs2: BatchEvent[] = ["emit_two", "finish"];
    const actor2 = model.actor({
      nextEvent: () => evs2.shift() ?? null,
      onCommit(next, fx) {
        log.push(`commit:${next.step}:${fx.join(",")}`);
      },
      handle(fx) {
        log.push(`handle:${fx}`);
      },
    });
    const final2 = await actor2.run();
    expect(final2).toEqual({ step: 2, done: true });
    expect(actor2.pendingEffects).toEqual([]);
    expect(log).toEqual([
      "commit:1:eff1,eff2",
      "handle:eff1",
      "handle:eff2",
      "commit:2:",
    ]);

    // 3. Error / abort on eff1 preserves eff2 in pendingEffects for resume
    let failFirst = true;
    const handled3: BatchEffect[] = [];
    const evs3: BatchEvent[] = ["emit_two"];
    const actor3 = model.actor({
      nextEvent: () => evs3.shift() ?? null,
      async handle(fx) {
        if (failFirst && fx === "eff1") {
          failFirst = false;
          throw new Error("aborted eff1");
        }
        handled3.push(fx);
        return fx === "eff2" ? "finish" : undefined;
      },
    });
    await expect(actor3.run()).rejects.toThrow("aborted eff1");
    expect(actor3.state).toEqual({ step: 1, done: false });
    expect(actor3.pendingEffects).toEqual(["eff2"]);
    expect(handled3).toEqual([]);

    const final3 = await actor3.run();
    expect(final3).toEqual({ step: 2, done: true });
    expect(actor3.pendingEffects).toEqual([]);
    expect(handled3).toEqual(["eff2"]);
  });

  test("Actor preserves pendingEvents across errors/onCommit and guards concurrent run()", async () => {
    interface BatchState {
      step: number;
      done: boolean;
    }
    type BatchEvent = "emit_two" | "finish";
    type BatchEffect = "eff1" | "eff2";

    const model = new Machine<BatchState, BatchEvent, BatchEffect>({
      init: { step: 0, done: false },
      transition(s, ev) {
        if (s.done) return null;
        if (ev === "emit_two") {
          return [{ step: s.step + 1, done: false }, ["eff1", "eff2"]];
        }
        if (ev === "finish") {
          return [{ step: s.step + 1, done: true }, []];
        }
        return null;
      },
      terminal: (s) => s.done,
    });

    // 1. Follow-up event from eff1 survives eff2 failure in pendingEvents
    let failSecond = true;
    const evs1: BatchEvent[] = ["emit_two"];
    const actor1 = model.actor({
      nextEvent: () => evs1.shift() ?? null,
      async handle(fx) {
        if (failSecond && fx === "eff2") {
          failSecond = false;
          throw new Error("eff2 failed");
        }
        return fx === "eff1" ? "finish" : undefined;
      },
    });
    await expect(actor1.run()).rejects.toThrow("eff2 failed");
    expect(actor1.state).toEqual({ step: 1, done: false });
    expect(actor1.pendingEffects).toEqual([]);
    expect(actor1.pendingEvents).toEqual(["finish"]);

    const final1 = await actor1.run();
    expect(final1).toEqual({ step: 2, done: true });
    expect(actor1.pendingEvents).toEqual([]);

    // 2. Failed onCommit preserves triggering event in pendingEvents for retry
    let failCommit = true;
    const handled2: BatchEffect[] = [];
    const evs2: BatchEvent[] = ["emit_two"];
    const actor2 = model.actor({
      nextEvent: () => evs2.shift() ?? null,
      async onCommit() {
        if (failCommit) {
          failCommit = false;
          throw new Error("transient commit failure");
        }
      },
      handle(fx) {
        handled2.push(fx);
        return fx === "eff2" ? "finish" : undefined;
      },
    });
    await expect(actor2.run()).rejects.toThrow("transient commit failure");
    expect(actor2.state).toEqual({ step: 0, done: false });
    expect(actor2.pendingEvents).toEqual(["emit_two"]);

    const final2 = await actor2.run();
    expect(final2).toEqual({ step: 2, done: true });
    expect(actor2.pendingEvents).toEqual([]);
    expect(handled2).toEqual(["eff1", "eff2"]);

    // 3. Concurrent Actor.run() rejects with re-entrancy error
    let releaseHandle!: () => void;
    let notifyEntered!: () => void;
    const entered = new Promise<void>((resolve) => {
      notifyEntered = resolve;
    });
    const gate = new Promise<void>((resolve) => {
      releaseHandle = resolve;
    });
    const evs3: BatchEvent[] = ["emit_two"];
    const actor3 = model.actor({
      nextEvent: () => evs3.shift() ?? null,
      async handle(fx) {
        if (fx === "eff1") {
          notifyEntered();
          await gate;
        }
        return fx === "eff2" ? "finish" : undefined;
      },
    });

    const firstRun = actor3.run();
    await entered;
    await expect(actor3.run()).rejects.toThrow("Actor.run() is already in progress");

    releaseHandle();
    const final3 = await firstRun;
    expect(final3).toEqual({ step: 2, done: true });
  });

  test("Actor preserves all follow-up events when maxEffectSteps is exceeded", async () => {
    interface SumState {
      total: number;
      processed: number[];
    }

    const model = new Machine<SumState, number, string>({
      init: { total: 0, processed: [] },
      transition(s, ev) {
        if (ev === 0) {
          return [s, ["emit_batch"]];
        }
        return [
          { total: s.total + ev, processed: [...s.processed, ev] },
          [],
        ];
      },
    });

    const events: number[] = [0];
    const actor = model.actor(
      {
        nextEvent: () => events.shift() ?? null,
        handle(fx) {
          return fx === "emit_batch" ? [1, 2, 3, 4, 5] : [];
        },
      },
      { maxEffectSteps: 2 }
    );

    await expect(actor.run()).rejects.toThrow(/maxEffectSteps \(2\) exceeded/);
    expect(actor.pendingEvents).toEqual([1, 2, 3, 4, 5]);

    const finalState = await actor.run();
    expect(finalState).toEqual({ total: 15, processed: [1, 2, 3, 4, 5] });
    expect(actor.pendingEvents).toEqual([]);
  });

  test("native addon resolution detects musl vs glibc and follows platform candidate order", () => {
    const internalNative = (
      require("../index.js") as Record<
        symbol,
        {
          isMusl: (env?: Record<string, unknown>) => boolean;
          getNativeCandidates: (
            env?: Record<string, unknown>
          ) => Array<{ path: string; useDlopen: boolean }>;
          resolveNativeCandidate: (
            env?: Record<string, unknown>
          ) => { path: string; useDlopen: boolean } | null;
        }
      >
    )[Symbol.for("spectre.internal.native")];

    expect(internalNative).toBeDefined();

    // Non-Linux platforms are never musl
    expect(internalNative.isMusl({ platform: "darwin" })).toBe(false);
    expect(internalNative.isMusl({ platform: "win32" })).toBe(false);

    // Linux glibc detected via process.report header
    expect(
      internalNative.isMusl({
        platform: "linux",
        getReport: () => ({ header: { glibcVersionRuntime: "2.39" } }),
        existsSync: () => true,
      })
    ).toBe(false);

    // Linux musl detected via missing glibcVersionRuntime in process.report header
    expect(
      internalNative.isMusl({
        platform: "linux",
        getReport: () => ({ header: {} }),
        existsSync: () => false,
      })
    ).toBe(true);

    // Fallback to /etc/alpine-release when process.report is unavailable or throws
    expect(
      internalNative.isMusl({
        platform: "linux",
        getReport: () => {
          throw new Error("report disabled");
        },
        existsSync: (p: string) => p === "/etc/alpine-release",
      })
    ).toBe(true);
    expect(
      internalNative.isMusl({
        platform: "linux",
        getReport: null,
        existsSync: () => false,
      })
    ).toBe(false);

    // Candidate order on Linux musl (x64 & arm64)
    const muslX64 = internalNative
      .getNativeCandidates({
        platform: "linux",
        arch: "x64",
        baseDir: "/pkg",
        getReport: () => ({ header: {} }),
      })
      .map((c) => path.relative("/pkg", c.path));
    expect(muslX64).toEqual([
      "spectre_js.linux-x64-musl.node",
      "spectre_js.linux-x64.node",
      "spectre_js.node",
      path.join("target", "release", "libspectre_js.so"),
      path.join("target", "debug", "libspectre_js.so"),
    ]);

    const muslArm64 = internalNative
      .getNativeCandidates({
        platform: "linux",
        arch: "arm64",
        baseDir: "/pkg",
        getReport: () => ({ header: {} }),
      })
      .map((c) => path.relative("/pkg", c.path));
    expect(muslArm64.slice(0, 3)).toEqual([
      "spectre_js.linux-arm64-musl.node",
      "spectre_js.linux-arm64.node",
      "spectre_js.node",
    ]);

    // Candidate order on Linux glibc (x64 & arm64)
    const glibcX64 = internalNative
      .getNativeCandidates({
        platform: "linux",
        arch: "x64",
        baseDir: "/pkg",
        getReport: () => ({ header: { glibcVersionRuntime: "2.39" } }),
      })
      .map((c) => path.relative("/pkg", c.path));
    expect(glibcX64).toEqual([
      "spectre_js.linux-x64-gnu.node",
      "spectre_js.linux-x64.node",
      "spectre_js.node",
      path.join("target", "release", "libspectre_js.so"),
      path.join("target", "debug", "libspectre_js.so"),
    ]);

    // Candidate order on macOS arm64 & Windows x64
    const darwinArm64 = internalNative
      .getNativeCandidates({
        platform: "darwin",
        arch: "arm64",
        baseDir: "/pkg",
      })
      .map((c) => path.relative("/pkg", c.path));
    expect(darwinArm64).toEqual([
      "spectre_js.darwin-arm64.node",
      "spectre_js.node",
      path.join("target", "release", "libspectre_js.dylib"),
      path.join("target", "debug", "libspectre_js.dylib"),
    ]);

    const winX64 = internalNative
      .getNativeCandidates({
        platform: "win32",
        arch: "x64",
        baseDir: "/pkg",
      })
      .map((c) => path.relative("/pkg", c.path));
    expect(winX64).toEqual([
      "spectre_js.win32-x64.node",
      "spectre_js.node",
      path.join("target", "release", "spectre_js.dll"),
      path.join("target", "debug", "spectre_js.dll"),
    ]);

    // Real filesystem resolution: musl prefers -musl.node while glibc ignores -musl.node and picks .node
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "spectre-native-test-"));
    try {
      const muslFile = path.join(tmpDir, "spectre_js.linux-x64-musl.node");
      const glibcFile = path.join(tmpDir, "spectre_js.linux-x64.node");
      fs.writeFileSync(muslFile, "");
      fs.writeFileSync(glibcFile, "");

      const muslResolved = internalNative.resolveNativeCandidate({
        platform: "linux",
        arch: "x64",
        baseDir: tmpDir,
        getReport: () => ({ header: {} }),
      });
      expect(muslResolved).toEqual({ path: muslFile, useDlopen: false });

      const glibcResolved = internalNative.resolveNativeCandidate({
        platform: "linux",
        arch: "x64",
        baseDir: tmpDir,
        getReport: () => ({ header: { glibcVersionRuntime: "2.39" } }),
      });
      expect(glibcResolved).toEqual({ path: glibcFile, useDlopen: false });

      // When -gnu.node is also present on glibc, -gnu.node takes precedence over plain linux-x64.node
      const gnuFile = path.join(tmpDir, "spectre_js.linux-x64-gnu.node");
      fs.writeFileSync(gnuFile, "");
      const gnuResolved = internalNative.resolveNativeCandidate({
        platform: "linux",
        arch: "x64",
        baseDir: tmpDir,
        getReport: () => ({ header: { glibcVersionRuntime: "2.39" } }),
      });
      expect(gnuResolved).toEqual({ path: gnuFile, useDlopen: false });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("postAccepted skips rejected null transitions and checks accepted ones", () => {
    type S = { n: number };
    type E = "rejected" | "accept";
    const transition = (s: S, ev: E): [S, string[]] | null => {
      if (ev === "rejected") return null;
      return s.n < 2 ? [{ n: s.n + 1 }, ["step"]] : null;
    };

    // Regular `post` runs on rejected `null` transitions too and fails when asserting progress.
    const regularPostReport = new Machine<S, E, string>({
      init: { n: 0 },
      transition,
      events: () => ["rejected", "accept"],
      phase: (s) => (s.n >= 2 ? "done" : "active"),
    })
      .post("must_advance", (prev, _ev, next) => next.n > prev.n)
      .verify();
    expect(regularPostReport.ok).toBe(false);
    expect(regularPostReport.violation?.kind).toBe("post");
    expect(regularPostReport.violation?.rule).toBe("must_advance");

    // `postAccepted` skips rejected `null` transitions -> passes!
    const passReport = new Machine<S, E, string>({
      init: { n: 0 },
      transition,
      events: () => ["rejected", "accept"],
      phase: (s) => (s.n >= 2 ? "done" : "active"),
    })
      .postAccepted("must_advance_when_accepted", (prev, _ev, next) => next.n > prev.n)
      .verify();
    expect(passReport.ok).toBe(true);
    expect(passReport.statesExplored).toBe(3);

    // `postAccepted` fails when an accepted transition violates it (batched BFS).
    const failModel = new Machine<S, E, string>({
      init: { n: 0 },
      transition,
      events: () => ["rejected", "accept"],
      phase: (s) => (s.n >= 2 ? "done" : "active"),
    }).postAccepted("no_reach_two", (_prev, _ev, next) => next.n < 2);

    const failReport = failModel.verify();
    expect(failReport.ok).toBe(false);
    expect(failReport.violation?.kind).toBe("post");
    expect(failReport.violation?.rule).toBe("no_reach_two");
    expect(failReport.statesExplored).toBeGreaterThan(0);
    expect(failReport.transitionsExplored).toBeGreaterThan(0);

    // Rust BFS path (triggered by `inPhase`) also enforces `postAccepted` and reports non-zero stats.
    const rustBfsFail = new Machine<S, E, string>({
      init: { n: 0 },
      transition,
      events: () => ["rejected", "accept"],
      phase: (s) => (s.n >= 2 ? "done" : "active"),
    })
      .inPhase("active", "non_neg", (s) => s.n >= 0)
      .postAccepted("no_reach_two", (_prev, _ev, next) => next.n < 2)
      .verify();
    expect(rustBfsFail.ok).toBe(false);
    expect(rustBfsFail.violation?.kind).toBe("post");
    expect(rustBfsFail.violation?.rule).toBe("no_reach_two");
    expect(rustBfsFail.statesExplored).toBeGreaterThan(0);
    expect(rustBfsFail.transitionsExplored).toBeGreaterThan(0);

    // Actor also skips `postAccepted` on rejected `null` steps and enforces it on accepted steps.
    const runner = failModel.actor({ checkRules: true });
    runner.step("rejected");
    runner.step("accept");
    expect(() => runner.step("accept")).toThrow(/FAIL \[post\] no_reach_two/);
  });

  test("failing VerifyReport reports accurate non-zero statesExplored and transitionsExplored", () => {
    const report = new Machine<{ n: number }, "inc">({
      init: { n: 0 },
      transition: (s, _ev) => [{ n: s.n + 1 }, []],
      events: () => ["inc"],
      phase: (s) => (s.n === 0 ? "zero" : "pos"),
    })
      .invariant("max_two", (s) => s.n <= 2)
      .verify();

    expect(report.ok).toBe(false);
    expect(report.violation?.rule).toBe("max_two");
    expect(report.statesExplored).toBe(3);
    expect(report.transitionsExplored).toBe(2);
    expect(report.phasesReached).toBe(2);
  });

  test("Actor run() guards against concurrent sync mutation, drops failing events, and rollback clears queues", async () => {
    const machine = new Machine<
      { n: number; done: boolean },
      "inc" | "noop" | "bad" | "finish",
      "e1" | "e2"
    >({
      init: { n: 0, done: false },
      transition(s, ev) {
        if (ev === "noop") return null;
        if (ev === "inc") return [{ n: s.n + 1, done: false }, ["e1", "e2"]];
        return [{ n: s.n, done: true }, []];
      },
      events: ["inc", "noop", "bad", "finish"],
      phase: (s) => (s.done ? "done" : "open"),
      terminal: (s) => s.done,
    }).pre("no_bad", (_s, ev) => ev !== "bad");

    // 1. Rule violation during run() drops offending event so later run() proceeds
    const queue: Array<"inc" | "noop" | "bad" | "finish"> = [
      "bad",
      "noop",
      "finish",
    ];
    const actor = machine.actor(
      {
        nextEvent: () => queue.shift() ?? null,
        handle: () => {},
      },
      { checkRules: true }
    );
    await expect(actor.run()).rejects.toThrow(/FAIL \[pre\] no_bad/);
    expect(actor.pendingEvents).toEqual([]);
    const finalState = await actor.run();
    expect(finalState.done).toBe(true);
    expect(actor.trace).toEqual(["noop", "finish"]);

    // 2. step/commit/rollback are rejected while run() is in progress
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let enteredResolve!: () => void;
    const entered = new Promise<void>((resolve) => {
      enteredResolve = resolve;
    });
    let sent = false;
    const guarded = machine.actor({
      async nextEvent() {
        if (sent) return null;
        sent = true;
        enteredResolve();
        await gate;
        return "finish";
      },
      handle: () => {},
    });
    const running = guarded.run();
    await entered;
    expect(() => guarded.step("inc")).toThrow(/while run\(\) is in progress/);
    expect(() => guarded.rollback({ n: 0, done: false })).toThrow(
      /while run\(\) is in progress/
    );
    release();
    await running;

    // 3. rollback() clears pendingEffects and pendingEvents
    let sentRb = false;
    const rb = machine.actor({
      nextEvent() {
        if (sentRb) return null;
        sentRb = true;
        return "inc";
      },
      handle(fx) {
        if (fx === "e1") throw new Error("boom");
      },
    });
    await expect(rb.run()).rejects.toThrow(/boom/);
    expect(rb.pendingEffects).toEqual(["e2"]);
    rb.rollback({ n: 0, done: false });
    expect(rb.pendingEffects).toEqual([]);
    expect(rb.pendingEvents).toEqual([]);
  });

  test("assume skips out-of-bounds events, records report.assumptions, and respects reachability & fuzzing", () => {
    type Meter = { level: number; done: boolean };
    type MeterEvent = { type: "add"; delta: number } | { type: "finish" };

    const transition = (s: Meter, ev: MeterEvent): [Meter, never[]] | null => {
      if (s.done) return null;
      if (ev.type === "add") return [{ level: s.level + ev.delta, done: false }, []];
      return [{ level: s.level, done: true }, []];
    };
    const events: MeterEvent[] = [
      { type: "add", delta: 1 },
      { type: "add", delta: 100 },
      { type: "finish" },
    ];
    const init: Meter = { level: 0, done: false };

    // Without assume, delta=100 breaks bounded_level.
    const base = new Machine<Meter, MeterEvent, never>({
      init,
      transition,
      events,
      phase: (s) => (s.done ? "done" : "open"),
      terminal: (s) => s.done,
    }).invariant("bounded_level", (s) => s.level <= 3);
    expect(base.verify(100).ok).toBe(false);

    // Batched BFS path with assume: skipped events never reach pre/post.
    const batched = new Machine<Meter, MeterEvent, never>({
      init,
      transition,
      events,
      phase: (s) => (s.done ? "done" : "open"),
      terminal: (s) => s.done,
    })
      .assume("small_step", (_s, ev) => !(ev.type === "add" && ev.delta > 1))
      .assume("below_cap", (s, ev) => ev.type !== "add" || s.level < 3)
      .pre("never_sees_big_add", (_s, ev) => !(ev.type === "add" && ev.delta > 1))
      .post(
        "post_never_sees_big_add",
        (_p, ev) => !(ev.type === "add" && ev.delta > 1)
      )
      .invariant("bounded_level", (s) => s.level <= 3);

    const rep = batched.verify(100).assertOk();
    expect(rep.assumptions).toEqual(["small_step", "below_cap"]);
    expect(rep.formatPretty()).toContain("Assumptions: small_step, below_cap");
    expect(rep.formatJson()).toContain('"assumptions":["small_step","below_cap"]');

    // Rust BFS fallback (canAlwaysReach) + fuzzing path.
    const rustPath = new Machine<Meter, MeterEvent, never>({
      init,
      transition,
      events,
      phase: (s) => (s.done ? "done" : "open"),
      terminal: (s) => s.done,
    })
      .assume("small_step", (_s, ev) => !(ev.type === "add" && ev.delta > 1))
      .assume("below_cap", (s, ev) => ev.type !== "add" || s.level < 3)
      .invariant("bounded_level", (s) => s.level <= 3)
      .canAlwaysReach("can_finish", (s) => s.done)
      .warnDeadEnds();

    const rustRep = rustPath.verify(100).assertOk();
    expect(rustRep.assumptions).toEqual(["small_step", "below_cap"]);

    const fuzzRep = rustPath.verify({
      maxStates: 0,
      fuzz: { iterations: 40, maxSteps: 12, rngSeed: 7 },
    });
    expect(fuzzRep.ok).toBe(true);
    expect(fuzzRep.assumptions).toEqual(["small_step", "below_cap"]);

    // Assuming away `finish` causes `canAlwaysReach("can_finish")` to fail.
    const blocked = new Machine<Meter, MeterEvent, never>({
      init,
      transition,
      events,
      phase: (s) => (s.done ? "done" : "open"),
      terminal: (s) => s.done,
    })
      .assume("no_finish", (_s, ev) => ev.type !== "finish")
      .assume("below_cap", (s, ev) => ev.type !== "add" || s.level < 2)
      .canAlwaysReach("can_finish", (s) => s.done);
    const blockedRep = blocked.verify(100);
    expect(blockedRep.ok).toBe(false);
    expect(blockedRep.assumptions).toEqual(["no_finish", "below_cap"]);
    expect(blockedRep.violation?.kind).toBe("reachability");
  });
});

// ---------------------------------------------------------------------------
// State identity: values that differ observably must never share one state
// ---------------------------------------------------------------------------

describe("state identity soundness", () => {
  test("RegExp.lastIndex is part of state identity", () => {
    // Seeded bug: each `scan` advances a sticky regex over the input. The states
    // differ only in `lastIndex`, so ignoring it merges them all into the initial
    // state and the scanner never appears to reach offset 3.
    const model = new Machine<{ re: RegExp }, string>({
      init: { re: /a/y },
      transition: (s, ev) => {
        if (ev !== "scan") return null;
        const re = new RegExp(s.re.source, s.re.flags);
        re.lastIndex = s.re.lastIndex;
        return re.test("aaa") ? [{ re }, []] : null;
      },
      events: ["scan"],
      phase: () => "scanning",
    }).invariant("never_consumes_whole_input", (s) => s.re.lastIndex < 3);

    const rep = model.verify(100);
    expect(rep.ok).toBe(false);
    expect(rep.violation?.rule).toBe("never_consumes_whole_input");
    expect(rep.violation?.trace).toEqual(["scan", "scan", "scan"]);

    const unconstrained = new Machine<{ re: RegExp }, string>({
      init: { re: /a/y },
      transition: (s, ev) => {
        if (ev !== "scan") return null;
        const re = new RegExp(s.re.source, s.re.flags);
        re.lastIndex = s.re.lastIndex;
        return re.test("aaa") ? [{ re }, []] : null;
      },
      events: ["scan"],
      phase: () => "scanning",
    });
    expect(unconstrained.verify(100).assertOk().statesExplored).toBe(4);
  });

  test("in-place RegExp.lastIndex mutation is detected", () => {
    const model = new Machine<{ re: RegExp }, string>({
      init: { re: /a/g },
      transition: (s) => {
        s.re.test("aaa"); // advances lastIndex on the input state
        return null;
      },
      events: ["scan"],
      phase: () => "p",
    });
    expect(() => model.verify(100)).toThrow(/mutated input state in place/);
  });

  test("null-prototype objects are distinct from plain objects", () => {
    // Seeded bug: `render` crashes only on a bag without inherited members
    // (`"toString" in bag` is true for `{}` and false for `Object.create(null)`).
    // If the stripped bag is merged with the initial `{}` it is never expanded, so
    // the crash that is only reachable from it stays hidden.
    type Bag = Record<string, number>;
    type St = { bag: Bag; crashed: boolean };
    const model = new Machine<St, string>({
      init: { bag: {}, crashed: false },
      transition: (s, ev) => {
        if (s.crashed) return null;
        const inherits = "toString" in s.bag;
        if (ev === "strip" && inherits) {
          return [{ bag: Object.create(null) as Bag, crashed: false }, []];
        }
        if (ev === "render" && !inherits) {
          return [{ bag: s.bag, crashed: true }, []];
        }
        return null;
      },
      events: ["strip", "render"],
      phase: (s) => (s.crashed ? "crashed" : "running"),
    }).invariant("render_never_crashes", (s) => !s.crashed);

    const rep = model.verify(100);
    expect(rep.ok).toBe(false);
    expect(rep.violation?.rule).toBe("render_never_crashes");
    expect(rep.violation?.trace).toEqual(["strip", "render"]);

    // Null-prototype objects with equal contents are still one state.
    const mk = (n: number): Bag => Object.assign(Object.create(null), { n });
    const counter = new Machine<Bag, string>({
      init: mk(0),
      transition: (s) => [mk((s.n + 1) % 3), []],
      events: ["tick"],
      phase: () => "p",
    });
    const ok = counter.verify(100).assertOk();
    expect(ok.exhaustive).toBe(true);
    expect(ok.statesExplored).toBe(3);
  });

  test("array expando properties are part of state identity", () => {
    // Seeded bug: the only thing that changes is a non-index own property on the
    // array. Dropping it makes every state look like the initial one.
    type Tagged = number[] & { budget?: number };
    const tagged = (budget: number): Tagged => Object.assign([1, 2], { budget });
    const model = new Machine<Tagged, string>({
      init: tagged(2),
      transition: (s, ev) =>
        ev === "spend" && (s.budget ?? 0) > 0 ? [tagged(s.budget! - 1), []] : null,
      events: ["spend"],
      phase: () => "p",
    }).invariant("budget_never_exhausted", (s) => (s.budget ?? 0) > 0);

    const rep = model.verify(100);
    expect(rep.ok).toBe(false);
    expect(rep.violation?.rule).toBe("budget_never_exhausted");
    expect(rep.violation?.trace).toEqual(["spend", "spend"]);

    // Shapes that must stay distinct from each other and from a bare array.
    const shapes: unknown[] = [
      [1, 2],
      Object.assign([1, 2], { budget: 1 }),
      Object.assign([1, 2], { budget: undefined }),
      Object.assign([1, 2], { other: 1 }),
      Object.assign([] as number[], { budget: 1 }),
      Object.assign([, 2] as number[], { budget: 1 }),
      Object.assign(["budget", 1], {}),
      { budget: 1 },
    ];
    const explorer = new Machine<{ i: number; v: unknown }, string>({
      init: { i: 0, v: shapes[0] },
      // Each shape is reached through its own event from the initial state.
      transition: (s, ev) =>
        s.i === 0 ? [{ i: 1, v: shapes[Number(ev)] }, []] : null,
      events: (s) => (s.i === 0 ? shapes.map((_, idx) => String(idx)) : []),
      phase: (s) => (s.i === 0 ? "start" : "picked"),
    });
    expect(explorer.verify(100).assertOk().statesExplored).toBe(1 + shapes.length);

    // Symbol-keyed array properties cannot be keyed, so they fail closed.
    const symModel = new Machine<number[], string>({
      init: Object.assign([1], { [Symbol("s")]: 1 }),
      transition: () => null,
      events: ["noop"],
    });
    expect(() => symModel.verify(100)).toThrow(/symbol-keyed properties/);
  });

  test("stateKey makes custom class states verifiable", () => {
    class Account {
      #balance: number;
      constructor(balance: number) {
        this.#balance = balance;
      }
      get balance(): number {
        return this.#balance;
      }
      withdraw(n: number): Account {
        return new Account(this.#balance - n);
      }
    }

    const build = () =>
      new Machine<Account, string>({
        init: new Account(3),
        transition: (s, ev) => (ev === "withdraw" ? [s.withdraw(1), []] : null),
        events: (s) => (s.balance > -2 ? ["withdraw"] : []),
        phase: (s) => (s.balance >= 0 ? "solvent" : "overdrawn"),
        stateKey: (s) => s.balance,
      });

    // Seeded bug: the #private balance goes negative after four withdrawals.
    const rep = build()
      .invariant("never_overdrawn", (s) => s.balance >= 0)
      .verify(100);
    expect(rep.ok).toBe(false);
    expect(rep.violation?.rule).toBe("never_overdrawn");
    expect(rep.violation?.trace).toEqual([
      "withdraw",
      "withdraw",
      "withdraw",
      "withdraw",
    ]);

    // Without the invariant: `stateKey` drives deduplication (3, 2, 1, 0, -1, -2).
    const ok = build().verify(100).assertOk();
    expect(ok.exhaustive).toBe(true);
    expect(ok.statesExplored).toBe(6);

    // Explicit seeds, graph extraction, and the Auto fuzz fallback all intern
    // concrete class states too.
    const seeded = build().verify({ seeds: [new Account(1), new Account(0)] });
    expect(seeded.ok).toBe(true);
    expect(seeded.statesExplored).toBe(4);
    expect(build().graph(100).phases.sort()).toEqual(["overdrawn", "solvent"]);
    const fuzzed = build()
      .invariant("never_overdrawn", (s) => s.balance >= 0)
      .verify({ maxStates: 2, fuzz: { iterations: 20, maxSteps: 16, rngSeed: 7 } });
    expect(fuzzed.ok).toBe(false);
    expect(fuzzed.violation?.rule).toBe("never_overdrawn");

    // Revisiting equal-keyed instances terminates: a cycle of fresh objects is
    // collapsed by `stateKey`, not by object identity.
    class Light {
      constructor(readonly on: boolean) {}
    }
    const cyclic = new Machine<Light, string>({
      init: new Light(false),
      transition: (s) => [new Light(!s.on), []],
      events: ["toggle"],
      phase: (s) => (s.on ? "on" : "off"),
      stateKey: (s) => s.on,
    });
    const cyc = cyclic.verify(100).assertOk();
    expect(cyc.exhaustive).toBe(true);
    expect(cyc.statesExplored).toBe(2);
  });

  test("stateKey on custom class states still detects in-place mutation", () => {
    class Counter {
      constructor(public n: number) {}
    }
    const model = new Machine<Counter, string>({
      init: new Counter(0),
      transition: (s) => {
        if (s.n >= 3) return null;
        s.n += 1;
        return [s, []];
      },
      events: ["inc"],
      phase: () => "p",
      stateKey: (s) => s.n,
    });
    expect(() => model.verify(100)).toThrow(/mutated input state in place/);
  });

  test("stateKey class states: mutating a field stateKey ignores is detected", () => {
    class Tagged {
      constructor(
        public n: number,
        public tag: string
      ) {}
    }
    const model = new Machine<Tagged, string>({
      init: new Tagged(0, "a"),
      transition: (s) => {
        s.tag = "b";
        return null;
      },
      events: ["poke"],
      phase: (s) => s.tag,
      stateKey: (s) => s.n,
    });
    expect(() => model.verify(100)).toThrow(/mutated input state in place/);
  });

  test("stateKey class states: uncanonicalizable members never merge distinct states", () => {
    // Seeded bug: one uncanonicalizable property (nested class instance, function,
    // symbol key) replaced the whole shape with a shared "?" so states that differ in
    // `tag` collapsed into one and the too-coarse `stateKey` went unreported.
    class Inner {
      constructor(readonly v: number) {}
    }
    const shared = new Inner(0);
    const fn = () => 0;
    const sym = Symbol("s");
    const variants: Array<(n: number, tag: string) => object> = [
      (n, tag) => Object.assign(Object.create({ kind: "nested" }), { n, tag, inner: shared }),
      (n, tag) => Object.assign(Object.create({ kind: "fn" }), { n, tag, fn }),
      (n, tag) => Object.assign(Object.create({ kind: "sym" }), { n, tag, [sym]: 1 }),
    ];
    for (const make of variants) {
      const build = (events: string[]) =>
        new Machine<any, string>({
          init: make(0, "x"),
          transition: (s, ev) => (s.n < 3 ? [make(s.n + 1, ev), []] : null),
          events,
          phase: (s) => s.tag,
          stateKey: (s) => s.n,
        });
      const rep = build(["x", "y"]).verify(100);
      expect(rep.lints.map((w) => w.rule)).toContain("state_key_soundness");
    }

    // Members that differ only by identity keep states apart ...
    class Holder {
      constructor(
        readonly n: number,
        readonly inner: Inner
      ) {}
    }
    const a = new Inner(1);
    const b = new Inner(2);
    const split = new Machine<Holder, string>({
      init: new Holder(0, a),
      transition: (s, ev) => (s.n < 2 ? [new Holder(s.n + 1, ev === "a" ? a : b), []] : null),
      events: ["a", "b"],
      phase: (s) => String(s.inner.v),
      stateKey: (s) => s.n,
    }).verify(100);
    expect(split.lints.map((w) => w.rule)).toContain("state_key_soundness");

    // ... while a fresh instance around the same members is still the same state.
    const stay = new Machine<Holder, string>({
      init: new Holder(0, a),
      transition: (s) => [new Holder(s.n, s.inner), []],
      events: ["stay"],
      phase: () => "p",
      stateKey: (s) => s.n,
    }).verify(100);
    expect(stay.exhaustive).toBe(true);
    expect(stay.statesExplored).toBe(1);
  });

  test("stateKey class states: nested class instances are keyed by their visible fields", () => {
    class Inner {
      constructor(public v: number) {}
    }
    class Outer {
      constructor(
        readonly n: number,
        readonly inner: Inner,
        readonly items: Map<string, Inner> = new Map()
      ) {}
    }
    // Seeded bug: a nested instance was keyed by reference only, so mutating one of
    // its public fields left the state's key unchanged and went undetected.
    const mutators: Array<(s: Outer) => void> = [
      (s) => void (s.inner.v += 1),
      (s) => void (s.items.get("k")!.v += 1),
    ];
    for (const mutate of mutators) {
      const model = new Machine<Outer, string>({
        init: new Outer(0, new Inner(0), new Map([["k", new Inner(0)]])),
        transition: (s) => {
          mutate(s);
          return null;
        },
        events: ["poke"],
        phase: () => "p",
        stateKey: (s) => s.n,
      });
      expect(() => model.verify(100)).toThrow(/mutated input state in place/);
    }

    // Fresh but equal nested instances are the same state ...
    const stay = new Machine<Outer, string>({
      init: new Outer(0, new Inner(0)),
      transition: (s) => [new Outer(s.n, new Inner(s.inner.v)), []],
      events: ["stay"],
      phase: () => "p",
      stateKey: (s) => s.n,
    }).verify(100);
    expect(stay.exhaustive).toBe(true);
    expect(stay.statesExplored).toBe(1);

    // ... while nested instances that differ in a field, or only in class, are not.
    class Other {
      constructor(public v: number) {}
    }
    const split = new Machine<any, string>({
      init: new Outer(0, new Inner(0)),
      transition: (s, ev) =>
        s.n < 2
          ? [new Outer(s.n + 1, ev === "other" ? new Other(0) : new Inner(ev === "one" ? 1 : 0)), []]
          : null,
      events: ["zero", "one", "other"],
      phase: (s) => `${s.inner.constructor.name}${s.inner.v}`,
      stateKey: (s) => s.n,
    }).verify(100);
    expect(split.lints.map((w) => w.rule)).toContain("state_key_soundness");

    // Members with hidden internal state (here a WeakMap) keep their identity.
    class Cache {
      constructor(
        readonly n: number,
        readonly seen: WeakMap<object, number>
      ) {}
    }
    const token = {};
    const hidden = new Machine<Cache, string>({
      init: new Cache(0, new WeakMap()),
      transition: (s, ev) =>
        s.n < 2
          ? [new Cache(s.n + 1, new WeakMap(ev === "mark" ? [[token, 1]] : [])), []]
          : null,
      events: ["mark", "skip"],
      phase: (s) => (s.seen.has(token) ? "marked" : "clean"),
      stateKey: (s) => s.n,
    }).verify(100);
    expect(hidden.lints.map((w) => w.rule)).toContain("state_key_soundness");
  });

  test("stateKey opaque arrays: expandos and holes are part of the shape", () => {
    const sym = Symbol("s");
    const make = (n: number, tag: string): any => {
      const arr: any = [n];
      arr[sym] = true; // symbol key: not structurally canonicalizable
      arr.tag = tag;
      return arr;
    };
    const rep = new Machine<any, string>({
      init: make(0, "x"),
      transition: (s, ev) => (s[0] < 3 ? [make(s[0] + 1, ev), []] : null),
      events: ["x", "y"],
      phase: (s) => s.tag,
      stateKey: (s) => s[0],
    }).verify(100);
    expect(rep.lints.map((w) => w.rule)).toContain("state_key_soundness");

    const sparse = (n: number, hole: boolean): any => {
      const arr: any = hole ? [n, , 1] : [n, undefined, 1];
      arr[sym] = true;
      return arr;
    };
    const holes = new Machine<any, string>({
      init: sparse(0, false),
      transition: (s, ev) => (s[0] < 3 ? [sparse(s[0] + 1, ev === "hole"), []] : null),
      events: ["hole", "full"],
      phase: (s) => (1 in s ? "full" : "hole"),
      stateKey: (s) => s[0],
    }).verify(100);
    expect(holes.lints.map((w) => w.rule)).toContain("state_key_soundness");
  });

  test("stateKey opaque arrays: non-enumerable elements are part of the shape", () => {
    // Seeded bug: a non-enumerable own index was skipped, so arrays differing only
    // in that element (or having a hole there) were interned as the same state.
    const sym = Symbol("s");
    const hidden = (n: number, kind: string): any => {
      const arr: any = kind === "hole" ? [n, , 1] : [n, undefined, 1];
      if (kind !== "hole") {
        Object.defineProperty(arr, 1, { value: kind, enumerable: false, configurable: true });
      }
      arr[sym] = true; // symbol key: not structurally canonicalizable
      return arr;
    };
    const run = (events: string[], phase: (s: any) => string) =>
      new Machine<any, string>({
        init: hidden(0, events[0]),
        transition: (s, ev) => (s[0] < 3 ? [hidden(s[0] + 1, ev), []] : null),
        events,
        phase,
        stateKey: (s) => s[0],
      }).verify(100);

    // Differ only in the value of the hidden element.
    const values = run(["a", "b"], (s) => s[1]);
    expect(values.lints.map((w) => w.rule)).toContain("state_key_soundness");
    // Hidden element vs. a real hole at the same index.
    const holes = run(["a", "hole"], (s) => (1 in s ? "full" : "hole"));
    expect(holes.lints.map((w) => w.rule)).toContain("state_key_soundness");
  });

  test("stateKey class states: nested Map / Set from another realm keep their contents", () => {
    // Seeded bug: members were walked only for `instanceof Map` / `Set`, which a
    // collection created in another realm fails, so its entries were dropped and
    // states differing only inside it were interned as one.
    const foreign = (kind: "Map" | "Set", ev: string): any =>
      vm.runInNewContext(
        kind === "Map" ? "(ev) => new Map([['k', { tag: ev }]])" : "(ev) => new Set([ev])"
      )(ev);
    class Holder {
      constructor(readonly n: number, readonly coll: any) {}
    }
    expect(foreign("Map", "a") instanceof Map).toBe(false);
    for (const kind of ["Map", "Set"] as const) {
      const read = (s: Holder): string =>
        kind === "Map" ? s.coll.get("k").tag : [...s.coll][0];
      const rep = new Machine<Holder, string>({
        init: new Holder(0, foreign(kind, "a")),
        transition: (s, ev) => (s.n < 3 ? [new Holder(s.n + 1, foreign(kind, ev)), []] : null),
        events: ["a", "b"],
        phase: read,
        stateKey: (s) => s.n,
      }).verify(100);
      expect(rep.lints.map((w) => w.rule)).toContain("state_key_soundness");
    }
  });

  test("stateKey class states: Symbol.toStringTag cannot hide internal state", () => {
    // Seeded bug: "has hidden state" was read off `Object.prototype.toString`, so a
    // WeakMap / Promise / Error tagged as `Object` lost its identity and two states
    // holding different ones merged.
    const KEY = {};
    const disguised = (ev: string): any => {
      const wm = new WeakMap([[KEY, ev]]);
      Object.defineProperty(wm, Symbol.toStringTag, { value: "Object" });
      return wm;
    };
    expect(Object.prototype.toString.call(disguised("a"))).toBe("[object Object]");
    class Holder {
      constructor(readonly n: number, readonly wm: WeakMap<object, string>) {}
    }
    const rep = new Machine<Holder, string>({
      init: new Holder(0, disguised("a")),
      transition: (s, ev) => (s.n < 3 ? [new Holder(s.n + 1, disguised(ev)), []] : null),
      events: ["a", "b"],
      phase: (s) => s.wm.get(KEY)!,
      stateKey: (s) => s.n,
    }).verify(100);
    expect(rep.lints.map((w) => w.rule)).toContain("state_key_soundness");
  });

  test("stateKey class states: shared nested objects are described once", () => {
    // Seeded bug: every route to a shared member re-described it, so a layered DAG
    // cost 2^depth walks (and a key of that size). 60 layers would never finish.
    class Layer {
      left: Layer | null;
      right: Layer | null;
      constructor(next: Layer | null, readonly n: number) {
        this.left = next;
        this.right = next;
      }
    }
    const dag = (n: number): Layer => {
      let layer = new Layer(null, n);
      for (let i = 0; i < 60; i++) layer = new Layer(layer, n);
      return layer;
    };
    const rep = new Machine<Layer, string>({
      init: dag(0),
      // `same` rebuilds an equal DAG: still the same state, not progress.
      transition: (s, ev) =>
        ev === "same" ? [dag(s.n), []] : s.n < 3 ? [dag(s.n + 1), []] : null,
      events: ["inc", "same"],
      phase: () => "p",
      stateKey: (s) => s.n,
    }).verify(100);
    expect(rep.exhaustive).toBe(true);
    expect(rep.statesExplored).toBe(4);
    expect(rep.lints.map((w) => w.rule)).not.toContain("state_key_soundness");
  });

  test("stateKey class states: cyclic states are interned without overflowing", () => {
    class Node {
      // Plain-object cycle first (used to recurse without bound), then a self-reference.
      box: { list: unknown[]; owner?: Node } = { list: [] };
      self: Node = this;
      constructor(readonly n: number) {
        this.box.list.push(this.box);
        this.box.owner = this;
      }
    }
    const rep = new Machine<Node, string>({
      init: new Node(0),
      transition: (s) => (s.n < 3 ? [new Node(s.n + 1), []] : null),
      events: ["inc"],
      phase: () => "p",
      stateKey: (s) => s.n,
    }).verify(100);
    expect(rep.exhaustive).toBe(true);
    expect(rep.statesExplored).toBe(4);
  });

  test("stateKey class states: a cycle through a non-enumerable array element terminates", () => {
    // Seeded bug: a separate cycle check skipped non-enumerable indices, called the
    // array acyclic, and then serialized it without bound.
    class Holder {
      list: unknown[] = [0];
      constructor(readonly n: number) {
        Object.defineProperty(this.list, 0, { value: this.list, enumerable: false });
      }
    }
    const rep = new Machine<Holder, string>({
      init: new Holder(0),
      transition: (s) => (s.n < 3 ? [new Holder(s.n + 1), []] : null),
      events: ["inc"],
      phase: () => "p",
      stateKey: (s) => s.n,
    }).verify(100);
    expect(rep.exhaustive).toBe(true);
    expect(rep.statesExplored).toBe(4);
  });

  test("stateKey class states: shared nested plain objects are described once", () => {
    // Seeded bug: plain members were serialized with no cache for shared nodes, so
    // a layered plain-object DAG cost 2^depth. 60 layers would never finish.
    type Layer = { left: Layer | null; right: Layer | null; n: number };
    const dag = (n: number): Layer => {
      let layer: Layer = { left: null, right: null, n };
      for (let i = 0; i < 60; i++) layer = { left: layer, right: layer, n };
      return layer;
    };
    class Holder {
      constructor(readonly n: number, readonly dag: Layer) {}
    }
    const rep = new Machine<Holder, string>({
      init: new Holder(0, dag(0)),
      transition: (s, ev) =>
        ev === "same"
          ? [new Holder(s.n, dag(s.n)), []]
          : s.n < 3
            ? [new Holder(s.n + 1, dag(s.n + 1)), []]
            : null,
      events: ["inc", "same"],
      phase: () => "p",
      stateKey: (s) => s.n,
    }).verify(100);
    expect(rep.exhaustive).toBe(true);
    expect(rep.statesExplored).toBe(4);
    expect(rep.lints.map((w) => w.rule)).not.toContain("state_key_soundness");
  });

  test("stateKey class states: own properties of a nested Map / Set are part of the shape", () => {
    // Seeded bug: nested Map / Set members were keyed by their entries alone, so
    // states differing only in a property set on the collection were interned as one.
    const sym = Symbol("tag");
    const tagged = (kind: string, key: string | symbol, ev: string): any =>
      Object.assign(kind === "Map" ? new Map([["k", 1]]) : new Set([1]), { [key]: ev });
    class Holder {
      constructor(readonly n: number, readonly coll: any) {}
    }
    for (const kind of ["Map", "Set"]) {
      for (const key of ["tag", sym]) {
        const rep = new Machine<Holder, string>({
          init: new Holder(0, tagged(kind, key, "a")),
          transition: (s, ev) =>
            s.n < 3 ? [new Holder(s.n + 1, tagged(kind, key, ev)), []] : null,
          events: ["a", "b"],
          phase: (s) => s.coll[key],
          stateKey: (s) => s.n,
        }).verify(100);
        expect(rep.lints.map((w) => w.rule)).toContain("state_key_soundness");
      }
    }
  });

  test("stateKey class states: a shared DAG above a cycle is described once", () => {
    // Seeded bug: shapes holding a back-reference were never cached, so every layer
    // of a DAG whose bottom is cyclic was re-described per route (2^60 here).
    type Layer = { left: Layer | null; right: Layer | null; n: number; self?: Layer };
    const dag = (n: number): Layer => {
      let layer: Layer = { left: null, right: null, n };
      layer.self = layer;
      for (let i = 0; i < 60; i++) layer = { left: layer, right: layer, n };
      return layer;
    };
    class Holder {
      constructor(readonly n: number, readonly dag: Layer) {}
    }
    const rep = new Machine<Holder, string>({
      init: new Holder(0, dag(0)),
      transition: (s, ev) =>
        ev === "same"
          ? [new Holder(s.n, dag(s.n)), []]
          : s.n < 3
            ? [new Holder(s.n + 1, dag(s.n + 1)), []]
            : null,
      events: ["inc", "same"],
      phase: () => "p",
      stateKey: (s) => s.n,
    }).verify(100);
    expect(rep.exhaustive).toBe(true);
    expect(rep.statesExplored).toBe(4);
    expect(rep.lints.map((w) => w.rule)).not.toContain("state_key_soundness");
  });

  test("stateKey class states: own properties of a nested Date / RegExp / typed array are part of the shape", () => {
    // Seeded bug: these members were keyed by their built-in payload alone, so
    // states differing only in a property set on them were interned as one.
    const sym = Symbol("tag");
    const make: Record<string, () => object> = {
      Date: () => new Date(0),
      RegExp: () => /x/g,
      Uint8Array: () => new Uint8Array([1, 2]),
      DataView: () => new DataView(new ArrayBuffer(2)),
    };
    class Holder {
      constructor(readonly n: number, readonly member: any) {}
    }
    for (const kind of Object.keys(make)) {
      for (const key of ["tag", sym]) {
        const tagged = (ev: string) => Object.assign(make[kind](), { [key]: ev });
        const rep = new Machine<Holder, string>({
          init: new Holder(0, tagged("a")),
          transition: (s, ev) => (s.n < 3 ? [new Holder(s.n + 1, tagged(ev)), []] : null),
          events: ["a", "b"],
          phase: (s) => s.member[key],
          stateKey: (s) => s.n,
        }).verify(100);
        expect(rep.lints.map((w) => w.rule)).toContain("state_key_soundness");
      }
      // The payload still counts, and a fresh equal member is still the same state.
      const plain = new Machine<Holder, string>({
        init: new Holder(0, make[kind]()),
        transition: (s) => (s.n < 3 ? [new Holder(s.n + 1, make[kind]()), []] : null),
        events: ["inc"],
        phase: () => "p",
        stateKey: (s) => s.n,
      }).verify(100);
      expect(plain.statesExplored).toBe(4);
      expect(plain.lints.map((w) => w.rule)).not.toContain("state_key_soundness");
    }
  });

  test("stateKey class states: a cyclic smt.Enum variant is interned without overflowing", () => {
    // Seeded bug: SmtValue members went straight to `canonicalize`, which recursed
    // into a cyclic variant object without bound.
    const variants = (tag: string) => {
      const a: any = { name: "a", tag };
      a.self = a;
      return [a, { name: "b" }];
    };
    class Holder {
      readonly choice: any;
      constructor(readonly n: number, tag: string) {
        const vs = variants(tag);
        this.choice = spectre.smt.Enum(vs[0], vs);
      }
    }
    const run = (tagOf: (ev: string) => string) =>
      new Machine<Holder, string>({
        init: new Holder(0, "a"),
        transition: (s, ev) => (s.n < 3 ? [new Holder(s.n + 1, tagOf(ev)), []] : null),
        events: ["a", "b"],
        phase: (s) => s.choice.get().tag,
        stateKey: (s) => s.n,
      }).verify(100);
    const same = run(() => "a");
    expect(same.statesExplored).toBe(4);
    expect(same.lints.map((w) => w.rule)).not.toContain("state_key_soundness");
    // The variant's contents are still part of the shape.
    expect(run((ev) => ev).lints.map((w) => w.rule)).toContain("state_key_soundness");
  });

  test("stateKey opaque typed arrays: elements count, and an overridden length hides nothing", () => {
    // Seeded bugs: an opaque typed-array state was described without its elements,
    // and its expandos were found by skipping `value.length` (overridable) keys.
    class Sealed extends Uint8Array {
      get buffer(): ArrayBuffer {
        throw new TypeError("no structural key"); // forces opaque interning
      }
    }
    const sealed = (n: number, flag: number) => Sealed.from([n, flag]);
    const byElement = new Machine<Uint8Array, string>({
      init: sealed(0, 0),
      transition: (s, ev) => (s[0] < 3 ? [sealed(s[0] + 1, ev === "a" ? 0 : 1), []] : null),
      events: ["a", "b"],
      phase: (s) => s[1],
      stateKey: (s) => s[0],
    }).verify(100);
    expect(byElement.lints.map((w) => w.rule)).toContain("state_key_soundness");

    class Long extends Uint8Array {
      get length() {
        return 99;
      }
    }
    class Holder {
      constructor(readonly n: number, readonly member: any) {}
    }
    const tagged = (ev: string) => Object.assign(new Long(2), { tag: ev });
    const byExpando = new Machine<Holder, string>({
      init: new Holder(0, tagged("a")),
      transition: (s, ev) => (s.n < 3 ? [new Holder(s.n + 1, tagged(ev)), []] : null),
      events: ["a", "b"],
      phase: (s) => s.member.tag,
      stateKey: (s) => s.n,
    }).verify(100);
    expect(byExpando.lints.map((w) => w.rule)).toContain("state_key_soundness");
  });

  test("a self-referencing array state is opaque with stateKey and a TypeError without", () => {
    // Seeded bug: `canonicalize` recursed into `s.self` until the stack overflowed.
    const make = (n: number) => {
      const s: any = [n];
      s.self = s;
      return s;
    };
    const opts = {
      init: make(0),
      transition: (s: any) => (s[0] < 3 ? [make(s[0] + 1), []] : null) as any,
      events: ["inc"],
    };
    const rep = new Machine<any, string>({ ...opts, stateKey: (s) => s[0] }).verify(100);
    expect(rep.exhaustive).toBe(true);
    expect(rep.statesExplored).toBe(4);
    expect(() => new Machine<any, string>(opts).verify(100)).toThrow(TypeError);
    expect(() => new Machine<any, string>(opts).verify(100)).toThrow(/cyclic values/);
    // Sharing without a cycle is still fine.
    const shared = { a: 1 };
    const dag = (n: number) => ({ n, l: shared, r: [shared, new Set([shared])] });
    const acyclic = new Machine<any, string>({
      init: dag(0),
      transition: (s) => (s.n < 3 ? [dag(s.n + 1), []] : null),
      events: ["inc"],
    }).verify(100);
    expect(acyclic.statesExplored).toBe(4);
  });

  test("smt.Enum variants with equal contents are distinct states", () => {
    // Seeded bug: the enum was described by its variants and the selected value's
    // contents, so selecting a different but equal-looking variant changed nothing.
    const variants = [{ kind: "x" }, { kind: "x" }];
    const pick = (i: number) => spectre.smt.Enum(variants[i], variants);
    // Structural states (no stateKey): n = 0 with variant 0, then both variants.
    const plain = new Machine<{ n: number; choice: any }, string>({
      init: { n: 0, choice: pick(0) },
      transition: (s, ev) =>
        s.n < 3 ? [{ n: s.n + 1, choice: pick(ev === "a" ? 0 : 1) }, []] : null,
      events: ["a", "b"],
    }).verify(100);
    expect(plain.statesExplored).toBe(7);
    class Holder {
      constructor(readonly n: number, readonly choice: any) {}
    }
    const rep = new Machine<Holder, string>({
      init: new Holder(0, pick(0)),
      transition: (s, ev) => (s.n < 3 ? [new Holder(s.n + 1, pick(ev === "a" ? 0 : 1)), []] : null),
      events: ["a", "b"],
      phase: (s) => variants.indexOf(s.choice.get()),
      stateKey: (s) => s.n,
    }).verify(100);
    expect(rep.lints.map((w) => w.rule)).toContain("state_key_soundness");
  });

  test("a RegExp whose lastIndex refers to itself is a cycle, not a stack overflow", () => {
    // Seeded bug: `lastIndex` was serialized on a fresh path, so `re.lastIndex = re`
    // recursed until a RangeError that the opaque-interning fallback does not catch.
    const make = (n: number) => {
      const re: any = /a/g;
      re.lastIndex = re;
      return { n, re };
    };
    const opts = {
      init: make(0),
      transition: (s: any) => (s.n < 3 ? [make(s.n + 1), []] : null) as any,
      events: ["inc"],
    };
    expect(() => new Machine<any, string>(opts).verify(100)).toThrow(TypeError);
    expect(() => new Machine<any, string>(opts).verify(100)).toThrow(/cyclic values/);
    const rep = new Machine<any, string>({ ...opts, stateKey: (s) => s.n }).verify(100);
    expect(rep.exhaustive).toBe(true);
    expect(rep.statesExplored).toBe(4);
  });

  test("stateKey opaque RegExp state: pattern, flags and a cyclic lastIndex count", () => {
    // Seeded bug: a RegExp that is the state itself (opaque because `lastIndex` is
    // cyclic) was described by its enumerable properties only.
    const make = (n: number, source: string, flags = "g") => {
      const re: any = new RegExp(source, flags);
      re.lastIndex = re;
      re.n = n;
      return re;
    };
    const run = (next: (ev: string) => [string, string], phase: (s: any) => unknown) =>
      new Machine<any, string>({
        init: make(0, "a"),
        transition: (s, ev) => (s.n < 3 ? [make(s.n + 1, ...next(ev)), []] : null),
        events: ["a", "b"],
        phase,
        stateKey: (s) => s.n,
      }).verify(100);
    const same = run(() => ["a", "g"], () => "p");
    expect(same.statesExplored).toBe(4);
    expect(same.lints.map((w) => w.rule)).not.toContain("state_key_soundness");
    const byPattern = run((ev) => [ev, "g"], (s) => s.source);
    expect(byPattern.lints.map((w) => w.rule)).toContain("state_key_soundness");
    const byFlags = run((ev) => ["a", ev === "a" ? "g" : "gi"], (s) => s.flags);
    expect(byFlags.lints.map((w) => w.rule)).toContain("state_key_soundness");
  });

  test("stateKey class states: a nested RegExp's non-canonicalizable lastIndex counts", () => {
    // Seeded bug: when `lastIndex` could not be canonicalized the RegExp fell back to
    // its reference, so `lastIndex` was not described at all.
    class Cursor {
      constructor(public pos: number) {}
    }
    class Holder {
      constructor(readonly n: number, readonly re: any) {}
    }
    const make = (pos: number) => Object.assign(/a/g, { lastIndex: new Cursor(pos) });
    const run = (posOf: (ev: string) => number) =>
      new Machine<Holder, string>({
        init: new Holder(0, make(0)),
        transition: (s, ev) => (s.n < 3 ? [new Holder(s.n + 1, make(posOf(ev))), []] : null),
        events: ["a", "b"],
        phase: (s) => s.re.lastIndex.pos,
        stateKey: (s) => s.n,
      }).verify(100);
    // A fresh but equal RegExp is the same state; a different cursor is not.
    const same = run(() => 0);
    expect(same.statesExplored).toBe(4);
    expect(same.lints.map((w) => w.rule)).not.toContain("state_key_soundness");
    expect(run((ev) => (ev === "a" ? 0 : 1)).lints.map((w) => w.rule)).toContain(
      "state_key_soundness"
    );
    const mutating = new Machine<Holder, string>({
      init: new Holder(0, make(0)),
      transition: (s) => {
        s.re.lastIndex.pos++;
        return null;
      },
      events: ["scan"],
      phase: () => "p",
      stateKey: (s) => s.n,
    });
    expect(() => mutating.verify(100)).toThrow(/mutated input state in place/);
  });

  test("stateKey opaque typed arrays: raw bytes and the intrinsic element kind count", () => {
    class Holder {
      constructor(readonly n: number, readonly member: any) {}
    }
    const lints = (member: (ev: string) => any, phase: (m: any) => unknown) =>
      new Machine<Holder, string>({
        init: new Holder(0, member("a")),
        transition: (s, ev) => (s.n < 3 ? [new Holder(s.n + 1, member(ev)), []] : null),
        events: ["a", "b"],
        phase: (s) => phase(s.member),
        stateKey: (s) => s.n,
      })
        .verify(100)
        .lints.map((w) => w.rule);
    // Seeded bug: elements were described by value, so NaNs with different payloads
    // (still observable through the buffer) were one state.
    const nan = (ev: string) => {
      const f = new Float64Array(1);
      new Uint8Array(f.buffer).set([ev === "a" ? 1 : 2, 0, 0, 0, 0, 0, 0xf8, 0x7f]);
      return f;
    };
    expect(Number.isNaN(nan("a")[0]) && Number.isNaN(nan("b")[0])).toBe(true);
    expect(lints(nan, (m) => new Uint8Array(m.buffer)[0])).toContain("state_key_soundness");
    // Seeded bug: the element kind was read off the prototype, so two kinds sharing
    // one (here: none) with equal elements were one state.
    const bare = (ev: string) =>
      Object.setPrototypeOf(ev === "a" ? new Uint8Array([1]) : new Uint16Array([1]), null);
    const byteLength = Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(Uint8Array.prototype),
      "byteLength"
    )!.get!;
    expect(lints(bare, (m) => byteLength.call(m))).toContain("state_key_soundness");
  });

  test("stateKey opaque smt.Enum state: the selected variant's position counts", () => {
    // Seeded bug: only a nested enum recorded which variant is selected, so an enum
    // that is the state itself merged variants with equal contents.
    class Variant {
      kind = "x";
    }
    const variants = [new Variant(), new Variant()];
    const pick = (i: number) => spectre.smt.Enum(variants[i], variants);
    const rep = new Machine<any, string>({
      init: pick(0),
      transition: (s, ev) => (s.get() === variants[0] ? [pick(ev === "a" ? 0 : 1), []] : null),
      events: ["a", "b"],
      phase: (s) => variants.indexOf(s.get()),
      stateKey: () => 0,
    }).verify(100);
    expect(rep.lints.map((w) => w.rule)).toContain("state_key_soundness");
  });

  test("custom class states without stateKey are still rejected", () => {
    class Plain {
      constructor(public n: number) {}
    }
    const model = new Machine<Plain, string>({
      init: new Plain(0),
      transition: () => null,
      events: ["noop"],
    });
    expect(() => model.verify(100)).toThrow(/custom class instance/);
  });

  test("stateKey class states: a fresh equal instance is the same state", () => {
    // Seeded bug: `stay` returns `new Cell(sameFields)`. Interning class states by
    // object identity made that copy a different concrete state, so the stuck state
    // looked like it had a way out and the no-op event looked active.
    class Cell {
      #n: number;
      constructor(n: number) {
        this.#n = n;
      }
      get n(): number {
        return this.#n;
      }
    }
    const build = (events: string[]) =>
      new Machine<Cell, string>({
        init: new Cell(0),
        transition: (s, ev) => {
          if (ev === "stay") return [new Cell(s.n), []];
          return s.n < 2 ? [new Cell(s.n + 1), []] : null;
        },
        events,
        phase: (s) => (s.n >= 2 ? "stuck" : "moving"),
        stateKey: (s) => s.n,
      });

    // Reference: the same machine over plain numbers.
    const plain = (events: string[]) =>
      new Machine<number, string>({
        init: 0,
        transition: (s, ev) => {
          if (ev === "stay") return [s, []];
          return s < 2 ? [s + 1, []] : null;
        },
        events,
        phase: (s) => (s >= 2 ? "stuck" : "moving"),
        stateKey: (s) => s,
      });

    for (const events of [["inc", "stay"], ["stay"]]) {
      const want = plain(events).warnDeadEvents().verify(100);
      const got = build(events).warnDeadEvents().verify(100);
      expect(got.ok).toBe(want.ok);
      expect(got.exhaustive).toBe(true);
      expect(got.statesExplored).toBe(want.statesExplored);
      expect(got.transitionsExplored).toBe(want.transitionsExplored);
      expect(got.deadEndStates).toBe(want.deadEndStates);
      expect(got.lints).toEqual(want.lints);
    }
    const deadEnd = build(["inc", "stay"]).verify(100);
    expect(deadEnd.deadEndStates).toBe(1);
    const lints = build(["inc", "stay"]).warnDeadEvents().verify(100).lints;
    expect(lints.filter((w) => w.rule === "dead_events").map((w) => w.message).join()).toContain(
      "stay"
    );

    // The graph has no self-loop edges for the no-op either.
    const g = build(["inc", "stay"]).graph(100);
    const ref = plain(["inc", "stay"]).graph(100);
    expect(g.edges.length).toBe(ref.edges.length);
  });

  test("stateKey class states: a too-coarse stateKey is still reported", () => {
    // `stateKey` drops `tag`, which decides the phase. Instances that visibly differ
    // must stay distinct concrete states so the soundness check can see the collision.
    class Tagged {
      constructor(
        readonly n: number,
        readonly tag: string
      ) {}
    }
    const rep = new Machine<Tagged, string>({
      init: new Tagged(0, "x"),
      transition: (s, ev) => (s.n < 3 ? [new Tagged(s.n + 1, ev), []] : null),
      events: ["x", "y"],
      phase: (s) => s.tag,
      stateKey: (s) => s.n,
    }).verify(100);
    expect(rep.lints.map((w) => w.rule)).toContain("state_key_soundness");

    // Same-named classes with equal keys are not merged into one concrete state.
    const make = (phase: string) =>
      class Node {
        constructor(readonly n: number) {}
        phase(): string {
          return phase;
        }
      };
    const A = make("a");
    const B = make("b");
    type N = InstanceType<typeof A>;
    const mixed = new Machine<N, string>({
      init: new A(0),
      transition: (s, ev) => (s.n < 2 ? [ev === "a" ? new A(s.n + 1) : new B(s.n + 1), []] : null),
      events: ["a", "b"],
      phase: (s) => s.phase(),
      stateKey: (s) => s.n,
    }).verify(100);
    expect(mixed.lints.map((w) => w.rule)).toContain("state_key_soundness");
  });
});

// ---------------------------------------------------------------------------
// Auto mode (BFS + fuzz fallback) report parity with Rust `Mode::Auto`
// ---------------------------------------------------------------------------

describe("Auto mode report parity", () => {
  const FUZZ = { iterations: 20, maxSteps: 64, rngSeed: 1 };
  const counter = (extra: { stateKey?: (s: number) => unknown } = {}) =>
    new Machine<number, string>({
      init: 0,
      transition: (s) => (s < 50 ? [s + 1, []] : null),
      events: ["inc"],
      phase: () => "p",
      ...extra,
    });
  // Fast batched path and Rust BFS path (forced by `stateKey`).
  const variants: Array<[string, { stateKey?: (s: number) => unknown }]> = [
    ["batched BFS", {}],
    ["keyed BFS", { stateKey: (s) => s }],
  ];

  for (const [label, extra] of variants) {
    test(`statesExplored counts unique BFS states only (${label})`, () => {
      const bfs = counter(extra).verify({ maxStates: 5, fuzz: false });
      const auto = counter(extra).verify({ maxStates: 5, fuzz: FUZZ });
      expect(auto.ok).toBe(true);
      expect(auto.exhaustive).toBe(false);
      expect(bfs.statesExplored).toBe(5);
      // Fuzz walks revisit states: they add transitions, not unique states.
      expect(auto.statesExplored).toBe(bfs.statesExplored);
      expect(auto.transitionsExplored).toBeGreaterThan(bfs.transitionsExplored);
    });

    test(`fuzz violation reports unique BFS states only (${label})`, () => {
      const rep = counter(extra)
        .invariant("below_40", (s) => s < 40)
        .verify({ maxStates: 5, fuzz: FUZZ });
      expect(rep.ok).toBe(false);
      expect(rep.violation?.rule).toBe("below_40");
      expect(rep.statesExplored).toBe(5);
      expect(rep.transitionsExplored).toBeGreaterThan(5);
    });
  }

  test("BFS-only lints survive the fuzz fallback", () => {
    // `stateKey` drops the flag that decides the phase, which BFS flags as an
    // unsound abstraction. The fuzz fallback never uses `stateKey`, so it cannot
    // re-derive the warning: it has to be carried over from the BFS phase.
    const build = () =>
      new Machine<[number, string], string>({
        init: [0, "x"],
        transition: (s, ev) => (s[0] < 50 ? [[s[0] + 1, ev], []] : null),
        events: ["x", "y"],
        phase: (s) => s[1],
        stateKey: (s) => s[0],
      });

    const bfs = build().verify({ maxStates: 5, fuzz: false });
    expect(bfs.exhaustive).toBe(false);
    const bfsLints = bfs.lints.map((w) => `${w.rule}: ${w.message}`);
    expect(bfs.lints.map((w) => w.rule)).toContain("state_key_soundness");

    const auto = build().verify({ maxStates: 5, fuzz: FUZZ });
    expect(auto.ok).toBe(true);
    expect(auto.exhaustive).toBe(false);
    const autoLints = auto.lints.map((w) => `${w.rule}: ${w.message}`);
    for (const lint of bfsLints) {
      expect(autoLints).toContain(lint);
    }
    // Merging must not report the same warning twice.
    expect(new Set(autoLints).size).toBe(autoLints.length);
  });

  test("merge keeps union semantics for run-wide lints", () => {
    // `onEnter("late")` only fires at depth 30, beyond the BFS cap but within fuzz
    // reach: BFS alone calls the rule vacuous, the combined run must not.
    const build = () =>
      new Machine<number, string>({
        init: 0,
        transition: (s) => (s < 50 ? [s + 1, []] : null),
        events: ["inc"],
        phase: (s) => (s >= 30 ? "late" : "early"),
        stateKey: (s) => s,
      })
        .onEnter("late", "enter_late", () => true)
        .warnVacuousRules();

    const bfs = build().verify({ maxStates: 5, fuzz: false });
    expect(bfs.lints.map((w) => w.rule)).toContain("vacuous_rule");
    const auto = build().verify({ maxStates: 5, fuzz: FUZZ });
    expect(auto.ok).toBe(true);
    expect(auto.lints.map((w) => w.rule)).not.toContain("vacuous_rule");
  });
});

describe("Review regressions: array expandos and Auto dead events", () => {
  test("array expandos count even when an index is non-enumerable", () => {
    // Seeded bug: a hidden index used to make the expando look like an index key,
    // so `budget` was dropped and every state collapsed into the initial one.
    type Tagged = number[] & { budget?: number };
    const tagged = (budget: number): Tagged => {
      const arr: Tagged = [1, 2];
      Object.defineProperty(arr, 1, { value: 2, enumerable: false });
      arr.budget = budget;
      return arr;
    };
    const model = new Machine<Tagged, string>({
      init: tagged(2),
      transition: (s, ev) =>
        ev === "spend" && (s.budget ?? 0) > 0 ? [tagged(s.budget! - 1), []] : null,
      events: ["spend"],
      phase: () => "p",
    }).invariant("budget_never_exhausted", (s) => (s.budget ?? 0) > 0);

    const rep = model.verify(100);
    expect(rep.ok).toBe(false);
    expect(rep.violation?.rule).toBe("budget_never_exhausted");
    expect(rep.violation?.trace).toEqual(["spend", "spend"]);
  });

  test("Auto dead events use activity from both phases", () => {
    const build = () =>
      new Machine<number, string>({
        init: 0,
        transition: (s, ev) => {
          if (ev === "inc") return s < 50 ? [s + 1, []] : null;
          // `boot` is active only in the initial state; `noop` never is.
          if (ev === "boot") return [s, s === 0 ? ["booted"] : []];
          return [s, []];
        },
        events: ["inc", "boot", "noop"],
        phase: () => "p",
      }).warnDeadEvents();

    // BFS always sees `boot` emit an effect; a single fuzz walk often only sees it
    // inert. The combined run must not call it dead, and must still flag `noop`.
    for (let rngSeed = 1; rngSeed <= 8; rngSeed++) {
      const auto = build().verify({
        maxStates: 5,
        fuzz: { iterations: 1, maxSteps: 64, rngSeed },
      });
      expect(auto.ok).toBe(true);
      expect(auto.exhaustive).toBe(false);
      const dead = auto.lints.filter((w) => w.rule === "dead_events").map((w) => w.message);
      expect(dead.length).toBe(1);
      expect(dead[0]).toContain("1 dead event(s)");
      expect(dead[0]).toContain("noop");
      expect(dead[0]).not.toContain("boot");
    }
  });

  test("user rules named like built-in lints survive the Auto merge", () => {
    // Lint names are not reserved. The "skipped" warning of a liveness rule that
    // reuses a built-in lint name must not be dropped as that built-in lint.
    const skipped = "skipped because exploration was not exhaustive";
    const names = ["dead_events", "vacuous_rule", "empty_exploration", "high_branching"];
    for (const warnDead of [false, true]) {
      let m = new Machine<number, string, string, string>({
        init: 0,
        transition: (s, ev) => (ev === "inc" ? (s < 50 ? [s + 1, []] : null) : [s, []]),
        events: ["inc", "noop"],
        phase: () => "p",
      });
      for (const name of names) m = m.canAlwaysReach(name, (s) => s >= 0);
      if (warnDead) m = m.warnDeadEvents();
      const auto = m.verify({ maxStates: 5, fuzz: { iterations: 1, maxSteps: 64, rngSeed: 1 } });
      expect(auto.ok).toBe(true);
      expect(auto.exhaustive).toBe(false);
      for (const name of names) {
        const msgs = auto.lints.filter((w) => w.rule === name).map((w) => w.message);
        expect(msgs.filter((x) => x === skipped).length).toBe(1);
      }
      const dead = auto.lints.filter((w) => w.rule === "dead_events" && w.message !== skipped);
      expect(dead.length).toBe(warnDead ? 1 : 0);
    }
  });

  test("Auto keeps the fuzz phase's verdict for warnDeadEvents(events)", () => {
    const auto = new Machine<number, string, string, string>({
      init: 0,
      transition: (s, ev) => (ev === "inc" ? (s < 50 ? [s + 1, []] : null) : [s, []]),
      events: (s) => (s >= 20 ? ["inc", "late"] : ["inc"]),
      phase: () => "p",
    })
      .warnDeadEvents(["inc", "late", "never"])
      .verify({ maxStates: 5, fuzz: { iterations: 1, maxSteps: 64, rngSeed: 1 } });
    expect(auto.exhaustive).toBe(false);
    const ungenerated = auto.lints
      .filter((w) => w.rule === "dead_events" && w.message.includes("never generated"))
      .map((w) => w.message);
    expect(ungenerated.length).toBe(1);
    expect(ungenerated[0]).toContain("never");
    expect(ungenerated[0]).not.toContain("late");
  });
});
