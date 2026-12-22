import { describe, expect, test } from "bun:test";
import {
  assertVerified,
  canonicalize,
  checkLockOrder,
  defineMachine,
  formatReport,
  verify,
} from "../index";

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
  test("canonicalize produces identical keys regardless of property insertion order", () => {
    const a = { z: 1, a: { y: true, x: [1, 0, null] } };
    const b = { a: { x: [1, 0, null], y: true }, z: 1 };
    expect(canonicalize(a)).toBe(canonicalize(b));
  });

  test("verify exhaustively verifies a valid Payment state machine (fuzz: false)", () => {
    const report = verify<PaymentState, PaymentEvent, PaymentEffect>({
      init: PAYMENT_INIT,
      transition: (s, e) => paymentTransition(s, e, false),
      events: () => PAYMENT_EVENTS,
      phase: (s) => s.status,
      isTerminal: (s) => s.status === "Refunded" || s.status === "Voided",
      invariants: {
        nonNegativeAmounts: (s) =>
          (s.authorized >= 0 && s.captured >= 0 && s.refunded >= 0) ||
          "amounts must never be negative",
        capturedWithinAuthorized: (s) =>
          s.captured <= s.authorized ||
          `captured (${s.captured}) exceeded authorized (${s.authorized})`,
        refundedWithinCaptured: (s) =>
          s.refunded <= s.captured ||
          `refunded (${s.refunded}) exceeded captured (${s.captured})`,
      },
      post: {
        ledgerMatchesBalanceDelta: (prev, _ev, next, effects) => {
          const prevNet = prev.captured - prev.refunded;
          const nextNet = next.captured - next.refunded;
          const ledgerSum = effects
            .filter((fx): fx is { type: "EmitLedger"; delta: number } => fx.type === "EmitLedger")
            .reduce((acc, fx) => acc + fx.delta, 0);
          return (
            nextNet - prevNet === ledgerSum ||
            `ledger delta ${ledgerSum} did not match balance delta ${nextNet - prevNet}`
          );
        },
      },
      maxStates: 1000,
      fuzz: false,
    });

    expect(report.ok).toBe(true);
    expect(report.exhaustive).toBe(true);
    expect(report.phasesReached).toBe(5);
    expect(report.statesExplored).toBeGreaterThan(5);
    expect(report.transitionsExplored).toBeGreaterThan(10);
    expect(report.violation).toBeUndefined();
  });

  test("verify seamlessly fuzzes when BFS cap is reached and is deterministic with rngSeed", () => {
    const cappedBfs = verify<PaymentState, PaymentEvent, PaymentEffect>({
      init: PAYMENT_INIT,
      transition: (s, e) => paymentTransition(s, e, false),
      events: () => PAYMENT_EVENTS,
      phase: (s) => s.status,
      isTerminal: (s) => s.status === "Refunded" || s.status === "Voided",
      invariants: {
        refundedWithinCaptured: (s) => s.refunded <= s.captured,
      },
      maxStates: 3,
      fuzz: false,
    });
    expect(cappedBfs.ok).toBe(true);
    expect(cappedBfs.exhaustive).toBe(false);
    expect(cappedBfs.statesExplored).toBe(3);

    const opts = {
      init: PAYMENT_INIT,
      transition: (s: PaymentState, e: PaymentEvent) => paymentTransition(s, e, false),
      events: () => PAYMENT_EVENTS,
      phase: (s: PaymentState) => s.status,
      isTerminal: (s: PaymentState) => s.status === "Refunded" || s.status === "Voided",
      invariants: {
        refundedWithinCaptured: (s: PaymentState) => s.refunded <= s.captured,
      },
      maxStates: 3,
      fuzz: { iterations: 200, maxSteps: 16, rngSeed: 0x12345678 },
    };
    const r1 = verify<PaymentState, PaymentEvent, PaymentEffect>(opts);
    const r2 = verify<PaymentState, PaymentEvent, PaymentEffect>(opts);

    expect(r1.ok).toBe(true);
    expect(r1.exhaustive).toBe(false);
    expect(r1.statesExplored).toBeGreaterThan(3);
    expect(r1.transitionsExplored).toBeGreaterThan(20);
    expect(r1.statesExplored).toBe(r2.statesExplored);
    expect(r1.transitionsExplored).toBe(r2.transitionsExplored);
    expect(r1.violation).toBeUndefined();
  });

  test("verify supports multiple seeds and validates missing init/seeds", () => {
    const midSeed: PaymentState = {
      status: "Captured",
      authorized: 20,
      captured: 10,
      refunded: 0,
    };
    const ok = verify<PaymentState, PaymentEvent, PaymentEffect>({
      seeds: [PAYMENT_INIT, midSeed],
      transition: (s, e) => paymentTransition(s, e, false),
      events: () => PAYMENT_EVENTS,
      phase: (s) => s.status,
      invariants: {
        refundedWithinCaptured: (s) => s.refunded <= s.captured,
      },
      fuzz: false,
    });
    expect(ok.ok).toBe(true);
    expect(ok.exhaustive).toBe(true);

    // Bug reachable in 1 step from midSeed
    const buggy = verify<PaymentState, PaymentEvent, PaymentEffect>({
      init: PAYMENT_INIT,
      seeds: [midSeed],
      transition: (s, e) => paymentTransition(s, e, true),
      events: () => PAYMENT_EVENTS,
      phase: (s) => s.status,
      invariants: {
        refundedWithinCaptured: (s) =>
          s.refunded <= s.captured || `over-refunded: ${s.refunded} > ${s.captured}`,
      },
    });
    expect(buggy.ok).toBe(false);
    expect(buggy.violation!.rule).toBe("refundedWithinCaptured");
    expect(buggy.violation!.trace).toEqual([{ type: "Refund", amount: 20 }]);

    expect(() =>
      verify({
        transition: (s: PaymentState) => [s, []],
        events: () => [],
        phase: (s: PaymentState) => s.status,
      })
    ).toThrow();
  });

  test("buggy Payment machine fails with minimal native TS counterexample trace", () => {
    const report = verify<PaymentState, PaymentEvent, PaymentEffect>({
      init: PAYMENT_INIT,
      transition: (s, e) => paymentTransition(s, e, true),
      events: () => PAYMENT_EVENTS,
      phase: (s) => s.status,
      invariants: {
        refundedWithinCaptured: (s) =>
          s.refunded <= s.captured ||
          `over-refunded: ${s.refunded} > ${s.captured}`,
      },
      maxStates: 1000,
      fuzz: false,
    });

    expect(report.ok).toBe(false);
    expect(report.violation).toBeDefined();
    expect(report.violation!.kind).toBe("Invariant");
    expect(report.violation!.rule).toBe("refundedWithinCaptured");
    expect(report.violation!.message).toContain("over-refunded");

    // Shortest counterexample is exactly 3 events: Authorize(10) -> Capture(10) -> Refund(20)
    const trace = report.violation!.trace;
    expect(trace.length).toBe(3);
    expect(trace[0].type).toBe("Authorize");
    expect(trace[1].type).toBe("Capture");
    expect(trace[2]).toEqual({ type: "Refund", amount: 20 });
  });

  test("verify catches bug during fuzzing and shrinks counterexample trace", () => {
    // Machine with a bug only reachable after 3 steps; cap BFS at depth 1 so fuzzing finds it
    // and shrinks the fuzz trace down to the minimal 3-step sequence.
    interface CounterState {
      count: number;
      noise: number;
    }
    type CounterEvent = { kind: "Inc" } | { kind: "Noise" };

    const report = verify<CounterState, CounterEvent, never>({
      init: { count: 0, noise: 0 },
      transition: (s, e) => {
        if (e.kind === "Inc") {
          return [{ count: s.count + 1, noise: s.noise }, []];
        }
        return [{ count: s.count, noise: (s.noise + 1) % 3 }, []];
      },
      events: () => [{ kind: "Noise" }, { kind: "Inc" }],
      phase: (s) => `c=${s.count}`,
      invariants: {
        belowThree: (s) => s.count < 3 || `count reached ${s.count}`,
      },
      maxDepth: 1,
      fuzz: { iterations: 200, maxSteps: 12, rngSeed: 42 },
    });

    expect(report.ok).toBe(false);
    expect(report.violation).toBeDefined();
    expect(report.violation!.kind).toBe("Invariant");
    expect(report.violation!.rule).toBe("belowThree");
    expect(report.violation!.message).toBe("count reached 3");
    // Shrunk trace removes all Noise events and keeps exact 3 Inc events!
    expect(report.violation!.trace).toEqual([
      { kind: "Inc" },
      { kind: "Inc" },
      { kind: "Inc" },
    ]);
  });

  test("pre-condition and post-condition failures report exact kind, rule, and trace", () => {
    const preReport = verify<{ x: number }, { step: number }, string>({
      init: { x: 0 },
      transition: (s, e) => [{ x: s.x + e.step }, ["stepped"]],
      events: () => [{ step: 1 }, { step: -1 }],
      phase: (s) => s.x,
      pre: {
        positiveStepOnly: (_s, e) => e.step > 0 || "negative step rejected",
      },
      maxStates: 10,
      fuzz: false,
    });

    expect(preReport.ok).toBe(false);
    expect(preReport.violation!.kind).toBe("PreCondition");
    expect(preReport.violation!.rule).toBe("positiveStepOnly");
    expect(preReport.violation!.message).toBe("negative step rejected");
    expect(preReport.violation!.trace).toEqual([{ step: -1 }]);

    const postReport = verify<{ x: number }, { step: number }, string>({
      init: { x: 0 },
      transition: (s, e) => [{ x: s.x + e.step }, []],
      events: () => [{ step: 1 }],
      phase: (s) => s.x,
      post: [
        {
          name: "mustEmitEffect",
          check: (_prev, _ev, _next, fx) => fx.length > 0,
        },
      ],
      maxStates: 10,
      fuzz: false,
    });

    expect(postReport.ok).toBe(false);
    expect(postReport.violation!.kind).toBe("PostCondition");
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

    // 1) Acyclic lock order: both workers strictly acquire A -> B -> C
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

    // Truncated BFS reports isExhaustive = false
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

    // 2) Cyclic lock order: worker 1 acquires A -> B, worker 2 acquires B -> A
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
      verify({
        init: { n: 0 },
        transition: () => {
          throw new Error("boom in transition");
        },
        events: () => ["go"],
        phase: () => "p",
      })
    ).toThrow("boom in transition");

    // Subsequent verification call must work cleanly
    const ok = verify({
      init: { n: 0 },
      transition: (s) => [s, []],
      events: () => ["noop"],
      phase: () => "p",
    });
    expect(ok.ok).toBe(true);
  });

  test("formatReport renders human-scannable PASS and FAIL output", () => {
    const passReport = verify({
      init: { n: 0 },
      transition: (s) => [s, []],
      events: () => ["noop"],
      phase: () => "p",
      fuzz: false,
    });
    const passText = formatReport(passReport);
    expect(passText).toMatch(
      /^PASS \(exhaustive\): \d+ states, \d+ transitions, \d+ phases$/
    );

    const failReport = verify({
      init: { n: 0 },
      transition: (s, ev: string) => [
        ev === "inc" ? { n: s.n + 1 } : s,
        [],
      ],
      events: () => ["inc"],
      phase: (s) => (s.n === 0 ? "Zero" : "Pos"),
      invariants: {
        max_one: (s) => (s.n <= 1 ? true : "n exceeded 1"),
      },
      fuzz: false,
    });
    expect(failReport.ok).toBe(false);
    const failText = formatReport(failReport);
    expect(failText).toBe(failReport.formatPretty());
    expect(failText).toContain("FAIL [invariant] max_one: n exceeded 1");
    expect(failText).toContain('init: {"n":0} [phase: "Zero"]');
    expect(failText).toContain('1. "inc" -> {"n":1} [phase: "Pos"]');
    expect(failText).toContain('2. "inc" -> {"n":2} [phase: "Pos"]  <-- violated `max_one`');
  });

  test("assertVerified handles passing, truncated, and failing reports with seedIndex", () => {
    const okReport = verify({
      init: { n: 0 },
      transition: (s) => [{ n: Math.min(s.n + 1, 2) }, []],
      events: () => ["inc"],
      phase: (s) => s.n,
      maxStates: 100,
      fuzz: false,
    });
    expect(assertVerified(okReport)).toBe(okReport);
    expect(assertVerified(okReport, { exhaustive: true })).toBe(okReport);

    const boundedReport = verify({
      init: { n: 0 },
      transition: (s) => [{ n: s.n + 1 }, []],
      events: () => ["inc"],
      phase: (s) => s.n,
      maxStates: 3,
      fuzz: false,
    });
    expect(assertVerified(boundedReport)).toBe(boundedReport);
    expect(() => assertVerified(boundedReport, { exhaustive: true })).toThrow(
      "Spectre: exhaustive verification required"
    );

    const failReport = verify({
      seeds: [
        { n: 0, bad: false },
        { n: 0, bad: true },
      ],
      transition: (s) => [
        { n: s.bad ? s.n + 1 : 0, bad: s.bad },
        [],
      ],
      events: () => ["step"],
      phase: (s) => `${s.bad}:${s.n}`,
      invariants: {
        max_one: (s) => (s.n <= 1 ? true : "n exceeded 1"),
      },
      maxStates: 100,
      fuzz: false,
    });
    expect(failReport.ok).toBe(false);
    expect(failReport.violation?.seedIndex).toBe(1);
    expect(() => assertVerified(failReport)).toThrow(
      /FAIL \[invariant\] max_one: n exceeded 1[\s\S]*seed #1[\s\S]*1\. "step"[\s\S]*2\. "step"/
    );
  });

  test("defineMachine supports static & dynamic events, verify, replay, and checked runner", () => {
    // 1. Static events array (with snapshot safety against caller mutation)
    const staticEvents: PaymentEvent[] = [...PAYMENT_EVENTS];
    const paymentModel = defineMachine<PaymentState, PaymentEvent, PaymentEffect>({
      transition: (s, ev) => paymentTransition(s, ev, false),
      events: staticEvents,
      phase: (s) => s.status,
      isTerminal: (s) => s.status === "Refunded" || s.status === "Voided",
      invariants: {
        refunded_le_captured: (s) =>
          s.refunded <= s.captured ? true : "refunded exceeded captured",
      },
    });
    staticEvents.length = 0;

    const report = assertVerified(paymentModel.verify(PAYMENT_INIT, { fuzz: false }), {
      exhaustive: true,
    });
    expect(report.phasesReached).toBe(5);

    // replay accumulates all effects across steps
    const replayed = paymentModel.replay(PAYMENT_INIT, [
      { type: "Authorize", amount: 10 },
      { type: "Capture", amount: 10 },
      { type: "Refund", amount: 10 },
    ]);
    expect(replayed.state.status).toBe("Refunded");
    expect(replayed.effects.length).toBe(5);

    // empty replay checks initial invariants and returns empty effects
    const emptyReplay = paymentModel.replay(PAYMENT_INIT, []);
    expect(emptyReplay.state).toEqual(PAYMENT_INIT);
    expect(emptyReplay.effects).toEqual([]);

    // 2. Dynamic events function + checked runner leaving state unchanged on failure
    const buggyModel = defineMachine<PaymentState, PaymentEvent, PaymentEffect>({
      transition: (s, ev) => paymentTransition(s, ev, true),
      events: () => PAYMENT_EVENTS,
      phase: (s) => s.status,
      invariants: {
        refunded_le_captured: (s) =>
          s.refunded <= s.captured ? true : "refunded exceeded captured",
      },
      pre: {
        non_negative_amount: (_s, ev) =>
          !("amount" in ev) || ev.amount >= 0 ? true : "amount must be non-negative",
      },
      post: {
        capture_emits_ledger: (_prev, ev, _next, fx) =>
          ev.type !== "Capture" || fx.some((f) => f.type === "EmitLedger")
            ? true
            : "capture must emit ledger",
      },
    });

    // Invalid initial state throws immediately
    expect(() =>
      buggyModel.runner({
        status: "Captured",
        authorized: 10,
        captured: 10,
        refunded: 20,
      })
    ).toThrow(/FAIL \[invariant\] refunded_le_captured/);

    const runner = buggyModel.runner(PAYMENT_INIT);
    expect(runner.phase).toBe("Draft");
    expect(runner.trace).toEqual([]);

    const step1 = runner.step({ type: "Authorize", amount: 10 });
    expect(step1.state.status).toBe("Authorized");
    expect(step1.effects.length).toBe(1);

    const step2 = runner.step({ type: "Capture", amount: 10 });
    expect(step2.state.captured).toBe(10);

    // trace getter returns a defensive copy
    const traceCopy = runner.trace;
    traceCopy.push({ type: "Void" });
    expect(runner.trace.length).toBe(2);

    // Pre-condition failure leaves state & trace unchanged
    expect(() => runner.step({ type: "Refund", amount: -5 })).toThrow(
      /FAIL \[pre_condition\] non_negative_amount: amount must be non-negative/
    );
    expect(runner.state.refunded).toBe(0);
    expect(runner.trace.length).toBe(2);

    // Invariant failure leaves state & trace unchanged and includes failing event in trace
    expect(() => runner.step({ type: "Refund", amount: 15 })).toThrow(
      /FAIL \[invariant\] refunded_le_captured: refunded exceeded captured[\s\S]*trace \(3 steps\):/
    );
    expect(runner.state.refunded).toBe(0);
    expect(runner.trace.length).toBe(2);

    // Subsequent valid step still succeeds from preserved state
    const step3 = runner.step({ type: "Refund", amount: 10 });
    expect(step3.state.status).toBe("Refunded");
    expect(runner.trace.length).toBe(3);

    // replay throws on failing trace
    expect(() =>
      buggyModel.replay(PAYMENT_INIT, [
        { type: "Authorize", amount: 10 },
        { type: "Capture", amount: 10 },
        { type: "Refund", amount: 15 },
      ])
    ).toThrow(/FAIL \[invariant\] refunded_le_captured/);
  });

  test("canonicalize preserves undefined properties (audit reproduction: {} -> { x: undefined } -> { bad: true })", () => {
    expect(canonicalize({})).not.toBe(canonicalize({ x: undefined }));

    type S = Record<string, unknown>;
    const m = defineMachine<S, string>({
      transition: (s) => {
        if ("bad" in s) return [s, []];
        if ("x" in s) return [{ bad: true }, []];
        return [{ x: undefined }, []];
      },
      events: () => ["step"],
      phase: (s) => ("bad" in s ? "bad" : "x" in s ? "has_x" : "empty"),
      invariants: {
        safe: (s) => !("bad" in s),
      },
    });

    const report = m.verify({}, { fuzz: false });
    expect(report.ok).toBe(false);
    expect(report.violation).toBeDefined();
    expect(report.violation!.kind).toBe("Invariant");
    expect(report.violation!.rule).toBe("safe");
    expect(report.violation!.trace).toEqual(["step", "step"]);
  });

  test("canonicalize prevents plain-object vs special-type collisions", () => {
    const d = new Date("2025-01-01T00:00:00.000Z");
    const pairs: Array<[unknown, unknown]> = [
      [NaN, { __spectre_num: "NaN" }],
      [Infinity, { __spectre_num: "Infinity" }],
      [-Infinity, { __spectre_num: "-Infinity" }],
      [-0, 0],
      [123n, { __spectre_bigint: "123" }],
      [d, { __spectre_date: d.toISOString() }],
      [new Set([1]), { __spectre_set: [1] }],
      [new Map([["a", 1]]), { __spectre_map: [["a", 1]] }],
      [undefined, "undefined"],
      [{}, { x: undefined }],
    ];

    for (const [special, plain] of pairs) {
      expect(canonicalize(special)).not.toBe(canonicalize(plain));
    }

    // Verify through the BFS engine that NaN and { __spectre_num: "NaN" } do not collide
    const m = defineMachine<unknown, string>({
      transition: (s) => {
        if (typeof s === "number" && Number.isNaN(s)) {
          return [{ __spectre_num: "NaN" }, []];
        }
        if (
          typeof s === "object" &&
          s !== null &&
          "__spectre_num" in s
        ) {
          return [{ bad: true }, []];
        }
        return [s, []];
      },
      events: () => ["step"],
      phase: (s) => typeof s,
      invariants: {
        safe: (s) =>
          !(typeof s === "object" && s !== null && "bad" in s),
      },
    });
    const report = m.verify(NaN, { fuzz: false });
    expect(report.ok).toBe(false);
    expect(report.violation!.rule).toBe("safe");
    expect(report.violation!.trace).toEqual(["step", "step"]);
  });
});
