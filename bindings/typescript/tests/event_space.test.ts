import { describe, expect, test } from "bun:test";
import { Machine, eventSpace } from "../index";

describe("eventSpace", () => {
  test("expands tagged-union spec into deterministic Cartesian product", () => {
    const events = eventSpace({
      Submit: { qty: [1, 2, 3], express: [true, false] },
      Cancel: {},
    });

    expect(events).toEqual([
      { type: "Submit", qty: 1, express: true },
      { type: "Submit", qty: 1, express: false },
      { type: "Submit", qty: 2, express: true },
      { type: "Submit", qty: 2, express: false },
      { type: "Submit", qty: 3, express: true },
      { type: "Submit", qty: 3, express: false },
      { type: "Cancel" },
    ]);
  });

  test("supports custom tag key", () => {
    const events = eventSpace(
      {
        Start: { worker: ["a", "b"] },
        Stop: {},
      },
      { tag: "kind" }
    );

    expect(events).toEqual([
      { kind: "Start", worker: "a" },
      { kind: "Start", worker: "b" },
      { kind: "Stop" },
    ]);
  });

  test("fails loudly on empty spec, symbol/non-enumerable keys, and sparse arrays", () => {
    expect(() => eventSpace({})).toThrow(/at least one event variant|cannot be empty/i);

    const sym = Symbol("hidden");
    const specWithSym = { Cancel: {}, [sym]: {} };
    expect(() => eventSpace(specWithSym as unknown as Record<string, Record<string, unknown[]>>)).toThrow(
      /symbol or non-enumerable/i
    );

    const fieldsWithSym = { ok: [true], [sym]: [1] };
    expect(() =>
      eventSpace({ Submit: fieldsWithSym as unknown as Record<string, unknown[]> })
    ).toThrow(/symbol or non-enumerable/i);

    const specWithNonEnum: Record<string, Record<string, unknown[]>> = { Cancel: {} };
    Object.defineProperty(specWithNonEnum, "Hidden", {
      value: {},
      enumerable: false,
    });
    expect(() => eventSpace(specWithNonEnum)).toThrow(/symbol or non-enumerable/i);

    const fieldsWithNonEnum: Record<string, unknown[]> = { ok: [true] };
    Object.defineProperty(fieldsWithNonEnum, "secret", {
      value: [1, 2],
      enumerable: false,
    });
    expect(() => eventSpace({ Submit: fieldsWithNonEnum })).toThrow(
      /symbol or non-enumerable/i
    );

    // eslint-disable-next-line no-sparse-arrays
    const sparse = [1, , 3];
    expect(() => eventSpace({ Submit: { qty: sparse } })).toThrow(/sparse array/i);
    expect(() => eventSpace({ Submit: { qty: new Array(2) } })).toThrow(/sparse array/i);
  });

  test("fails loudly on empty domain, non-array domain, invalid spec, or tag conflict", () => {
    expect(() => eventSpace({ Submit: { qty: [] } })).toThrow(/must not be empty/i);
    expect(() => eventSpace({ Submit: { qty: 123 as unknown as number[] } })).toThrow(
      /must be an Array/i
    );
    expect(() => eventSpace({ Submit: { qty: "abc" as unknown as string[] } })).toThrow(
      /must be an Array/i
    );
    expect(() => eventSpace(null as unknown as Record<string, never>)).toThrow(
      /plain object/i
    );
    expect(() => eventSpace({ Submit: { type: ["x"] } })).toThrow(/conflicts with tag/i);
    expect(() => eventSpace({ Submit: {} }, { tag: "" })).toThrow(/non-empty string/i);
    expect(() => eventSpace(new Map() as unknown as Record<string, never>)).toThrow(
      /plain object/i
    );
    expect(() =>
      eventSpace({ Submit: new Map([["qty", [1, 2]]]) as unknown as Record<string, number[]> })
    ).toThrow(/plain object/i);
    expect(() => eventSpace({ Submit: new Date() as unknown as Record<string, number[]> })).toThrow(
      /plain object/i
    );
  });

  test("defines __proto__ as an own enumerable data property without mutating prototype", () => {
    const fields = Object.create(null);
    fields["__proto__"] = ["a", { nested: 1 }];
    const events = eventSpace({ Proto: fields });
    expect(events).toHaveLength(2);
    expect(Object.getPrototypeOf(events[0])).toBe(Object.prototype);
    expect(Object.getPrototypeOf(events[1])).toBe(Object.prototype);
    expect(Object.prototype.hasOwnProperty.call(events[0], "__proto__")).toBe(true);
    expect(Object.getOwnPropertyDescriptor(events[0], "__proto__")?.value).toBe("a");
    expect(Object.getOwnPropertyDescriptor(events[1], "__proto__")?.value).toEqual({ nested: 1 });
  });

  test("integrates directly with Machine.verify()", () => {
    type OrderState =
      | { phase: "Draft" }
      | { phase: "Placed"; qty: number; express: boolean }
      | { phase: "Cancelled" };

    const events = eventSpace({
      Submit: { qty: [1, 2, 3], express: [true, false] },
      Cancel: {},
    });

    const machine = new Machine({
      init: { phase: "Draft" } as OrderState,
      events,
      phase: "phase",
      terminal: (s) => s.phase === "Cancelled",
      transition(state, ev) {
        if (state.phase === "Draft" && ev.type === "Submit") {
          return [
            { phase: "Placed", qty: ev.qty, express: ev.express },
            [],
          ];
        }
        if (state.phase !== "Cancelled" && ev.type === "Cancel") {
          return [{ phase: "Cancelled" }, []];
        }
        return null;
      },
    })
      .invariant("qtyInDomain", (s) =>
        s.phase === "Placed" ? s.qty >= 1 && s.qty <= 3 : true
      )
      .terminalImmutable()
      .canAlwaysReachTerminal();

    const report = machine.verify(100).assertOk();
    expect(report.ok).toBe(true);
    expect(report.exhaustive).toBe(true);
    // Draft + 6 Placed + Cancelled = 8 states
    expect(report.statesExplored).toBe(8);
  });

  test("catches seeded bug missed by incomplete hand-written list and fails closed on empty/unbounded domains", () => {
    type CheckoutState =
      | { phase: "Idle" }
      | { phase: "Charged"; total: number }
      | { phase: "Done" };

    type CheckoutEvent =
      | {
          type: "Apply";
          tier: "Standard" | "Vip";
          coupon: "None" | "HalfOff" | "FreeShip";
          express: boolean;
        }
      | { type: "Finish" };

    const makeMachine = (events: readonly CheckoutEvent[]) =>
      new Machine({
        init: { phase: "Idle" } as CheckoutState,
        events,
        phase: "phase",
        terminal: (s) => s.phase === "Done",
        transition(state, ev) {
          if (state.phase === "Idle" && ev.type === "Apply") {
            // Seeded double-discount bug: only reachable for (Vip, HalfOff, express = true).
            let total = 100;
            if (ev.tier === "Vip" && ev.coupon === "HalfOff" && ev.express) {
              total = -10;
            } else if (ev.coupon === "HalfOff") {
              total = 50;
            } else if (ev.express) {
              total = 120;
            }
            return [{ phase: "Charged", total }, []];
          }
          if (state.phase !== "Done" && ev.type === "Finish") {
            return [{ phase: "Done" }, []];
          }
          return null;
        },
      }).invariant("non_negative_total", (s) =>
        s.phase === "Charged" ? s.total >= 0 : true
      );

    // Hand-written incomplete event list omits (Vip, HalfOff, express: true) and misses the bug.
    const incompleteEvents: CheckoutEvent[] = [
      { type: "Apply", tier: "Standard", coupon: "None", express: false },
      { type: "Apply", tier: "Standard", coupon: "HalfOff", express: true },
      { type: "Apply", tier: "Vip", coupon: "HalfOff", express: false },
      { type: "Apply", tier: "Vip", coupon: "FreeShip", express: true },
      { type: "Finish" },
    ];
    const missedReport = makeMachine(incompleteEvents).verify(100);
    expect(missedReport.ok).toBe(true);
    expect(missedReport.exhaustive).toBe(true);

    // eventSpace enumerates the full Cartesian product (2 * 3 * 2 + 1 = 13) and catches the bug.
    const fullEvents = eventSpace({
      Apply: {
        tier: ["Standard", "Vip"] as const,
        coupon: ["None", "HalfOff", "FreeShip"] as const,
        express: [true, false],
      },
      Finish: {},
    });
    expect(fullEvents).toHaveLength(13);

    const caughtReport = makeMachine(fullEvents).verify(100);
    expect(caughtReport.ok).toBe(false);
    expect(caughtReport.violation?.kind).toBe("invariant");
    expect(caughtReport.violation?.rule).toBe("non_negative_total");
    expect(caughtReport.violation?.trace).toHaveLength(1);
    expect(caughtReport.violation?.trace[0]).toEqual({
      type: "Apply",
      tier: "Vip",
      coupon: "HalfOff",
      express: true,
    });
    expect(() => caughtReport.assertOk()).toThrow();

    // Fail-closed: empty or unbounded/non-array domains throw rather than silently omitting events.
    expect(() =>
      eventSpace({
        Apply: { tier: [], coupon: ["None"], express: [true, false] },
      })
    ).toThrow(/must not be empty/i);
    expect(() =>
      eventSpace({
        Apply: {
          tier: String as unknown as string[],
          coupon: ["None"],
          express: [true, false],
        },
      })
    ).toThrow(/must be an Array/i);
  });
});
