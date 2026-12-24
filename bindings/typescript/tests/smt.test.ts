import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import fs from "node:fs";

import * as spectre from "../index.js";
import {
  BuiltIn,
  Cvc5,
  Machine,
  SmtBackend,
  SmtProof,
  SmtProofBuilder,
  SmtReport,
  Z3,
  smt,
} from "../index.js";

function hasLocalSolver(envVar: string, binName: string, cachedPath: string | null): boolean {
  const override = process.env[envVar];
  if (override && fs.existsSync(override)) return true;
  if (cachedPath && fs.existsSync(cachedPath)) return true;
  const res = spawnSync(binName, ["--version"], { stdio: "ignore" });
  return res.status === 0;
}

function makeCounterMachine(cap: number | bigint = 1_000_000_000, offByOne = false) {
  return new Machine<{ count: smt.U64 }, "inc" | "dec">({
    init: { count: smt.U64(0) },
    events: () => ["inc", "dec"],
    transition: (s, ev) => {
      if (ev === "inc") {
        const guard = offByOne ? s.count.le(cap) : s.count.lt(cap);
        return smt.run(smt.when(guard, { count: s.count.add(1) }));
      }
      return smt.run(smt.when(s.count.gt(0), { count: s.count.sub(1) }));
    },
  });
}

function makeLedgerMachine(total = 1_000_000, buggy = false) {
  type State = { available: smt.U64; reserved: smt.U64 };
  type Event = { kind: "reserve" | "release"; amount: smt.U64 };
  return new Machine<State, Event>({
    init: { available: smt.U64(total), reserved: smt.U64(0) },
    events: () => [
      { kind: "reserve", amount: smt.U64(1) },
      { kind: "release", amount: smt.U64(1) },
    ],
    transition: (s, ev) => {
      if (ev.kind === "reserve") {
        if (buggy) {
          return smt.run(
            smt.when(
              ev.amount
                .gt(0)
                .and(s.available.ge(ev.amount))
                .and(s.reserved.add(ev.amount).add(1).le(total)),
              {
                available: s.available.sub(ev.amount),
                reserved: s.reserved.add(ev.amount).add(1),
              }
            )
          );
        }
        return smt.run(
          smt.when(
            ev.amount
              .gt(0)
              .and(s.available.ge(ev.amount))
              .and(s.reserved.add(ev.amount).le(total)),
            {
              available: s.available.sub(ev.amount),
              reserved: s.reserved.add(ev.amount),
            }
          )
        );
      }
      return smt.run(
        smt.when(
          ev.amount
            .gt(0)
            .and(s.reserved.ge(ev.amount))
            .and(s.available.add(ev.amount).le(total)),
          {
            available: s.available.add(ev.amount),
            reserved: s.reserved.sub(ev.amount),
          }
        )
      );
    },
  });
}

describe("SMT BuiltIn backend (SmtProof.forMachine)", () => {
  test("exports SmtBackend namespace and enforces SmtProof.forMachine as single entrypoint", () => {
    expect(SmtBackend.BuiltIn).toBe(BuiltIn);
    expect(SmtBackend.Z3).toBe(Z3);
    expect(SmtBackend.Cvc5).toBe(Cvc5);
    expect(smt.SmtProof).toBe(SmtProof);
    expect(smt.SmtProofBuilder).toBe(SmtProofBuilder);
    expect(smt.SmtReport).toBe(SmtReport);
    expect("SymInt" in spectre).toBe(false);
    expect("SymBool" in spectre).toBe(false);
    expect("SymInt" in smt).toBe(false);
    expect("SymBool" in smt).toBe(false);
    expect(() => new (SmtProof as unknown as new () => unknown)()).toThrow(TypeError);
  });

  test("proves bounded counter over billion-scale domain", () => {
    const m = makeCounterMachine(1_000_000_000);
    const report = SmtProof.forMachine(m, { events: { inc: "inc", dec: "dec" } })
      .invariant("within_cap", (s) => s.count.le(1_000_000_000))
      .verify(new BuiltIn())
      .assertOk();

    expect(report.isProved).toBe(true);
    expect(report.status).toBe("proved");
    expect(report.obligationsChecked).toBeGreaterThanOrEqual(2);
    expect(report.formatCompact()).toContain("PASS [smt]");
    const parsed = JSON.parse(report.formatJson());
    expect(parsed.status).toBe("proved");
  });

  test("supports default and string backend names plus config", () => {
    const m = makeCounterMachine(100);
    const builder = SmtProof.forMachine(m, { events: { inc: "inc", dec: "dec" } }).invariant(
      "cap",
      (s) => s.count.le(100)
    );
    expect(builder.verify().isProved).toBe(true);
    expect(builder.verify("builtin").isProved).toBe(true);
    expect(builder.verify(new BuiltIn(), { timeoutMs: 2_000 }).isProved).toBe(true);
  });

  test("supports Bool fields and ITE combinators", () => {
    const m = new Machine<{ active: smt.Bool; count: smt.U64 }, "activate" | "bump">({
      init: { active: smt.Bool(false), count: smt.U64(0) },
      events: () => ["activate", "bump"],
      transition: (s, ev) => {
        if (ev === "activate") {
          return smt.run(smt.when(s.active.not(), { ...s, active: smt.Bool(true) }));
        }
        const nxt = smt.U64.ite(s.active, s.count.add(1), s.count);
        return smt.run(smt.when(s.count.lt(10), { ...s, count: nxt }));
      },
    });
    const rep = SmtProof.forMachine(m, { events: { activate: "activate", bump: "bump" } })
      .invariant("bounded", (s) => s.count.le(10))
      .verify(new BuiltIn())
      .assertOk();
    expect(rep.isProved).toBe(true);
  });

  test("refutes counterexample and assertOk throws", () => {
    const m = makeCounterMachine(1_000_000_000, true);
    const report = SmtProof.forMachine(m, { events: { inc: "inc", dec: "dec" } })
      .invariant("within_cap", (s) => s.count.le(1_000_000_000))
      .verify(new BuiltIn());

    expect(report.isCounterexample).toBe(true);
    expect(report.isInductiveStep).toBe(true);
    expect(report.phase).toBe("step:inc");
    expect(report.invariant).toBe("within_cap");
    expect(report.counterexample?.count).toBe(1_000_000_000);
    expect(() => report.assertOk()).toThrow();
  });

  test("assume constrains proof, records report.assumptions, and detects vacuous", () => {
    const m = makeCounterMachine(1_000);
    const proved = SmtProof.forMachine(m, { events: { inc: "inc", dec: "dec" } })
      .assume("cap_hint", (s) => s.count.le(1_000))
      .invariant("within_cap", (s) => s.count.le(1_000))
      .verify(new BuiltIn())
      .assertOk();
    expect(proved.assumptions).toEqual(["cap_hint"]);

    const vacuous = SmtProof.forMachine(m, { events: { inc: "inc", dec: "dec" } })
      .assume("impossible", (s) => s.count.gt(5))
      .invariant("within_cap", (s) => s.count.le(1_000))
      .verify(new BuiltIn());
    expect(vacuous.isVacuous).toBe(true);
    expect(() => vacuous.assertOk()).toThrow();
  });

  test("SmtProof.forMachine catches U64 overflow automatically", () => {
    const m = new Machine<{ n: smt.U64 }, "inc">({
      init: { n: smt.U64(0) },
      events: () => ["inc"],
      transition: (s, _ev) => smt.run(smt.when(true, { n: s.n.add(1) })),
    });
    const rep = SmtProof.forMachine(m, { events: { inc: "inc" } })
      .invariant("non_neg", (s) => s.n.ge(0))
      .verify(new BuiltIn());
    expect(rep.isCounterexample).toBe(true);
    expect(rep.phase).toBe("step:inc");
    expect(rep.invariant).toBe("bounds:n");
    expect(rep.counterexample?.n).toBe((1n << 64n) - 1n);
  });

  test("SmtProof.forMachine Proxy sentinel rejects non-SMT field access immediately", () => {
    const m = new Machine<{ n: smt.U64; tag: string }, "step">({
      init: { n: smt.U64(0), tag: "secret" },
      events: () => ["step"],
      transition: (s, _ev) => {
        void s.tag;
        return smt.run(smt.when(true, { ...s, n: s.n.add(1) }));
      },
    });
    expect(() => SmtProof.forMachine(m, { events: { step: "step" } })).toThrow(/Non-SMT field/);
  });
});

describe("SMT external backends (Z3 & cvc5) + Full Machine Integration", () => {
  test("relational conservation: BuiltIn Unknown, Z3/cvc5 Proved and Refuted", () => {
    const good = makeLedgerMachine(1_000_000, false);
    const bad = makeLedgerMachine(1_000_000, true);
    const events = [
      ["reserve", { kind: "reserve", amount: smt.U64 }],
      ["release", { kind: "release", amount: smt.U64 }],
    ] as const;

    const goodBuilder = SmtProof.forMachine(good, { events }).invariant("conservation", (s) =>
      s.available.add(s.reserved).eq(1_000_000)
    );
    const badBuilder = SmtProof.forMachine(bad, { events }).invariant("conservation", (s) =>
      s.available.add(s.reserved).eq(1_000_000)
    );

    expect(goodBuilder.verify(new BuiltIn()).isUnknown).toBe(true);
    expect(goodBuilder.toSmtlib2Base()).toContain("(check-sat)");
    expect(goodBuilder.toSmtlib2Step(0)).toContain("(check-sat)");

    if (hasLocalSolver("SPECTRE_Z3_BIN", "z3", Z3.cachedBinaryPath())) {
      expect(goodBuilder.verify(new Z3()).assertOk().isProved).toBe(true);
      expect(badBuilder.verify(new Z3()).isCounterexample).toBe(true);
    }
    if (hasLocalSolver("SPECTRE_CVC5_BIN", "cvc5", Cvc5.cachedBinaryPath())) {
      expect(goodBuilder.verify(new Cvc5()).assertOk().isProved).toBe(true);
      expect(badBuilder.verify(new Cvc5()).isCounterexample).toBe(true);
    }
  });

  test("div, mod, and per-transition params work with Z3 and cvc5", () => {
    type State = { credits: smt.U64; buckets: smt.U64 };
    type Event = { kind: "add"; amount: smt.U64 };
    const m = new Machine<State, Event>({
      init: { credits: smt.U64(0), buckets: smt.U64(0) },
      events: () => [{ kind: "add", amount: smt.U64(10) }],
      transition: (s, ev) => {
        const nxt = s.credits.add(ev.amount);
        return smt.run(
          smt.when(
            ev.amount.gt(0).and(ev.amount.le(1_000)).and(s.credits.le(1_000_000)),
            { credits: nxt, buckets: nxt.div(10) }
          )
        );
      },
    });
    const builder = SmtProof.forMachine(m, {
      events: [["add", { kind: "add", amount: smt.U64 }]],
    })
      .invariant("buckets_exact", (s) => s.buckets.eq(s.credits.div(10)))
      .invariant("mod_bounded", (s) => s.credits.mod(10).lt(10));

    const stepSmt = builder.toSmtlib2Step(0);
    expect(stepSmt).toContain("div");
    expect(stepSmt).toContain("mod");

    if (hasLocalSolver("SPECTRE_Z3_BIN", "z3", Z3.cachedBinaryPath())) {
      expect(builder.verify(new Z3()).assertOk().isProved).toBe(true);
    }
    if (hasLocalSolver("SPECTRE_CVC5_BIN", "cvc5", Cvc5.cachedBinaryPath())) {
      expect(builder.verify(new Cvc5()).assertOk().isProved).toBe(true);
    }
  });

  test("SmtProof.forMachine runs OrderMachine in Actor, BFS, and SMT from one transition", () => {
    const PHASES = ["open", "filled", "cancelled"] as const;
    type OrderPhase = (typeof PHASES)[number];
    type OrderState = {
      phase: smt.Enum<OrderPhase>;
      target: smt.U64;
      filled: smt.U64;
      orderId: string;
    };
    type OrderEvent = { kind: "fill"; qty: smt.U64 } | { kind: "cancel" };

    const machine = new Machine<OrderState, OrderEvent, string, undefined, OrderPhase>({
      init: {
        phase: smt.Enum("open", PHASES),
        target: smt.U64(10),
        filled: smt.U64(0),
        orderId: "ord-42",
      },
      events: () => [
        { kind: "fill", qty: smt.U64(4) },
        { kind: "fill", qty: smt.U64(6) },
        { kind: "cancel" },
      ],
      phase: (s) => s.phase.get(),
      terminal: (s) => s.phase.get() !== "open",
      transition: (s, ev) => {
        if (ev.kind === "fill") {
          const canFill = s.phase
            .is("open")
            .and(ev.qty.gt(0))
            .and(s.filled.add(ev.qty).le(s.target));
          const done = s.filled.add(ev.qty).eq(s.target);
          return smt.run(
            smt
              .whenWith(
                canFill.and(done),
                { ...s, phase: smt.Enum("filled", PHASES), filled: s.filled.add(ev.qty) },
                ["order_filled"]
              )
              .orElse(
                smt.whenWith(
                  canFill.and(done.not()),
                  { ...s, filled: s.filled.add(ev.qty) },
                  ["partial_fill"]
                )
              )
          );
        }
        return smt.run(
          smt.whenWith(
            s.phase.is("open"),
            { ...s, phase: smt.Enum("cancelled", PHASES) },
            ["order_cancelled"]
          )
        );
      },
    }).invariant("filled_le_target", (s) => s.filled.le(s.target).get());

    const actor = machine.actor();
    const out1 = actor.step({ kind: "fill", qty: smt.U64(4) });
    expect(out1.accepted).toBe(true);
    expect(out1.effects).toEqual(["partial_fill"]);
    const out2 = actor.step({ kind: "fill", qty: smt.U64(6) });
    expect(out2.accepted).toBe(true);
    expect(out2.effects).toEqual(["order_filled"]);
    expect(actor.isTerminal).toBe(true);

    const bfsRep = machine.verify(1_000).assertOk();
    expect(bfsRep.exhaustive).toBe(true);

    const builder = SmtProof.forMachine(machine, {
      events: [
        ["fill", { kind: "fill", qty: smt.U64 }],
        ["cancel", { kind: "cancel" }],
      ],
    })
      .assume("target_bounded", (s) => s.target.le(1_000_000))
      .invariant("filled_le_target", (s) => s.filled.le(s.target))
      .invariant("filled_phase_complete", (s) =>
        s.phase.is("filled").implies(s.filled.eq(s.target))
      );

    if (hasLocalSolver("SPECTRE_Z3_BIN", "z3", Z3.cachedBinaryPath())) {
      expect(builder.verify(new Z3()).assertOk().isProved).toBe(true);
    }
    if (hasLocalSolver("SPECTRE_CVC5_BIN", "cvc5", Cvc5.cachedBinaryPath())) {
      expect(builder.verify(new Cvc5()).assertOk().isProved).toBe(true);
    }
  });
});
