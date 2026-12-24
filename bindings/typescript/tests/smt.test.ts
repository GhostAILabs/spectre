import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import { spawnSync } from "node:child_process";

import {
  BuiltIn,
  Cvc5,
  Machine,
  SmtBackend,
  SmtProof,
  SmtReport,
  SymBool,
  SymInt,
  Z3,
  smt,
} from "../index";

function hasLocalSolver(
  envVar: string,
  exeName: string,
  cachedPath: string | null
): boolean {
  if (process.env[envVar]) {
    return true;
  }
  const probe = spawnSync(exeName, ["--version"], { stdio: "ignore" });
  if (!probe.error && probe.status === 0) {
    return true;
  }
  if (cachedPath !== null && fs.existsSync(cachedPath)) {
    return true;
  }
  return false;
}

function conservationProof(): SmtProof {
  const a = SymInt.var("a");
  const b = SymInt.var("b");
  const total = 1_000_000_000;
  return new SmtProof()
    .var("a", 0, total)
    .var("b", 0, total)
    .init(a.eq(total).and(b.eq(0)))
    .invariant("conservation", a.add(b).eq(total))
    .transition("transfer_ab", a.gt(0), { a: a.sub(1), b: b.add(1) })
    .transition("transfer_ba", b.gt(0), { a: a.add(1), b: b.sub(1) });
}

function buggyConservationProof(): SmtProof {
  const a = SymInt.var("a");
  const b = SymInt.var("b");
  return new SmtProof()
    .var("a", 0, 1_000)
    .var("b", 0, 1_000)
    .init(a.eq(500).and(b.eq(500)))
    .invariant("conservation", a.add(b).eq(1_000))
    .transition("mint_bug", a.gt(0).and(b.le(998)), {
      a: a.sub(1),
      b: b.add(2),
    });
}

describe("SMT BuiltIn backend", () => {
  test("exports SmtBackend namespace and classes", () => {
    expect(SmtBackend.BuiltIn).toBe(BuiltIn);
    expect(SmtBackend.Z3).toBe(Z3);
    expect(SmtBackend.Cvc5).toBe(Cvc5);
    expect(new BuiltIn().name).toBe("built-in");
    expect(Z3.withBinary("z3").name).toBe("z3");
    expect(Cvc5.withBinary("cvc5").name).toBe("cvc5");
  });

  test("proves bounded counter over huge domain", () => {
    const count = SymInt.var("count");
    const limit = 1_000_000_000;
    const report = new SmtProof()
      .var("count", 0, limit)
      .init(count.eq(0))
      .invariant("non_negative", count.ge(0))
      .invariant("within_limit", count.le(limit))
      .transition("inc", count.lt(limit), { count: count.add(1) })
      .transition("dec", count.gt(0), { count: count.sub(1) })
      .verify(new BuiltIn())
      .assertOk();

    expect(report).toBeInstanceOf(SmtReport);
    expect(report.isProved).toBe(true);
    expect(report.isCounterexample).toBe(false);
    expect(report.isVacuous).toBe(false);
    expect(report.isUnknown).toBe(false);
    expect(report.status).toBe("proved");
    expect(report.method).toBe("interval-refinement");
    expect(report.counterexample).toBeNull();
    expect(report.obligationsChecked).toBeGreaterThan(0);
    expect(report.formatPretty()).toContain("proved");
    expect(report.formatCompact()).toContain("PASS");
    expect(JSON.parse(report.formatJson()).status).toBe("proved");
  });

  test("supports default and string backend names plus bigint bounds", () => {
    const x = SymInt.var("x");
    const bigLimit = 10_000_000_000_000_000_000n;
    const proof = new SmtProof()
      .var("x", 0n, bigLimit)
      .init(x.eq(0n))
      .invariant("bounded", x.ge(0n).and(x.le(bigLimit)))
      .transition("step", x.lt(bigLimit), { x: x.add(1n) });

    expect(proof.verify().isProved).toBe(true);
    expect(proof.verify("builtin").isProved).toBe(true);
    expect(proof.verify("built-in").isProved).toBe(true);
  });

  test("supports boolVar and SymBool combinators", () => {
    const active = SymBool.var("active");
    const count = SymInt.var("count");
    const report = new SmtProof()
      .boolVar("active")
      .var("count", 0, 10)
      .init(active.not().and(count.eq(0)))
      .invariant("inactive_implies_zero", active.not().implies(count.eq(0)))
      .transition("activate", active.not(), { active: true })
      .transition("inc", active.and(count.lt(10)), { count: count.add(1) })
      .transition("reset", active, { active: false, count: 0 })
      .verify(new BuiltIn())
      .assertOk();

    expect(report.isProved).toBe(true);
  });

  test("supports ite, min, max, mul, and neg", () => {
    const x = SymInt.var("x");
    const clamped = SymInt.ite(
      x.lt(10),
      SymInt.min(x.add(1), 10),
      SymInt.max(0, SymInt.const(10).sub(SymInt.const(0).mul(2).neg()))
    );
    const report = new SmtProof()
      .var("x", 0, 10)
      .init(x.eq(SymInt.const(0)))
      .invariant("in_range", x.ge(0).and(x.le(10)))
      .transitionAlways("clamp_inc", { x: clamped })
      .verify(new BuiltIn())
      .assertOk();

    expect(report.isProved).toBe(true);
  });

  test("refutes counterexample and assertOk throws", () => {
    const count = SymInt.var("count");
    const report = new SmtProof()
      .var("count", 0, 10)
      .init(count.eq(0))
      .invariant("non_negative", count.ge(0))
      .transition("bad_dec", SymBool.const(true), { count: count.sub(1) })
      .verify(new BuiltIn());

    expect(report.isProved).toBe(false);
    expect(report.isCounterexample).toBe(true);
    expect(report.status).toBe("counterexample");
    expect(report.phase).toBe("step:bad_dec");
    expect(report.counterexample).not.toBeNull();
    expect(report.counterexample?.count).toBe(0);
    expect(() => report.assertOk()).toThrow("SMT proof failed");
  });

  test("detects vacuous init", () => {
    const x = SymInt.var("x");
    const report = new SmtProof()
      .var("x", 0, 10)
      .init(x.eq(1).and(x.eq(2)))
      .invariant("always_ok", x.ge(0))
      .verify(new BuiltIn());

    expect(report.isVacuous).toBe(true);
    expect(report.status).toBe("vacuous");
    expect(report.reason).not.toBeNull();
    expect(() => report.assertOk()).toThrow();
  });

  test("returns unknown for relational invariant under BuiltIn", () => {
    const report = conservationProof().verify(new BuiltIn());
    expect(report.isUnknown).toBe(true);
    expect(report.status).toBe("unknown");
    expect(report.reason).not.toBeNull();
  });

  test("emits SMT-LIB2 scripts and validates step index", () => {
    const proof = conservationProof();
    expect(proof.toSmtlib2Base()).toContain("(check-sat)");
    expect(proof.toSmtlib2Step(0)).toContain("(check-sat)");
    expect(() => proof.toSmtlib2Step(99)).toThrow();
    expect(() => proof.toSmtlib2Step(-1)).toThrow();
  });

  test("validates config and backend arguments", () => {
    const x = SymInt.var("x");
    const proof = new SmtProof()
      .var("x", 0, 10)
      .init(x.eq(0))
      .invariant("ok", x.ge(0));

    const r = proof.verify(new BuiltIn(), {
      timeoutMs: 2_000,
      heuristicProbes: 64,
      rngSeed: 42n,
    });
    expect(r.isProved).toBe(true);

    expect(() => proof.verify("bogus" as unknown as SmtBackend)).toThrow();
    expect(() => SymInt.const(1.5)).toThrow();
    expect(() =>
      new SmtProof()
        .var("x", 0, 10)
        .transition("bad_map", true, new Map([["x", 1]]) as unknown as Record<string, number>)
    ).toThrow(TypeError);
  });

  test("preserves __proto__ variable name in counterexample", () => {
    const p = SymInt.var("__proto__");
    const report = new SmtProof()
      .var("__proto__", 0, 10)
      .init(p.eq(0))
      .invariant("non_negative", p.ge(0))
      .transition("dec", true, { ["__proto__"]: p.sub(1) })
      .verify(new BuiltIn());

    expect(report.isCounterexample).toBe(true);
    expect(report.counterexample).not.toBeNull();
    expect(Object.prototype.hasOwnProperty.call(report.counterexample, "__proto__")).toBe(true);
    expect(Object.getOwnPropertyDescriptor(report.counterexample, "__proto__")?.value).toBe(0);
  });

  test("rejects exponential DAG expansion cleanly", () => {
    let e = SymInt.var("x");
    for (let i = 0; i < 20; i++) {
      e = e.add(e);
    }
    const proof = new SmtProof()
      .var("x", 0, 10)
      .init(SymInt.var("x").eq(0))
      .invariant("blowup", e.eq(0));
    expect(() => proof.verify(new BuiltIn())).toThrow("node count exceeded");
    expect(() => proof.toSmtlib2Base()).toThrow("node count exceeded");
  });
});

describe("SMT external backends (Z3 & cvc5)", () => {
  test("Z3 proves relational conservation and refutes buggy transfer", () => {
    const requireZ3 = process.env.SPECTRE_REQUIRE_Z3 === "1";
    let backend: Z3;
    if (requireZ3) {
      backend = Z3.ensureInstalled();
    } else if (hasLocalSolver("SPECTRE_Z3_BIN", "z3", Z3.cachedBinaryPath())) {
      backend = new Z3();
    } else {
      return;
    }

    const proved = conservationProof().verify(backend).assertOk();
    expect(proved.isProved).toBe(true);
    expect(proved.method).toBe("z3");

    const refuted = buggyConservationProof().verify(backend);
    expect(refuted.isCounterexample).toBe(true);
    expect(refuted.phase).toBe("step:mint_bug");
    expect(refuted.invariant).toBe("conservation");
    expect(refuted.counterexample).not.toBeNull();
    const a = Number(refuted.counterexample!.a);
    const b = Number(refuted.counterexample!.b);
    expect(a + b).toBe(1_000);
  });

  test("cvc5 proves relational conservation and refutes buggy transfer", () => {
    const requireCvc5 = process.env.SPECTRE_REQUIRE_CVC5 === "1";
    let backend: Cvc5;
    if (requireCvc5) {
      backend = Cvc5.ensureInstalled();
    } else if (
      hasLocalSolver("SPECTRE_CVC5_BIN", "cvc5", Cvc5.cachedBinaryPath())
    ) {
      backend = new Cvc5();
    } else {
      return;
    }

    const proved = conservationProof().verify(backend).assertOk();
    expect(proved.isProved).toBe(true);
    expect(proved.method).toBe("cvc5");

    const refuted = buggyConservationProof().verify(backend);
    expect(refuted.isCounterexample).toBe(true);
    expect(refuted.isInductiveStep).toBe(true);
    expect(refuted.formatPretty()).toContain("inductive step failed");
    expect(refuted.phase).toBe("step:mint_bug");
    expect(refuted.invariant).toBe("conservation");
    expect(refuted.counterexample).not.toBeNull();
    const a = Number(refuted.counterexample!.a);
    const b = Number(refuted.counterexample!.b);
    expect(a + b).toBe(1_000);
  });

  test("div, mod, and per-transition params work with BuiltIn, Z3, and cvc5", () => {
    const bucket = SymInt.var("bucket");
    const bucketProof = new SmtProof()
      .var("bucket", 0, 7)
      .init(bucket.eq(0))
      .invariant("in_range", bucket.ge(0).and(bucket.lt(8)))
      .invariant("div_zero", bucket.div(8).eq(0))
      .transition("advance", SymBool.const(true), {
        bucket: bucket.add(3).mod(8),
      });
    const bRep = bucketProof.verify(new BuiltIn()).assertOk();
    expect(bRep.isInductiveStep).toBe(false);

    const sender = SymInt.var("sender");
    const recipient = SymInt.var("recipient");
    const treasury = SymInt.var("treasury");
    const amt = SymInt.var("amt");
    const fee = amt.mul(30).div(10_000);
    const net = amt.sub(fee);

    const feeProof = new SmtProof()
      .var("sender", 0, 1_000_000)
      .var("recipient", 0, 1_000_000)
      .var("treasury", 0, 1_000_000)
      .init(sender.eq(1_000_000).and(recipient.eq(0)).and(treasury.eq(0)))
      .invariant(
        "conserved",
        sender.add(recipient).add(treasury).eq(1_000_000)
      )
      .transition(
        "pay_with_fee",
        sender.ge(amt),
        {
          sender: sender.sub(amt),
          recipient: recipient.add(net),
          treasury: treasury.add(fee),
        },
        { amt: [1, 1_000_000] }
      );

    expect(feeProof.toSmtlib2Base()).not.toContain("|amt|");
    expect(feeProof.toSmtlib2Step(0)).toContain("(declare-const |amt| Int)");
    expect(feeProof.toSmtlib2Step(0)).toContain("(div ");

    if (hasLocalSolver("SPECTRE_Z3_BIN", "z3", Z3.cachedBinaryPath())) {
      const z3Rep = feeProof.verify(new Z3()).assertOk();
      expect(z3Rep.method).toBe("z3");
    }
    if (hasLocalSolver("SPECTRE_CVC5_BIN", "cvc5", Cvc5.cachedBinaryPath())) {
      const cvc5Rep = feeProof.verify(new Cvc5()).assertOk();
      expect(cvc5Rep.method).toBe("cvc5");
    }
  });

  test("assume constrains init and steps, records report.assumptions, and detects vacuous", () => {
    const x = SymInt.var("x");
    const step = SymInt.var("step");

    const withoutAssume = new SmtProof()
      .var("x", 0, 10)
      .var("step", 0, 100)
      .init(x.eq(0))
      .invariant("x_in_range", x.ge(0).and(x.le(10)))
      .transition("bump", x.le(8), { x: x.add(step) });
    expect(withoutAssume.verify(new BuiltIn()).isCounterexample).toBe(true);

    const withAssume = new SmtProof()
      .var("x", 0, 10)
      .var("step", 0, 100)
      .init(x.eq(0))
      .assume("step_small", step.ge(0).and(step.le(2)))
      .invariant("x_in_range", x.ge(0).and(x.le(10)))
      .transition("bump", x.le(8), { x: x.add(step) })
      .transition("reset", x.gt(0), { x: 0 });

    const rep = withAssume.verify(new BuiltIn()).assertOk();
    expect(rep.assumptions).toEqual(["step_small"]);
    expect(rep.formatPretty()).toContain("Assumptions: step_small");
    expect(rep.formatJson()).toContain('"assumptions":["step_small"]');

    const vacuousRep = new SmtProof()
      .var("x", 0, 10)
      .init(x.eq(5))
      .assume("contradicts_init", x.gt(7))
      .invariant("non_neg", x.ge(0))
      .verify(new BuiltIn());
    expect(vacuousRep.isVacuous).toBe(true);
    expect(vacuousRep.assumptions).toEqual(["contradicts_init"]);
    expect(vacuousRep.formatPretty()).toContain("Assumptions: contradicts_init");
  });

  test("SmtProof.forMachine runs OrderMachine in Actor, BFS, and SMT from one transition", () => {
    const PHASES = ["open", "filled", "cancelled"] as const;
    type OrderPhase = (typeof PHASES)[number];
    interface OrderState {
      phase: smt.Enum<OrderPhase>;
      target: smt.U64;
      filled: smt.U64;
      orderId: string; // opaque non-SMT metadata
    }
    type OrderEvent = { kind: "fill"; qty: smt.U64 } | { kind: "cancel" };

    const cap = 1_000_000n;
    const orderTransition = (s: OrderState, ev: OrderEvent) => {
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
              {
                ...s,
                phase: smt.Enum("filled", PHASES),
                filled: s.filled.add(ev.qty),
              },
              ["order_filled"] as const
            )
            .orElse(
              smt.whenWith(
                canFill.and(done.not()),
                {
                  ...s,
                  filled: s.filled.add(ev.qty),
                },
                ["partial_fill"] as const
              )
            )
        );
      }
      return smt.run(
        smt.whenWith(
          s.phase.is("open"),
          { ...s, phase: smt.Enum("cancelled", PHASES) },
          ["order_cancelled"] as const
        )
      );
    };

    const machine = new Machine<OrderState, OrderEvent, string>({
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
      transition: orderTransition,
      phase: (s) => s.phase.get(),
      terminal: (s) => s.phase.get() !== "open",
    }).invariant("filled_le_target", (s) => s.filled.le(s.target).get());

    // 1. Concrete Actor execution
    const actor = machine.actor();
    const out1 = actor.step({ kind: "fill", qty: smt.U64(4) });
    expect(out1.accepted).toBe(true);
    expect(out1.effects).toEqual(["partial_fill"]);
    expect(out1.state.filled.get()).toBe(4n);
    const out2 = actor.step({ kind: "fill", qty: smt.U64(6) });
    expect(out2.accepted).toBe(true);
    expect(out2.effects).toEqual(["order_filled"]);
    expect(out2.state.phase.get()).toBe("filled");
    expect(actor.isTerminal).toBe(true);

    // 2. Concrete BFS verification
    const bfsRep = machine.verify(1_000).assertOk();
    expect(bfsRep.exhaustive).toBe(true);
    expect(bfsRep.statesExplored).toBeGreaterThanOrEqual(3);

    // 3. Symbolic SMT verification derived from the same Machine
    const builder = SmtProof.forMachine(machine, {
      events: {
        fill: { kind: "fill", qty: smt.U64 },
        cancel: { kind: "cancel" },
      },
    })
      .assume("target_bounded", (s) => s.target.le(cap))
      .invariant("filled_le_target", (s) => s.filled.le(s.target))
      .invariant("filled_phase_complete", (s) =>
        s.phase.is("filled").implies(s.filled.eq(s.target))
      );

    expect(builder.toSmtlib2Base()).toContain("(check-sat)");
    expect(builder.toSmtlib2Step(0)).toContain("(check-sat)");

    if (hasLocalSolver("SPECTRE_Z3_BIN", "z3", Z3.cachedBinaryPath())) {
      builder.verify(new Z3()).assertOk();
    }
    if (hasLocalSolver("SPECTRE_CVC5_BIN", "cvc5", Cvc5.cachedBinaryPath())) {
      builder.verify(new Cvc5()).assertOk();
    }

    // Non-relational bounded counter proves under BuiltIn!
    const counterMachine = new Machine<{ n: smt.U64 }, "inc" | "dec">({
      init: { n: smt.U64(0) },
      events: () => ["inc", "dec"],
      transition: (s, ev) =>
        ev === "inc"
          ? smt.run(smt.when(s.n.lt(1_000_000), { n: s.n.add(1) }))
          : smt.run(smt.when(s.n.gt(0), { n: s.n.sub(1) })),
    });
    const counterRep = SmtProof.forMachine(counterMachine, {
      events: { inc: "inc", dec: "dec" },
    })
      .invariant("bounded", (s) => s.n.le(1_000_000))
      .verify(new BuiltIn())
      .assertOk();
    expect(counterRep.isProved).toBe(true);
  });

  test("SmtProof.forMachine Proxy sentinel rejects non-SMT field access immediately", () => {
    const leakyMachine = new Machine<{ n: smt.U64; secretTag: string }, "step">({
      init: { n: smt.U64(0), secretTag: "abc" },
      events: () => ["step"],
      transition: (s, _ev) => {
        void s.secretTag; // non-SMT field access during symbolic extraction!
        return smt.run(smt.when(true, { ...s, n: s.n.add(1) }));
      },
    });

    expect(() =>
      SmtProof.forMachine(leakyMachine, { events: { step: "step" } })
    ).toThrow(/Non-SMT field "secretTag"/);
  });

  test("SmtProof.forMachine catches U64 overflow automatically", () => {
    const buggyMachine = new Machine<{ n: smt.U64 }, "inc">({
      init: { n: smt.U64(0) },
      events: () => ["inc"],
      transition: (s, _ev) => smt.run(smt.when(true, { n: s.n.add(1) })),
    });

    const rep = SmtProof.forMachine(buggyMachine, { events: { inc: "inc" } })
      .invariant("non_neg", (s) => s.n.ge(0))
      .verify(new BuiltIn());

    expect(rep.isCounterexample).toBe(true);
    expect(rep.phase).toBe("step:inc");
    expect(rep.invariant).toBe("bounds:n");
    expect(rep.counterexample?.n).toBe((1n << 64n) - 1n);

    // Concrete U64 overflow throws RangeError on .get()
    const overflowed = smt.U64((1n << 64n) - 1n).add(1n);
    expect(() => overflowed.get()).toThrow(RangeError);
  });
});
