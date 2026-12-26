/**
 * Cross-language seeded-bug test suite (TypeScript / Bun).
 *
 * Loads `conformance/seeded_bugs.json` and verifies that every known-broken
 * machine fails with the exact expected `ViolationKind`, rule name, minimum
 * counterexample trace length, and throwing `assertOk()`.
 *
 * Mirrors `crates/spectre/tests/seeded_bugs.rs` and
 * `bindings/python/tests/test_seeded_bugs.py`.
 */

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { Machine, type VerifyReport, type ViolationKind } from "../index";

interface SeededBugEntry {
  id: string;
  category: string;
  description: string;
  expected: {
    violation_kind: ViolationKind;
    rule: string;
    min_trace_len: number;
    coarse_key_lint_rule?: string;
  };
}

interface SeededBugCatalog {
  schema_version: number;
  description: string;
  bugs: SeededBugEntry[];
}

const CATALOG_PATH = resolve(
  import.meta.dir,
  "../../../conformance/seeded_bugs.json"
);
const catalog: SeededBugCatalog = JSON.parse(
  readFileSync(CATALOG_PATH, "utf-8")
);

type BugRunner = () => VerifyReport<unknown, unknown, unknown, unknown>;

const runners: Record<string, BugRunner> = {
  invariant_breach_direct: () => {
    const model = new Machine({
      init: { balance: 10 },
      phase: () => "open",
      events: () => ["withdraw_6", "overdraw"] as const,
      transition: (s, ev) => {
        if (ev === "withdraw_6" && s.balance >= 6) {
          return [{ balance: s.balance - 6 }, []];
        }
        if (ev === "overdraw") {
          return [{ balance: s.balance - 15 }, []];
        }
        return null;
      },
    }).invariant("non_negative_balance", (s) => s.balance >= 0);
    return model.verify(100);
  },

  invariant_breach_deep: () => {
    const model = new Machine({
      init: { stage: 0, credits: 3 },
      phase: (s) => `stage_${s.stage}`,
      events: (s) => {
        if (s.stage === 0) return ["step_1"] as const;
        if (s.stage === 1) return ["step_2"] as const;
        if (s.stage === 2) return ["step_3"] as const;
        if (s.stage === 3) return ["finalize_bug"] as const;
        return [] as const;
      },
      transition: (s, ev) => {
        if (s.stage === 0 && ev === "step_1") {
          return [{ stage: 1, credits: s.credits - 1 }, []];
        }
        if (s.stage === 1 && ev === "step_2") {
          return [{ stage: 2, credits: s.credits - 1 }, []];
        }
        if (s.stage === 2 && ev === "step_3") {
          return [{ stage: 3, credits: s.credits - 1 }, []];
        }
        if (s.stage === 3 && ev === "finalize_bug") {
          return [{ stage: 4, credits: s.credits - 1 }, []];
        }
        return null;
      },
    }).invariant("credits_non_negative", (s) => s.credits >= 0);
    return model.verify(100);
  },

  unreachable_target: () => {
    type Phase = "init" | "processing" | "archived";
    const model = new Machine<Phase, "start" | "reset", never, undefined, Phase>({
      init: "init",
      phase: (s) => s,
      terminal: (s) => s === "archived",
      events: (s) => {
        if (s === "init") return ["start"];
        if (s === "processing") return ["reset"];
        return [];
      },
      transition: (s, ev) => {
        if (s === "init" && ev === "start") return ["processing", []];
        if (s === "processing" && ev === "reset") return ["init", []];
        return null;
      },
    }).canAlwaysReach("target_archived", (s) => s === "archived");
    return model.verify(100);
  },

  deadlock_stuck_phase: () => {
    type Phase = "queued" | "running" | "stuck" | "done";
    const model = new Machine<
      Phase,
      "start" | "complete" | "timeout",
      never,
      undefined,
      Phase
    >({
      init: "queued",
      phase: (s) => s,
      terminal: (s) => s === "done",
      events: (s) => {
        if (s === "queued") return ["start"];
        if (s === "running") return ["complete", "timeout"];
        return [];
      },
      transition: (s, ev) => {
        if (s === "queued" && ev === "start") return ["running", []];
        if (s === "running" && ev === "complete") return ["done", []];
        if (s === "running" && ev === "timeout") return ["stuck", []];
        return null;
      },
    }).canAlwaysReachTerminal();
    return model.verify(100);
  },

  transition_rule_breach: () => {
    const model = new Machine({
      init: { version: 1 },
      phase: () => "active",
      events: (s) => {
        const evs: ("bump" | "rollback_bug")[] = [];
        if (s.version < 3) evs.push("bump");
        if (s.version >= 2) evs.push("rollback_bug");
        return evs;
      },
      transition: (s, ev) => {
        if (ev === "bump" && s.version < 3) {
          return [{ version: s.version + 1 }, []];
        }
        if (ev === "rollback_bug" && s.version >= 2) {
          return [{ version: s.version - 1 }, []];
        }
        return null;
      },
    }).post("version_monotonic", (prev, _ev, next) => next.version >= prev.version);
    return model.verify(100);
  },

  pre_condition_breach: () => {
    const model = new Machine({
      init: { authed: false },
      phase: (s) => (s.authed ? "member" : "guest"),
      events: (s) =>
        s.authed ? (["delete_account"] as const) : (["login", "delete_account"] as const),
      transition: (s, ev) => {
        if (ev === "login" && !s.authed) return [{ authed: true }, []];
        if (ev === "delete_account") return [{ authed: false }, []];
        return null;
      },
    }).pre("delete_requires_auth", (s, ev) => ev !== "delete_account" || s.authed);
    return model.verify(100);
  },

  phase_rule_breach: () => {
    type OrderState = { phase: "draft" | "paid"; amount: number };
    const model = new Machine<
      OrderState,
      "set_amount" | "pay_zero_bug",
      never,
      undefined,
      "draft" | "paid",
      "phase"
    >({
      init: { phase: "draft", amount: 0 },
      phase: "phase",
      terminal: (s) => s.phase === "paid",
      events: (s) =>
        s.phase === "draft" ? ["set_amount", "pay_zero_bug"] : [],
      transition: (s, ev) => {
        if (s.phase === "draft" && ev === "set_amount") {
          return [{ phase: "draft", amount: 100 }, []];
        }
        if (s.phase === "draft" && ev === "pay_zero_bug") {
          return [{ phase: "paid", amount: s.amount }, []];
        }
        return null;
      },
    }).inPhase("paid", "paid_requires_positive_amount", (s) => s.amount > 0);
    return model.verify(100);
  },

  bounded_starvation_failure: () => {
    type WorkerState = {
      phase: "idle" | "retrying" | "done";
      toggle: boolean;
    };
    const model = new Machine<
      WorkerState,
      "succeed" | "enter_retry_loop" | "spin",
      never,
      undefined,
      "idle" | "retrying" | "done",
      "phase"
    >({
      init: { phase: "idle", toggle: false },
      phase: "phase",
      terminal: (s) => s.phase === "done",
      events: (s) => {
        if (s.phase === "idle") return ["succeed", "enter_retry_loop"];
        if (s.phase === "retrying") return ["spin"];
        return [];
      },
      transition: (s, ev) => {
        if (s.phase === "idle" && ev === "succeed") {
          return [{ phase: "done", toggle: s.toggle }, []];
        }
        if (s.phase === "idle" && ev === "enter_retry_loop") {
          return [{ phase: "retrying", toggle: false }, []];
        }
        if (s.phase === "retrying" && ev === "spin") {
          return [{ phase: "retrying", toggle: !s.toggle }, []];
        }
        return null;
      },
    }).canAlwaysReach("progress_done", (s) => s.phase === "done");
    return model.verify(100);
  },

  custom_state_key_bug_still_caught: () => {
    const model = new Machine({
      init: { count: 0, auxTick: 0, corrupted: false },
      phase: (s) => (s.corrupted ? "corrupted" : "active"),
      stateKey: (s) => ({ count: s.count, corrupted: s.corrupted }),
      events: (s) => {
        const evs: ("tick" | "corrupt")[] = [];
        if (s.count < 2) evs.push("tick");
        if (s.count === 2 && !s.corrupted) evs.push("corrupt");
        return evs;
      },
      transition: (s, ev) => {
        if (ev === "tick" && s.count < 2) {
          return [
            { count: s.count + 1, auxTick: s.auxTick + 1, corrupted: s.corrupted },
            [],
          ];
        }
        if (ev === "corrupt" && s.count === 2 && !s.corrupted) {
          return [
            { count: s.count, auxTick: s.auxTick + 1, corrupted: true },
            [],
          ];
        }
        return null;
      },
    }).invariant("not_corrupted", (s) => !s.corrupted);
    return model.verify(50);
  },

  coarse_state_key_hides_bug_caught_by_soundness: () => {
    return buildCoarseTrapMachine(false).verify(100);
  },
};

type CoarseTrapPhase = "init" | "active" | "primed" | "done";
type CoarseTrapState = {
  phase: CoarseTrapPhase;
  armed: boolean;
  exploded: boolean;
};

function buildCoarseTrapMachine(useCoarseStateKey: boolean) {
  return new Machine<
    CoarseTrapState,
    "go_safe" | "go_armed" | "step" | "detonate",
    never,
    undefined,
    CoarseTrapPhase,
    "phase"
  >({
    init: { phase: "init", armed: false, exploded: false },
    phase: "phase",
    terminal: (s) => s.phase === "done",
    ...(useCoarseStateKey ? { stateKey: (s) => s.phase } : {}),
    events: (s) => {
      if (s.phase === "init") return ["go_safe", "go_armed"];
      if (s.phase === "active") return ["step"];
      if (s.phase === "primed") return ["detonate"];
      return [];
    },
    transition: (s, ev) => {
      if (s.phase === "init" && ev === "go_safe") {
        return [{ phase: "active", armed: false, exploded: false }, []];
      }
      if (s.phase === "init" && ev === "go_armed") {
        return [{ phase: "active", armed: true, exploded: false }, []];
      }
      if (s.phase === "active" && ev === "step") {
        if (s.armed) {
          return [{ phase: "primed", armed: true, exploded: false }, []];
        }
        return [{ phase: "done", armed: false, exploded: false }, []];
      }
      if (s.phase === "primed" && ev === "detonate") {
        return [{ phase: "done", armed: true, exploded: true }, []];
      }
      return null;
    },
  }).invariant("never_explode", (s) => !s.exploded);
}

const coarseKeyRunners: Record<string, BugRunner> = {
  coarse_state_key_hides_bug_caught_by_soundness: () =>
    buildCoarseTrapMachine(true).verify(100),
};

describe("Cross-language seeded-bug suite (conformance/seeded_bugs.json)", () => {
  test("runner covers every catalog ID with no missing or extra entries", () => {
    const catalogIds = catalog.bugs.map((b) => b.id);
    const uniqueCatalogIds = new Set(catalogIds);
    expect(uniqueCatalogIds.size).toBe(catalogIds.length);
    expect([...uniqueCatalogIds].sort()).toEqual(Object.keys(runners).sort());

    const expectedCoarseKeyIds = catalog.bugs
      .filter((b) => b.expected.coarse_key_lint_rule !== undefined)
      .map((b) => b.id)
      .sort();
    expect(expectedCoarseKeyIds).toEqual(Object.keys(coarseKeyRunners).sort());
  });

  for (const bug of catalog.bugs) {
    test(`${bug.id} -> ${bug.expected.violation_kind} (${bug.expected.rule})`, () => {
      const runner = runners[bug.id];
      expect(runner).toBeDefined();
      const report = runner();

      expect(report.ok).toBe(false);
      expect(report.violation).toBeDefined();
      expect(report.violation?.kind).toBe(bug.expected.violation_kind);
      expect(report.violation?.rule).toBe(bug.expected.rule);
      expect(report.violation?.trace.length).toBeGreaterThanOrEqual(
        bug.expected.min_trace_len
      );
      expect(() => report.assertOk()).toThrow();

      if (bug.expected.coarse_key_lint_rule !== undefined) {
        const coarseRunner = coarseKeyRunners[bug.id];
        expect(coarseRunner).toBeDefined();
        const coarseReport = coarseRunner();

        // Side 1: overly coarse stateKey hides the 2-step invariant breach from naive verify().
        expect(coarseReport.ok).toBe(true);
        expect(coarseReport.violation).toBeUndefined();

        // Side 2: state_key_soundness catches the behavioral mismatch and assertOk() throws.
        expect(coarseReport.hasLints).toBe(true);
        expect(
          coarseReport.lints.some(
            (w) => w.rule === bug.expected.coarse_key_lint_rule
          )
        ).toBe(true);
        expect(() => coarseReport.assertOk()).toThrow();
      }
    });
  }
});
