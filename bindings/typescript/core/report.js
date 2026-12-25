"use strict";

const { canonicalize } = require("./canonicalize.js");

function buildMissingPhasesFn(reachedPhases) {
  let reachedKeys = null;
  return (expected) => {
    if (reachedKeys === null) {
      reachedKeys = new Set(reachedPhases.map(canonicalize));
    }
    const missing = [];
    const seen = new Set();
    for (const p of expected) {
      const k = canonicalize(p);
      if (!reachedKeys.has(k) && !seen.has(k)) {
        seen.add(k);
        missing.push(p);
      }
    }
    return missing;
  };
}

function buildLintReportView(rawSnap, phases) {
  const reachedPhases = rawSnap.reachedPhaseIds.map((id) => phases.get(id));
  return {
    ok: rawSnap.ok,
    statesExplored: rawSnap.statesExplored,
    transitionsExplored: rawSnap.transitionsExplored,
    phasesReached: rawSnap.phasesReached,
    exhaustive: rawSnap.exhaustive,
    reachedPhases,
    deadEndStates: rawSnap.deadEndStates,
    maxBranching: rawSnap.maxBranching,
    counters: rawSnap.counters || {},
    maxima: rawSnap.maxima || {},
    assumptions: rawSnap.assumptions || [],
    lints: [],
    hasLints: false,
    missingPhases: buildMissingPhasesFn(reachedPhases),
  };
}

function hydrateReport(raw, bridge, isFuzzing = false) {
  const reachedPhases = raw.reachedPhases.map((id) => bridge.phases.get(id));
  const pretty = raw.pretty;
  const compact = raw.compact;
  const json = raw.json;
  const report = {
    ok: raw.ok,
    statesExplored: raw.statesExplored,
    transitionsExplored: raw.transitionsExplored,
    phasesReached: raw.phasesReached,
    exhaustive: raw.exhaustive,
    lints: raw.lints,
    reachedPhases,
    deadEndStates: raw.deadEndStates,
    maxBranching: raw.maxBranching,
    counters: raw.counters || {},
    maxima: raw.maxima || {},
    assumptions: raw.assumptions || [],
    hasLints: raw.hasLints,
    assertOk(options) {
      if (!report.ok) {
        throw new Error(pretty);
      }
      const requireExhaustive =
        options && options.exhaustive !== undefined
          ? options.exhaustive
          : true;
      if (requireExhaustive && !report.exhaustive) {
        throw new Error(
          `Spectre: exhaustive verification required (no violation found, but exploration did not saturate)\n${pretty}`
        );
      }
      const allowLints = Boolean(options && options.allowLints);
      if (!allowLints && report.hasLints) {
        throw new Error(
          `Spectre: verification failed with ${report.lints.length} lint warning(s):\n${pretty}`
        );
      }
      return report;
    },
    formatPretty() {
      return pretty;
    },
    formatCompact() {
      return compact;
    },
    formatJson() {
      return json;
    },
    missingPhases: buildMissingPhasesFn(reachedPhases),
  };
  if (raw.violation) {
    const v = raw.violation;
    const violation = {
      kind: v.kind,
      rule: v.rule,
      message: v.message,
      trace: v.trace.map((k) => bridge.events.get(k)),
      seedIndex: v.seedIndex ?? 0,
      steps: v.steps.map((s) => ({
        step: s.step,
        event: bridge.events.get(s.event),
        prevState: bridge.states.get(s.prevState),
        nextState: bridge.states.get(s.nextState),
        effects: s.effects.map((fx) => bridge.effects.get(fx)),
      })),
    };
    if (v.shrunkFrom !== undefined && v.shrunkFrom !== null) {
      violation.shrunkFrom = v.shrunkFrom;
    }
    if (v.fuzzRepro !== undefined && v.fuzzRepro !== null) {
      violation.fuzzRepro = v.fuzzRepro;
    }
    report.violation = violation;
  }
  return report;
}

function validateMaxStates(value, allowZero = false) {
  if (value === undefined) return;
  const min = allowZero ? 0 : 1;
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < min
  ) {
    throw new RangeError(
      allowZero
        ? `maxStates must be a non-negative safe integer (got ${String(value)})`
        : `maxStates must be a positive safe integer >= 1 (got ${String(value)})`
    );
  }
}

function validateMaxDepth(value) {
  if (value === undefined) return;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(
      `maxDepth must be a non-negative safe integer (got ${String(value)})`
    );
  }
}

function normalizeFuzzOption(fuzz) {
  if (fuzz === undefined || fuzz === false || fuzz === null) {
    return undefined;
  }
  if (fuzz === true) {
    return {};
  }
  if (typeof fuzz === "object" && !Array.isArray(fuzz)) {
    if (
      fuzz.iterations !== undefined &&
      (!Number.isInteger(fuzz.iterations) || fuzz.iterations < 1)
    ) {
      throw new RangeError(
        `fuzz.iterations must be a finite integer >= 1 (got ${fuzz.iterations})`
      );
    }
    if (
      fuzz.maxSteps !== undefined &&
      (!Number.isInteger(fuzz.maxSteps) || fuzz.maxSteps < 1)
    ) {
      throw new RangeError(
        `fuzz.maxSteps must be a finite integer >= 1 (got ${fuzz.maxSteps})`
      );
    }
    return {
      iterations: fuzz.iterations,
      maxSteps: fuzz.maxSteps,
      rngSeed: fuzz.rngSeed,
    };
  }
  throw new TypeError(
    "fuzz option must be a boolean or an object { iterations?, maxSteps?, rngSeed? }"
  );
}

function formatRunnerViolation(kind, rule, message, trace) {
  const lines = [`FAIL [${kind}] ${rule}: ${message}`];
  if (trace.length === 0) {
    lines.push("  trace: (initial state, 0 steps)");
  } else {
    const stepWord = trace.length === 1 ? "step" : "steps";
    lines.push(`  trace (${trace.length} ${stepWord}):`);
    for (let i = 0; i < trace.length; i++) {
      lines.push(`    ${i + 1}. ${canonicalize(trace[i])}`);
    }
  }
  return lines.join("\n");
}

module.exports = {
  buildLintReportView,
  hydrateReport,
  validateMaxStates,
  validateMaxDepth,
  normalizeFuzzOption,
  formatRunnerViolation,
};
