"use strict";

const fs = require("node:fs");
const path = require("node:path");

function loadNativeAddon() {
  const localNode = path.join(__dirname, "spectre_js.node");
  if (fs.existsSync(localNode)) {
    return require(localNode);
  }

  const libName =
    process.platform === "darwin"
      ? "libspectre_js.dylib"
      : process.platform === "win32"
        ? "spectre_js.dll"
        : "libspectre_js.so";

  const candidates = [
    path.join(__dirname, "target", "release", libName),
    path.join(__dirname, "target", "debug", libName),
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      const mod = { exports: {} };
      process.dlopen(mod, candidate);
      return mod.exports;
    }
  }

  throw new Error(
    "Failed to load native spectre_js addon. Run `cargo build --manifest-path bindings/typescript/Cargo.toml` first."
  );
}

const native = loadNativeAddon();

/**
 * Deterministic canonical JSON stringification with sorted object keys.
 * Ensures structurally equal JS values hash identically in `spectre::verify`.
 */
function canonicalize(value) {
  if (value === null) {
    return "null";
  }
  const t = typeof value;
  if (t === "undefined") {
    return "undefined";
  }
  if (t === "boolean") {
    return value ? "true" : "false";
  }
  if (t === "number") {
    if (Object.is(value, -0)) return "0";
    if (Number.isNaN(value)) return '{"__spectre_num":"NaN"}';
    if (value === Infinity) return '{"__spectre_num":"Infinity"}';
    if (value === -Infinity) return '{"__spectre_num":"-Infinity"}';
    return String(value);
  }
  if (t === "bigint") {
    return `{"__spectre_bigint":${JSON.stringify(value.toString())}}`;
  }
  if (t === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    let out = "[";
    for (let i = 0; i < value.length; i++) {
      if (i > 0) out += ",";
      out += canonicalize(value[i]);
    }
    return out + "]";
  }
  if (value instanceof Date) {
    return `{"__spectre_date":${JSON.stringify(value.toISOString())}}`;
  }
  if (value instanceof Set) {
    const items = Array.from(value, canonicalize).sort();
    return `{"__spectre_set":[${items.join(",")}]}`;
  }
  if (value instanceof Map) {
    const entries = Array.from(
      value.entries(),
      ([k, v]) => `[${canonicalize(k)},${canonicalize(v)}]`
    ).sort();
    return `{"__spectre_map":[${entries.join(",")}]}`;
  }
  if (t === "object") {
    const keys = Object.keys(value).sort();
    let out = "{";
    let first = true;
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      const v = value[k];
      if (v === undefined) continue;
      if (!first) out += ",";
      first = false;
      out += `${JSON.stringify(k)}:${canonicalize(v)}`;
    }
    return out + "}";
  }
  throw new TypeError(`Unsupported value type in spectre canonicalize: ${t}`);
}

const EMPTY_ARRAY = [];

function createInterner() {
  const byKey = new Map();
  const byId = [];
  return {
    intern(value) {
      const key = canonicalize(value);
      let id = byKey.get(key);
      if (id === undefined) {
        id = byId.length;
        byKey.set(key, id);
        byId.push(value);
      }
      return id;
    },
    internKey(key) {
      let id = byKey.get(key);
      if (id === undefined) {
        id = byId.length;
        byKey.set(key, id);
        byId.push(key);
      }
      return id;
    },
    get(id) {
      return byId[id];
    },
  };
}

function intern(cache, value) {
  const key = canonicalize(value);
  if (!cache.has(key)) {
    cache.set(key, value);
  }
  return key;
}

function normalizeRules(rules, wrap) {
  if (!rules) return undefined;
  if (Array.isArray(rules)) {
    return rules.map((entry) => ({
      name: entry.name,
      check: wrap(entry.check),
    }));
  }
  return Object.entries(rules).map(([name, check]) => ({
    name,
    check: wrap(check),
  }));
}

function buildMachineBridge(opts) {
  const states = createInterner();
  const events = createInterner();
  const effects = createInterner();
  const phases = createInterner();

  const seedKeys = [];
  if ("init" in opts && opts.init !== undefined) {
    seedKeys.push(states.intern(opts.init));
  }
  if (opts.seeds !== undefined) {
    if (!Array.isArray(opts.seeds)) {
      throw new TypeError("seeds must be an array of initial states");
    }
    for (const s of opts.seeds) {
      seedKeys.push(states.intern(s));
    }
  }
  if (seedKeys.length === 0) {
    throw new TypeError("verify() requires `init`, non-empty `seeds`, or both");
  }
  const initKey = seedKeys[0];

  const transition = (stateId, eventId) => {
    const state = states.get(stateId);
    const event = events.get(eventId);
    const res = opts.transition(state, event);
    if (!Array.isArray(res) || res.length < 1) {
      throw new TypeError(
        "transition(state, event) must return a tuple [nextState, effects]"
      );
    }
    const nextState = res[0];
    const fxList = res[1] === undefined ? EMPTY_ARRAY : res[1];
    if (!Array.isArray(fxList)) {
      throw new TypeError(
        "transition(state, event) second tuple element (effects) must be an array"
      );
    }
    const nextId = states.intern(nextState);
    const fxIds =
      fxList.length === 0
        ? EMPTY_ARRAY
        : fxList.map((fx) => effects.intern(fx));
    return [nextId, fxIds];
  };

  const eventsFn = (stateId) => {
    const list = opts.events(states.get(stateId));
    if (!Array.isArray(list)) {
      throw new TypeError("events(state) must return an array");
    }
    const len = list.length;
    if (len === 0) return EMPTY_ARRAY;
    const out = new Array(len);
    for (let i = 0; i < len; i++) {
      out[i] = events.intern(list[i]);
    }
    return out;
  };

  const phaseFn = (stateId) => {
    const p = opts.phase ? opts.phase(states.get(stateId)) : "default";
    const key = typeof p === "string" ? p : canonicalize(p);
    return phases.internKey(key);
  };

  const isTerminalFn = opts.isTerminal
    ? (stateId) => Boolean(opts.isTerminal(states.get(stateId)))
    : undefined;

  const invariants = normalizeRules(
    opts.invariants,
    (fn) => (stateId) => fn(states.get(stateId))
  );

  const pre = normalizeRules(
    opts.pre,
    (fn) => (stateId, eventId) => fn(states.get(stateId), events.get(eventId))
  );

  const post = normalizeRules(
    opts.post,
    (fn) => (prevId, eventId, nextId, effectIds) =>
      fn(
        states.get(prevId),
        events.get(eventId),
        states.get(nextId),
        effectIds.map((id) => effects.get(id))
      )
  );

  return {
    states,
    events,
    effects,
    initKey,
    seedKeys,
    transition,
    eventsFn,
    phaseFn,
    isTerminalFn,
    invariants,
    pre,
    post,
  };
}

function hydrateReport(raw, events) {
  const report = {
    ok: raw.ok,
    statesExplored: raw.statesExplored,
    transitionsExplored: raw.transitionsExplored,
    phasesReached: raw.phasesReached,
    exhaustive: raw.exhaustive,
  };
  if (raw.violation) {
    report.violation = {
      kind: raw.violation.kind,
      rule: raw.violation.rule,
      message: raw.violation.message,
      trace: raw.violation.trace.map((k) => events.get(k)),
    };
  }
  return report;
}

function normalizeFuzzOption(fuzz) {
  if (fuzz === undefined || fuzz === true) {
    return {};
  }
  if (fuzz === false || fuzz === null) {
    return undefined;
  }
  if (typeof fuzz === "object" && !Array.isArray(fuzz)) {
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

function verify(opts) {
  const bridge = buildMachineBridge(opts);
  const raw = native.verifyRaw({
    seeds: bridge.seedKeys,
    transition: bridge.transition,
    events: bridge.eventsFn,
    phase: bridge.phaseFn,
    invariants: bridge.invariants,
    pre: bridge.pre,
    post: bridge.post,
    isTerminal: bridge.isTerminalFn,
    maxStates: opts.maxStates,
    maxDepth: opts.maxDepth,
    fuzz: normalizeFuzzOption(opts.fuzz),
  });
  return hydrateReport(raw, bridge.events);
}

function checkLockOrder(opts) {
  const bridge = buildMachineBridge(opts);
  const resources = new Map();

  const heldFn = (stateKey, eventKey) => {
    const list = opts.held(bridge.states.get(stateKey), bridge.events.get(eventKey));
    if (!Array.isArray(list)) {
      throw new TypeError("held(state, event) must return an array");
    }
    return list.map((r) => intern(resources, r));
  };

  const requestedFn = (stateKey, eventKey) => {
    const list = opts.requested(
      bridge.states.get(stateKey),
      bridge.events.get(eventKey)
    );
    if (!Array.isArray(list)) {
      throw new TypeError("requested(state, event) must return an array");
    }
    return list.map((r) => intern(resources, r));
  };

  const raw = native.checkLockOrderRaw({
    init: bridge.initKey,
    transition: bridge.transition,
    events: bridge.eventsFn,
    phase: bridge.phaseFn,
    held: heldFn,
    requested: requestedFn,
    maxStates: opts.maxStates,
  });

  if (raw.ok) {
    return {
      ok: true,
      edges: (raw.edges || []).map(([h, r]) => [resources.get(h), resources.get(r)]),
    };
  }
  return {
    ok: false,
    cycle: (raw.cycle || []).map((r) => resources.get(r)),
  };
}

function formatViolationKind(kind) {
  switch (kind) {
    case "Invariant":
      return "invariant";
    case "PreCondition":
      return "pre_condition";
    case "PostCondition":
      return "post_condition";
    default:
      return String(kind).toLowerCase();
  }
}

function formatReport(report) {
  const mode = report.exhaustive ? "exhaustive" : "bounded";
  if (report.ok) {
    return `PASS (${mode}): ${report.statesExplored} states, ${report.transitionsExplored} transitions, ${report.phasesReached} phases`;
  }
  const v = report.violation;
  if (!v) {
    return `FAIL (${mode}): ${report.statesExplored} states, ${report.transitionsExplored} transitions, ${report.phasesReached} phases`;
  }
  const lines = [`FAIL [${formatViolationKind(v.kind)}] ${v.rule}: ${v.message}`];
  if (
    report.statesExplored > 0 ||
    report.transitionsExplored > 0 ||
    report.phasesReached > 0
  ) {
    lines.push(
      `  explored: ${report.statesExplored} states, ${report.transitionsExplored} transitions, ${report.phasesReached} phases (${mode})`
    );
  }
  if (!v.trace || v.trace.length === 0) {
    lines.push("  trace: (initial state, 0 steps)");
  } else {
    const stepWord = v.trace.length === 1 ? "step" : "steps";
    lines.push(`  trace (${v.trace.length} ${stepWord}):`);
    for (let i = 0; i < v.trace.length; i++) {
      lines.push(`    ${i + 1}. ${canonicalize(v.trace[i])}`);
    }
  }
  return lines.join("\n");
}

module.exports = {
  verify,
  checkLockOrder,
  canonicalize,
  formatReport,
};
