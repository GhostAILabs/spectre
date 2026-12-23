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
    "Failed to load native spectre addon. Run `cargo build --manifest-path bindings/typescript/Cargo.toml` first."
  );
}

const native = loadNativeAddon();

/**
 * Deterministic, unambiguous canonical serialization with sorted object keys.
 * Preserves own `undefined` properties and uses `#`-tagged encodings for special
 * JS values so they can never collide with ordinary plain objects.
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
    if (Object.is(value, -0)) return "#num(-0)";
    if (Number.isNaN(value)) return "#num(NaN)";
    if (value === Infinity) return "#num(Infinity)";
    if (value === -Infinity) return "#num(-Infinity)";
    return String(value);
  }
  if (t === "bigint") {
    return `#bigint(${value.toString()})`;
  }
  if (t === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const len = value.length;
    if (len === 0) return "[]";
    if (len === 1) return `[${canonicalize(value[0])}]`;
    if (len === 2) {
      const a = value[0];
      const b = value[1];
      if (
        typeof a === "number" &&
        typeof b === "number" &&
        Number.isFinite(a) &&
        Number.isFinite(b) &&
        !Object.is(a, -0) &&
        !Object.is(b, -0)
      ) {
        return `[${a},${b}]`;
      }
      return `[${canonicalize(a)},${canonicalize(b)}]`;
    }
    let out = "[";
    for (let i = 0; i < len; i++) {
      if (i > 0) out += ",";
      out += canonicalize(value[i]);
    }
    return out + "]";
  }
  if (value instanceof Date) {
    const ts = value.getTime();
    return Number.isNaN(ts)
      ? "#date(Invalid)"
      : `#date(${JSON.stringify(value.toISOString())})`;
  }
  if (value instanceof Set) {
    const items = Array.from(value, canonicalize).sort();
    return `#set([${items.join(",")}])`;
  }
  if (value instanceof Map) {
    const entries = Array.from(
      value.entries(),
      ([k, v]) => `[${canonicalize(k)},${canonicalize(v)}]`
    ).sort();
    return `#map([${entries.join(",")}])`;
  }
  if (t === "object") {
    const keys = Object.keys(value).sort();
    let out = "{";
    for (let i = 0; i < keys.length; i++) {
      if (i > 0) out += ",";
      const k = keys[i];
      out += `${JSON.stringify(k)}:${canonicalize(value[k])}`;
    }
    return out + "}";
  }
  throw new TypeError(`Unsupported value type in spectre canonicalize: ${t}`);
}

const EMPTY_ARRAY = [];

function createInterner() {
  const byKey = new Map();
  const byStr = new Map();
  const smallIntIds = new Int32Array(256).fill(-1);
  const byId = [];
  const keysById = [];
  return {
    intern(value) {
      const t = typeof value;
      if (t === "number") {
        if (
          !Object.is(value, -0) &&
          (value | 0) === value &&
          value >= 0 &&
          value < 256
        ) {
          let id = smallIntIds[value];
          if (id === -1) {
            id = byId.length;
            smallIntIds[value] = id;
            byId.push(value);
            keysById.push(undefined);
          }
          return id;
        }
      } else if (t === "string") {
        let id = byStr.get(value);
        if (id === undefined) {
          id = byId.length;
          byStr.set(value, id);
          byId.push(value);
          keysById.push(undefined);
        }
        return id;
      }
      const key = canonicalize(value);
      let id = byKey.get(key);
      if (id === undefined) {
        id = byId.length;
        byKey.set(key, id);
        byId.push(value);
        keysById.push(key);
      }
      return id;
    },
    internKey(key, value) {
      let id = byKey.get(key);
      if (id === undefined) {
        id = byId.length;
        byKey.set(key, id);
        byId.push(value !== undefined ? value : key);
        keysById.push(key);
      }
      return id;
    },
    keyOf(id) {
      let key = keysById[id];
      if (key === undefined) {
        key = canonicalize(byId[id]);
        keysById[id] = key;
      }
      return key;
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

function normalizeRawRules(rules) {
  if (!rules) return null;
  const arr = Array.isArray(rules)
    ? rules.map((entry) => ({ name: entry.name, check: entry.check }))
    : Object.entries(rules).map(([name, check]) => ({ name, check }));
  return arr.length === 0 ? null : arr;
}

function normalizePhaseRules(rules, phases, wrap) {
  if (!rules || rules.length === 0) return undefined;
  return rules.map((entry) => ({
    phase: phases.intern(entry.phase),
    name: entry.name,
    check: wrap(entry.check),
  }));
}

function normalizeTransitionRules(rules, phases, wrap) {
  if (!rules || rules.length === 0) return undefined;
  return rules.map((entry) => ({
    fromPhase: phases.intern(entry.from),
    toPhase: phases.intern(entry.to),
    name: entry.name,
    check: wrap(entry.check),
  }));
}

function evalRuleJs(res, ruleName) {
  const t = typeof res;
  if (t === "boolean") {
    return res ? null : `${ruleName} violated`;
  }
  if (t === "string") {
    return res.length === 0 ? `${ruleName} violated` : res;
  }
  throw new TypeError(
    `rule \`${ruleName}\` must return boolean or string (got ${res === null ? "null" : t})`
  );
}

function resolveTransition(opts, callerName) {
  const hasTransition = opts.transition !== undefined;
  const hasTransitions = opts.transitions !== undefined;
  if (hasTransition && hasTransitions) {
    throw new Error(
      `${callerName}: pass either \`transition\` or \`transitions\`, not both`
    );
  }
  if (!hasTransition && !hasTransitions) {
    throw new Error(
      `${callerName}: pass either \`transition\` or \`transitions\``
    );
  }
  if (hasTransition) {
    if (typeof opts.transition !== "function") {
      throw new TypeError(`${callerName}: transition must be a function`);
    }
    return opts.transition;
  }
  const map = opts.transitions;
  if (map === null || typeof map !== "object" || Array.isArray(map)) {
    throw new TypeError(
      `${callerName}: transitions must be a plain object mapping phase -> function`
    );
  }
  if (typeof opts.phase !== "function") {
    throw new TypeError(
      `${callerName}: phase must be a function when using transitions`
    );
  }
  const handlers = Object.create(null);
  for (const [key, fn] of Object.entries(map)) {
    if (typeof fn !== "function") {
      throw new TypeError(
        `${callerName}: transitions[${JSON.stringify(key)}] must be a function`
      );
    }
    handlers[key] = fn;
  }
  const phaseFn = opts.phase;
  const isTerminalFn = opts.isTerminal;
  return (state, event, ctx) => {
    const p = phaseFn(state);
    const key = String(p);
    const handler = handlers[key];
    if (handler !== undefined) {
      return handler(state, event, ctx);
    }
    if (isTerminalFn && isTerminalFn(state)) {
      return [state, EMPTY_ARRAY];
    }
    throw new Error(
      `no transition handler registered for non-terminal phase ${JSON.stringify(p)}`
    );
  };
}

function resolveStateKeyFn(opts) {
  const hasStateKey = opts.stateKey !== undefined;
  const hasIgnore = opts.ignore !== undefined;
  if (hasStateKey && hasIgnore) {
    throw new Error("pass either `stateKey` or `ignore`, not both");
  }
  if (hasStateKey) {
    if (typeof opts.stateKey !== "function") {
      throw new TypeError("stateKey must be a function");
    }
    return opts.stateKey;
  }
  if (hasIgnore) {
    if (!Array.isArray(opts.ignore)) {
      throw new TypeError("ignore must be an array of field name strings");
    }
    for (let i = 0; i < opts.ignore.length; i++) {
      if (typeof opts.ignore[i] !== "string") {
        throw new TypeError("ignore entries must be strings");
      }
    }
    if (opts.ignore.length === 0) {
      return undefined;
    }
    const ignored = new Set(opts.ignore);
    return (state) => {
      if (state === null || typeof state !== "object" || Array.isArray(state)) {
        return state;
      }
      const out = {};
      const keys = Object.keys(state);
      for (let i = 0; i < keys.length; i++) {
        const k = keys[i];
        if (!ignored.has(k)) {
          out[k] = state[k];
        }
      }
      return out;
    };
  }
  return undefined;
}

function buildMachineBridge(opts, callerName = "verify") {
  const userTransition = resolveTransition(opts, callerName);
  const states = createInterner();
  const events = createInterner();
  const effects = createInterner();
  const phases = createInterner();
  const statePhases = [];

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

  const getPhaseId = (stateId) => {
    let pId = statePhases[stateId];
    if (pId === undefined) {
      const state = states.get(stateId);
      const p = opts.phase ? opts.phase(state) : "default";
      if (typeof p === "string") {
        pId = phases.intern(p);
      } else if (p === state && typeof p === "object" && p !== null) {
        pId = phases.internKey(states.keyOf(stateId), p);
      } else {
        pId = phases.intern(p);
      }
      statePhases[stateId] = pId;
    }
    return pId;
  };

  const transition = (stateId, eventId) => {
    const state = states.get(stateId);
    const event = events.get(eventId);
    const res = userTransition(state, event);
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

  const phaseFn = getPhaseId;

  const isTerminalFn = opts.isTerminal
    ? (stateId) => Boolean(opts.isTerminal(states.get(stateId)))
    : undefined;

  const resolvedStateKey = resolveStateKeyFn(opts);
  const stateKeys = resolvedStateKey ? createInterner() : null;
  const stateKeyFn = resolvedStateKey
    ? (stateId) => stateKeys.intern(resolvedStateKey(states.get(stateId)))
    : undefined;

  const rawInvariants = normalizeRawRules(opts.invariants);
  const rawPre = normalizeRawRules(opts.pre);
  const rawPost = normalizeRawRules(opts.post);

  const wrapInv = (fn) => (stateId) => fn(states.get(stateId));
  const wrapPost = (fn) => (prevId, eventId, nextId, effectIds) =>
    fn(
      states.get(prevId),
      events.get(eventId),
      states.get(nextId),
      effectIds.map((id) => effects.get(id))
    );

  const invariants = normalizeRules(opts.invariants, wrapInv);

  const pre = normalizeRules(
    opts.pre,
    (fn) => (stateId, eventId) => fn(states.get(stateId), events.get(eventId))
  );

  const post = normalizeRules(opts.post, wrapPost);

  const inPhase = normalizePhaseRules(opts.inPhase, phases, wrapInv);
  const onEnter = normalizePhaseRules(opts.onEnter, phases, wrapPost);
  const onExit = normalizePhaseRules(opts.onExit, phases, wrapPost);
  const onTransition = normalizeTransitionRules(
    opts.onTransition,
    phases,
    wrapPost
  );
  const forbidTransition =
    opts.forbidTransition && opts.forbidTransition.length > 0
      ? opts.forbidTransition.map((entry) => ({
          fromPhase: phases.intern(entry.from),
          toPhase: phases.intern(entry.to),
        }))
      : undefined;
  const noEffectsIn =
    opts.noEffectsIn && opts.noEffectsIn.length > 0
      ? opts.noEffectsIn.map((p) => phases.intern(p))
      : undefined;
  const forbidEffectIn =
    opts.forbidEffectIn && opts.forbidEffectIn.length > 0
      ? opts.forbidEffectIn.map((entry) => ({
          phase: phases.intern(entry.phase),
          name: entry.name,
          check: (fxId) => Boolean(entry.pred(effects.get(fxId))),
        }))
      : undefined;
  const effectRequires =
    opts.effectRequires && opts.effectRequires.length > 0
      ? opts.effectRequires.map((entry) => ({
          name: entry.name,
          isEffect: (fxId) => Boolean(entry.isEffect(effects.get(fxId))),
          allowedWhen: (prevId, eventId, nextId) =>
            entry.allowedWhen(
              states.get(prevId),
              events.get(eventId),
              states.get(nextId)
            ),
        }))
      : undefined;
  const canAlwaysReach = normalizeRules(opts.canAlwaysReach, wrapInv);
  const countTransitions = normalizeRules(opts.countTransitions, wrapPost);
  const trackMax = normalizeRules(opts.trackMax, wrapInv);

  let batchBuf = new Uint32Array(4096);
  const userEvents = opts.events;

  const expandBatch = (stateIds) => {
    let outLen = 0;
    const batchLen = stateIds.length;
    for (let i = 0; i < batchLen; i++) {
      const stateId = stateIds[i];
      const state = states.get(stateId);
      const evList = userEvents(state);
      if (!Array.isArray(evList)) {
        throw new TypeError("events(state) must return an array");
      }
      const evLen = evList.length;
      for (let j = 0; j < evLen; j++) {
        const ev = evList[j];
        const evId = events.intern(ev);
        if (rawPre !== null) {
          for (let r = 0; r < rawPre.length; r++) {
            const rule = rawPre[r];
            const msg = evalRuleJs(rule.check(state, ev), rule.name);
            if (msg !== null) {
              return {
                batchIdx: i,
                eventId: evId,
                kind: "PreCondition",
                rule: rule.name,
                message: msg,
              };
            }
          }
        }
        const res = userTransition(state, ev);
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
        if (rawPost !== null) {
          for (let r = 0; r < rawPost.length; r++) {
            const rule = rawPost[r];
            const msg = evalRuleJs(
              rule.check(state, ev, nextState, fxList),
              rule.name
            );
            if (msg !== null) {
              return {
                batchIdx: i,
                eventId: evId,
                kind: "PostCondition",
                rule: rule.name,
                message: msg,
              };
            }
          }
        }
        if (rawInvariants !== null) {
          for (let r = 0; r < rawInvariants.length; r++) {
            const rule = rawInvariants[r];
            const msg = evalRuleJs(rule.check(nextState), rule.name);
            if (msg !== null) {
              return {
                batchIdx: i,
                eventId: evId,
                kind: "Invariant",
                rule: rule.name,
                message: msg,
              };
            }
          }
        }
        const nextPhaseId = getPhaseId(nextId);
        if (outLen + 4 > batchBuf.length) {
          const grown = new Uint32Array(batchBuf.length * 2);
          grown.set(batchBuf);
          batchBuf = grown;
        }
        batchBuf[outLen] = i;
        batchBuf[outLen + 1] = evId;
        batchBuf[outLen + 2] = nextId;
        batchBuf[outLen + 3] = nextPhaseId;
        outLen += 4;
      }
    }
    return batchBuf.subarray(0, outLen);
  };

  const describe = (kind, id) => {
    if (kind === 0) return states.keyOf(id);
    if (kind === 1) return events.keyOf(id);
    if (kind === 2) return effects.keyOf(id);
    return phases.keyOf(id);
  };

  return {
    states,
    events,
    effects,
    phases,
    initKey,
    seedKeys,
    transition,
    eventsFn,
    phaseFn,
    describe,
    isTerminalFn,
    stateKeyFn,
    invariants,
    pre,
    post,
    inPhase,
    onEnter,
    onExit,
    onTransition,
    forbidTransition,
    noEffectsIn,
    forbidEffectIn,
    effectRequires,
    canAlwaysReach,
    countTransitions,
    trackMax,
    expandBatch,
  };
}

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
    lints: [],
    hasLints: false,
    missingPhases: buildMissingPhasesFn(reachedPhases),
  };
}

function hydrateReport(raw, bridge) {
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
    hasLints: raw.hasLints,
    pretty,
    compact,
    json,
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

function normalizeFuzzOption(fuzz) {
  if (fuzz === undefined || fuzz === true) {
    return {};
  }
  if (fuzz === false || fuzz === null) {
    return undefined;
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

function verify(opts) {
  const bridge = buildMachineBridge(opts);
  const requirePhases =
    opts.requirePhases !== undefined
      ? Array.from(opts.requirePhases, (p) => bridge.phases.intern(p))
      : undefined;
  const warnDeadEnds = opts.warnDeadEnds ? true : undefined;
  const warnVacuousRules = opts.warnVacuousRules ? true : undefined;
  const warnHighBranching = opts.warnHighBranching;
  const warnDeadEvents = opts.warnDeadEvents ? true : undefined;
  const lints = normalizeRules(
    opts.lints,
    (fn) => (rawSnap) => fn(buildLintReportView(rawSnap, bridge.phases))
  );
  const raw = native.verifyRaw({
    seeds: bridge.seedKeys,
    transition: bridge.transition,
    events: bridge.eventsFn,
    phase: bridge.phaseFn,
    expandBatch: bridge.expandBatch,
    describe: bridge.describe,
    invariants: bridge.invariants,
    pre: bridge.pre,
    post: bridge.post,
    inPhase: bridge.inPhase,
    onEnter: bridge.onEnter,
    onExit: bridge.onExit,
    onTransition: bridge.onTransition,
    forbidTransition: bridge.forbidTransition,
    noEffectsIn: bridge.noEffectsIn,
    forbidEffectIn: bridge.forbidEffectIn,
    effectRequires: bridge.effectRequires,
    terminalImmutable: opts.terminalImmutable ? true : undefined,
    canAlwaysReachTerminal: opts.canAlwaysReachTerminal ? true : undefined,
    canAlwaysReach: bridge.canAlwaysReach,
    countTransitions: bridge.countTransitions,
    trackMax: bridge.trackMax,
    isTerminal: bridge.isTerminalFn,
    maxStates: opts.maxStates,
    maxDepth: opts.maxDepth,
    fuzz: normalizeFuzzOption(opts.fuzz),
    requirePhases,
    warnDeadEnds,
    warnVacuousRules,
    warnHighBranching,
    warnDeadEvents,
    lints,
    stateKey: bridge.stateKeyFn,
  });
  return hydrateReport(raw, bridge);
}

function checkLockOrder(opts) {
  const bridge = buildMachineBridge(opts, "checkLockOrder");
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
      statesExplored: raw.statesExplored,
      isExhaustive: raw.isExhaustive,
    };
  }
  return {
    ok: false,
    cycle: (raw.cycle || []).map((r) => resources.get(r)),
    statesExplored: raw.statesExplored,
    isExhaustive: raw.isExhaustive,
  };
}

function formatReport(report) {
  return report.formatPretty();
}

function assertVerified(report, options) {
  if (!report.ok) {
    throw new Error(formatReport(report));
  }
  if (options && options.exhaustive && !report.exhaustive) {
    throw new Error(
      "Spectre: exhaustive verification required (no violation found, but exploration did not saturate)"
    );
  }
  return report;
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

function defineMachine(spec) {
  if (!spec || typeof spec !== "object") {
    throw new TypeError("defineMachine(spec) requires a machine specification object");
  }
  if (typeof spec.phase !== "function") {
    throw new TypeError("defineMachine: phase must be a function");
  }
  const transitionFn = resolveTransition(spec, "defineMachine");
  let eventsFn;
  if (typeof spec.events === "function") {
    eventsFn = spec.events;
  } else if (Array.isArray(spec.events)) {
    const staticEvents = spec.events.slice();
    eventsFn = () => staticEvents;
  } else {
    throw new TypeError(
      "defineMachine: events must be a function (state) => Event[] or an array of events"
    );
  }

  const allowedPhaseKeys =
    spec.phases !== undefined
      ? (() => {
          if (typeof spec.phases === "string" || !Array.isArray(spec.phases)) {
            throw new TypeError("defineMachine: phases must be an array of phases");
          }
          return new Set(spec.phases.map(canonicalize));
        })()
      : null;

  const validatePhase = (p) => {
    if (allowedPhaseKeys !== null && !allowedPhaseKeys.has(canonicalize(p))) {
      throw new Error(`unknown phase '${String(p)}'`);
    }
  };

  if (
    allowedPhaseKeys !== null &&
    spec.transitions !== undefined &&
    spec.transitions !== null &&
    typeof spec.transitions === "object" &&
    !Array.isArray(spec.transitions)
  ) {
    for (const k of Object.keys(spec.transitions)) {
      validatePhase(k);
    }
  }

  const rawInvariants = normalizeRawRules(spec.invariants);
  const rawPre = normalizeRawRules(spec.pre);
  const rawPost = normalizeRawRules(spec.post);
  const invariantRules = rawInvariants ? rawInvariants.slice() : [];
  const postRules = rawPost ? rawPost.slice() : [];
  const inPhaseRules = Array.isArray(spec.inPhase) ? spec.inPhase.slice() : [];
  const onEnterRules = Array.isArray(spec.onEnter) ? spec.onEnter.slice() : [];
  const onExitRules = Array.isArray(spec.onExit) ? spec.onExit.slice() : [];
  const onTransitionRules = Array.isArray(spec.onTransition)
    ? spec.onTransition.slice()
    : [];
  const forbidTransitionRules = [];
  const noEffectsInRules = [];
  const forbidEffectInRules = [];
  const effectRequiresRules = [];
  for (const r of inPhaseRules) validatePhase(r.phase);
  for (const r of onEnterRules) validatePhase(r.phase);
  for (const r of onExitRules) validatePhase(r.phase);
  for (const r of onTransitionRules) {
    validatePhase(r.from);
    validatePhase(r.to);
  }
  let modelRequirePhases = spec.requirePhases ? Array.from(spec.requirePhases) : undefined;
  if (modelRequirePhases) {
    for (const p of modelRequirePhases) validatePhase(p);
  }
  let terminalImmutableFlag = Boolean(spec.terminalImmutable);
  const rawCanAlwaysReach = normalizeRawRules(spec.canAlwaysReach);
  const rawCountTransitions = normalizeRawRules(spec.countTransitions);
  const rawTrackMax = normalizeRawRules(spec.trackMax);
  const canAlwaysReachRules = rawCanAlwaysReach ? rawCanAlwaysReach.slice() : [];
  const countTransitionsRules = rawCountTransitions ? rawCountTransitions.slice() : [];
  const trackMaxRules = rawTrackMax ? rawTrackMax.slice() : [];
  let canAlwaysReachTerminalFlag = Boolean(spec.canAlwaysReachTerminal);
  let warnVacuousRulesFlag = Boolean(spec.warnVacuousRules);
  let warnHighBranchingLimit = spec.warnHighBranching;
  let warnDeadEventsFlag = Boolean(spec.warnDeadEvents);

  const checkInvariants = (state, trace) => {
    if (invariantRules.length > 0) {
      for (let i = 0; i < invariantRules.length; i++) {
        const rule = invariantRules[i];
        const msg = evalRuleJs(rule.check(state), rule.name);
        if (msg !== null) {
          throw new Error(formatRunnerViolation("invariant", rule.name, msg, trace));
        }
      }
    }
    if (inPhaseRules.length > 0) {
      const statePhaseKey = canonicalize(spec.phase(state));
      for (let i = 0; i < inPhaseRules.length; i++) {
        const rule = inPhaseRules[i];
        if (statePhaseKey === canonicalize(rule.phase)) {
          const msg = evalRuleJs(rule.check(state), rule.name);
          if (msg !== null) {
            throw new Error(
              formatRunnerViolation("invariant", rule.name, msg, trace)
            );
          }
        }
      }
    }
  };

  const runner = (init) => {
    let currentState = init;
    const history = [];
    checkInvariants(currentState, history);

    return {
      get state() {
        return currentState;
      },
      get phase() {
        return spec.phase(currentState);
      },
      get trace() {
        return history.slice();
      },
      step(event) {
        const failTrace = () => history.concat([event]);
        if (rawPre !== null) {
          for (let i = 0; i < rawPre.length; i++) {
            const rule = rawPre[i];
            const msg = evalRuleJs(rule.check(currentState, event), rule.name);
            if (msg !== null) {
              throw new Error(
                formatRunnerViolation("pre_condition", rule.name, msg, failTrace())
              );
            }
          }
        }

        const res = transitionFn(currentState, event);
        if (!Array.isArray(res) || res.length < 1) {
          throw new TypeError(
            "transition(state, event) must return a tuple [nextState, effects]"
          );
        }
        const nextState = res[0];
        const fxList = res[1] === undefined ? [] : res[1];
        if (!Array.isArray(fxList)) {
          throw new TypeError(
            "transition(state, event) second tuple element (effects) must be an array"
          );
        }

        if (postRules.length > 0) {
          for (let i = 0; i < postRules.length; i++) {
            const rule = postRules[i];
            const msg = evalRuleJs(
              rule.check(currentState, event, nextState, fxList),
              rule.name
            );
            if (msg !== null) {
              throw new Error(
                formatRunnerViolation("post_condition", rule.name, msg, failTrace())
              );
            }
          }
        }

        if (
          onEnterRules.length > 0 ||
          onExitRules.length > 0 ||
          onTransitionRules.length > 0 ||
          forbidTransitionRules.length > 0 ||
          noEffectsInRules.length > 0 ||
          forbidEffectInRules.length > 0
        ) {
          const prevPhaseKey = canonicalize(spec.phase(currentState));
          const nextPhaseKey = canonicalize(spec.phase(nextState));
          for (let i = 0; i < onEnterRules.length; i++) {
            const rule = onEnterRules[i];
            const targetKey = canonicalize(rule.phase);
            if (prevPhaseKey !== targetKey && nextPhaseKey === targetKey) {
              const msg = evalRuleJs(
                rule.check(currentState, event, nextState, fxList),
                rule.name
              );
              if (msg !== null) {
                throw new Error(
                  formatRunnerViolation("post_condition", rule.name, msg, failTrace())
                );
              }
            }
          }
          for (let i = 0; i < onExitRules.length; i++) {
            const rule = onExitRules[i];
            const targetKey = canonicalize(rule.phase);
            if (prevPhaseKey === targetKey && nextPhaseKey !== targetKey) {
              const msg = evalRuleJs(
                rule.check(currentState, event, nextState, fxList),
                rule.name
              );
              if (msg !== null) {
                throw new Error(
                  formatRunnerViolation("post_condition", rule.name, msg, failTrace())
                );
              }
            }
          }
          for (let i = 0; i < onTransitionRules.length; i++) {
            const rule = onTransitionRules[i];
            if (
              prevPhaseKey === canonicalize(rule.from) &&
              nextPhaseKey === canonicalize(rule.to)
            ) {
              const msg = evalRuleJs(
                rule.check(currentState, event, nextState, fxList),
                rule.name
              );
              if (msg !== null) {
                throw new Error(
                  formatRunnerViolation("post_condition", rule.name, msg, failTrace())
                );
              }
            }
          }
          for (let i = 0; i < forbidTransitionRules.length; i++) {
            const rule = forbidTransitionRules[i];
            if (
              prevPhaseKey === canonicalize(rule.from) &&
              nextPhaseKey === canonicalize(rule.to)
            ) {
              const fromLabel = canonicalize(rule.from);
              const toLabel = canonicalize(rule.to);
              throw new Error(
                formatRunnerViolation(
                  "post_condition",
                  `forbid_transition(${fromLabel} -> ${toLabel})`,
                  `forbidden transition ${fromLabel} -> ${toLabel}`,
                  failTrace()
                )
              );
            }
          }
          for (let i = 0; i < noEffectsInRules.length; i++) {
            const p = noEffectsInRules[i];
            if (prevPhaseKey === canonicalize(p) && fxList.length > 0) {
              const label = canonicalize(p);
              throw new Error(
                formatRunnerViolation(
                  "post_condition",
                  `no_effects_in(${label})`,
                  `emitted effect(s) while in phase ${label}`,
                  failTrace()
                )
              );
            }
          }
          for (let i = 0; i < forbidEffectInRules.length; i++) {
            const rule = forbidEffectInRules[i];
            if (prevPhaseKey === canonicalize(rule.phase) && fxList.some(rule.pred)) {
              throw new Error(
                formatRunnerViolation(
                  "post_condition",
                  rule.name,
                  `${rule.name} violated`,
                  failTrace()
                )
              );
            }
          }
        }

        for (let i = 0; i < effectRequiresRules.length; i++) {
          const rule = effectRequiresRules[i];
          if (fxList.some(rule.isEffect)) {
            const msg = evalRuleJs(
              rule.allowedWhen(currentState, event, nextState),
              rule.name
            );
            if (msg !== null) {
              throw new Error(
                formatRunnerViolation("post_condition", rule.name, msg, failTrace())
              );
            }
          }
        }

        if (
          terminalImmutableFlag &&
          typeof spec.isTerminal === "function" &&
          spec.isTerminal(currentState) &&
          (canonicalize(nextState) !== canonicalize(currentState) || fxList.length > 0)
        ) {
          throw new Error(
            formatRunnerViolation(
              "post_condition",
              "terminal_immutable",
              "terminal state mutated or emitted effects",
              failTrace()
            )
          );
        }

        checkInvariants(nextState, failTrace());

        currentState = nextState;
        history.push(event);
        return { state: nextState, effects: fxList };
      },
    };
  };

  const model = {
    inPhase(phase, name, check) {
      validatePhase(phase);
      inPhaseRules.push({ phase, name, check });
      return model;
    },
    onEnter(phase, name, check) {
      validatePhase(phase);
      onEnterRules.push({ phase, name, check });
      return model;
    },
    onExit(phase, name, check) {
      validatePhase(phase);
      onExitRules.push({ phase, name, check });
      return model;
    },
    onTransition(from, to, name, check) {
      validatePhase(from);
      validatePhase(to);
      onTransitionRules.push({ from, to, name, check });
      return model;
    },
    never(name, pred) {
      if (typeof pred !== "function") {
        throw new TypeError("never: predicate must be a function");
      }
      invariantRules.push({
        name,
        check: (state) => !pred(state),
      });
      return model;
    },
    forbidPhase(phase) {
      validatePhase(phase);
      const phaseKey = canonicalize(phase);
      const label = String(phase);
      invariantRules.push({
        name: `forbidPhase(${label})`,
        check: (state) =>
          canonicalize(spec.phase(state)) !== phaseKey ||
          `reached forbidden phase ${label}`,
      });
      return model;
    },
    forbidTransition(fromPhase, toPhase) {
      validatePhase(fromPhase);
      validatePhase(toPhase);
      forbidTransitionRules.push({ from: fromPhase, to: toPhase });
      return model;
    },
    noEffectsIn(phase) {
      validatePhase(phase);
      noEffectsInRules.push(phase);
      return model;
    },
    forbidEffectIn(phase, name, pred) {
      validatePhase(phase);
      if (typeof pred !== "function") {
        throw new TypeError("forbidEffectIn: predicate must be a function");
      }
      forbidEffectInRules.push({ phase, name, pred });
      return model;
    },
    effectRequires(name, isEffect, allowedWhen) {
      if (typeof isEffect !== "function") {
        throw new TypeError("effectRequires: isEffect must be a function");
      }
      if (typeof allowedWhen !== "function") {
        throw new TypeError("effectRequires: allowedWhen must be a function");
      }
      effectRequiresRules.push({ name, isEffect, allowedWhen });
      return model;
    },
    terminalImmutable() {
      terminalImmutableFlag = true;
      return model;
    },
    requirePhases(phases) {
      const arr = Array.from(phases);
      for (const p of arr) validatePhase(p);
      modelRequirePhases = arr;
      return model;
    },
    canAlwaysReachTerminal() {
      canAlwaysReachTerminalFlag = true;
      return model;
    },
    canAlwaysReach(name, pred) {
      if (typeof pred !== "function") {
        throw new TypeError("canAlwaysReach: predicate must be a function");
      }
      canAlwaysReachRules.push({ name, check: pred });
      return model;
    },
    countTransitions(name, pred) {
      if (typeof pred !== "function") {
        throw new TypeError("countTransitions: predicate must be a function");
      }
      if (countTransitionsRules.some((r) => r.name === name)) {
        throw new Error(`duplicate transition counter name: \`${name}\``);
      }
      countTransitionsRules.push({ name, check: pred });
      return model;
    },
    trackMax(name, metric) {
      if (typeof metric !== "function") {
        throw new TypeError("trackMax: metric must be a function");
      }
      if (trackMaxRules.some((r) => r.name === name)) {
        throw new Error(`duplicate state maximum tracker name: \`${name}\``);
      }
      trackMaxRules.push({ name, check: metric });
      return model;
    },
    warnVacuousRules() {
      warnVacuousRulesFlag = true;
      return model;
    },
    warnHighBranching(limit) {
      warnHighBranchingLimit = limit;
      return model;
    },
    warnDeadEvents() {
      warnDeadEventsFlag = true;
      return model;
    },
    verify(init, options) {
      if (options && options.requirePhases !== undefined) {
        for (const p of options.requirePhases) validatePhase(p);
      }
      const merged = {
        ...spec,
        transition: transitionFn,
        transitions: undefined,
        events: eventsFn,
        invariants: invariantRules.length > 0 ? invariantRules : undefined,
        post: postRules.length > 0 ? postRules : undefined,
        inPhase: inPhaseRules,
        onEnter: onEnterRules,
        onExit: onExitRules,
        onTransition: onTransitionRules,
        forbidTransition:
          forbidTransitionRules.length > 0 ? forbidTransitionRules : undefined,
        noEffectsIn: noEffectsInRules.length > 0 ? noEffectsInRules : undefined,
        forbidEffectIn:
          forbidEffectInRules.length > 0 ? forbidEffectInRules : undefined,
        effectRequires:
          effectRequiresRules.length > 0 ? effectRequiresRules : undefined,
        terminalImmutable: terminalImmutableFlag,
        requirePhases:
          options && options.requirePhases !== undefined
            ? options.requirePhases
            : modelRequirePhases,
        canAlwaysReach: canAlwaysReachRules.length > 0 ? canAlwaysReachRules : undefined,
        countTransitions: countTransitionsRules.length > 0 ? countTransitionsRules : undefined,
        trackMax: trackMaxRules.length > 0 ? trackMaxRules : undefined,
        canAlwaysReachTerminal:
          options && options.canAlwaysReachTerminal !== undefined
            ? options.canAlwaysReachTerminal
            : canAlwaysReachTerminalFlag,
        warnVacuousRules:
          options && options.warnVacuousRules !== undefined
            ? options.warnVacuousRules
            : warnVacuousRulesFlag,
        warnHighBranching:
          options && options.warnHighBranching !== undefined
            ? options.warnHighBranching
            : warnHighBranchingLimit,
        warnDeadEvents:
          options && options.warnDeadEvents !== undefined
            ? options.warnDeadEvents
            : warnDeadEventsFlag,
        init,
        ...(options || {}),
      };
      if (options && options.stateKey !== undefined && options.ignore === undefined) {
        delete merged.ignore;
      } else if (options && options.ignore !== undefined && options.stateKey === undefined) {
        delete merged.stateKey;
      }
      return verify(merged);
    },
    check(init, maxStates = 10_000, options) {
      const report = model.verify(init, {
        ...(options || {}),
        maxStates,
        fuzz: false,
      });
      if (!report.ok) {
        throw new Error(
          `MachineModel.check failed with violation:\n${report.formatPretty()}`
        );
      }
      if (!report.exhaustive) {
        throw new Error(
          `MachineModel.check did not exhaust state space within maxStates=${maxStates}:\n${report.formatPretty()}`
        );
      }
      if (report.hasLints) {
        throw new Error(
          `MachineModel.check failed with ${report.lints.length} lint warning(s):\n${report.formatPretty()}`
        );
      }
      return report;
    },
    runner,
    driver(init, options) {
      return new AsyncDriver(init, {
        transition: transitionFn,
        phase: spec.phase,
        isTerminal: spec.isTerminal,
        ...(options || {}),
      });
    },
    actor(init, driver, options) {
      return new Actor(init, driver, {
        transition: transitionFn,
        phase: spec.phase,
        isTerminal: spec.isTerminal,
        ...(options || {}),
      });
    },
    replay(init, trace) {
      const r = runner(init);
      const effects = [];
      for (const event of trace) {
        const outcome = r.step(event);
        for (let i = 0; i < outcome.effects.length; i++) {
          effects.push(outcome.effects[i]);
        }
      }
      return { state: r.state, effects };
    },
  };
  return model;
}

const DEFAULT_MAX_EFFECT_STEPS = 1000;

class AsyncDriver {
  constructor(initialState, options) {
    if (!options || typeof options !== "object") {
      throw new TypeError("AsyncDriver(initialState, options) requires an options object");
    }
    this._state = initialState;
    this._transition = resolveTransition(options, "AsyncDriver");
    this._phase = typeof options.phase === "function" ? options.phase : undefined;
    this._isTerminal =
      typeof options.isTerminal === "function" ? options.isTerminal : undefined;
    this._ctx = options.ctx;
    const maxSteps =
      options.maxEffectSteps !== undefined
        ? options.maxEffectSteps
        : DEFAULT_MAX_EFFECT_STEPS;
    if (
      typeof maxSteps !== "number" ||
      !Number.isInteger(maxSteps) ||
      maxSteps < 0
    ) {
      throw new RangeError(
        "AsyncDriver: maxEffectSteps must be a non-negative integer"
      );
    }
    this._maxEffectSteps = maxSteps;
  }

  get state() {
    return this._state;
  }

  get phase() {
    return this._phase ? this._phase(this._state) : undefined;
  }

  get isTerminal() {
    return this._isTerminal ? Boolean(this._isTerminal(this._state)) : false;
  }

  get ctx() {
    return this._ctx;
  }

  async _runEvent(event, handleEffect) {
    if (this.isTerminal) {
      return { state: this._state, transitions: 0, effectsHandled: 0 };
    }
    const queue = [event];
    let head = 0;
    let transitions = 0;
    let effectsHandled = 0;
    let effectSteps = 0;

    while (head < queue.length) {
      if (this.isTerminal) {
        break;
      }
      const ev = queue[head++];
      const result = this._transition(this._state, ev, this._ctx);
      if (!Array.isArray(result) || result.length !== 2) {
        throw new TypeError(
          "AsyncDriver: transition must return a [nextState, effects] tuple"
        );
      }
      const [nextState, effects] = result;
      this._state = nextState;
      transitions += 1;

      if (handleEffect && Array.isArray(effects) && effects.length > 0) {
        for (let i = 0; i < effects.length; i++) {
          effectsHandled += 1;
          const out = await handleEffect(effects[i]);
          if (out !== undefined && out !== null && !this.isTerminal) {
            const followUps = Array.isArray(out) ? out : [out];
            for (let j = 0; j < followUps.length; j++) {
              if (effectSteps >= this._maxEffectSteps) {
                throw new Error(
                  `AsyncDriver: maxEffectSteps (${this._maxEffectSteps}) exceeded; possible runaway effect cycle`
                );
              }
              effectSteps += 1;
              queue.push(followUps[j]);
            }
          }
        }
      }
    }

    return { state: this._state, transitions, effectsHandled };
  }

  async dispatch(event, handleEffect) {
    const outcome = await this._runEvent(event, handleEffect);
    return outcome.state;
  }

  async reconcileOnce(observe, handleEffect) {
    if (typeof observe !== "function") {
      throw new TypeError("AsyncDriver.reconcileOnce: observe must be a function");
    }
    if (this.isTerminal) {
      return {
        reconciled: false,
        state: this._state,
        transitions: 0,
        effectsHandled: 0,
      };
    }
    const event = await observe(this._state);
    if (event === null || event === undefined) {
      return {
        reconciled: false,
        state: this._state,
        transitions: 0,
        effectsHandled: 0,
      };
    }
    const outcome = await this._runEvent(event, handleEffect);
    return {
      reconciled: outcome.transitions > 0,
      state: outcome.state,
      transitions: outcome.transitions,
      effectsHandled: outcome.effectsHandled,
    };
  }
}

class Actor {
  constructor(initialState, driver, options) {
    if (!driver || typeof driver !== "object") {
      throw new TypeError(
        "Actor(initialState, driver, options) requires a driver object with nextEvent and handle"
      );
    }
    if (typeof driver.nextEvent !== "function") {
      throw new TypeError("Actor: driver.nextEvent must be a function");
    }
    if (typeof driver.handle !== "function") {
      throw new TypeError("Actor: driver.handle must be a function");
    }
    if (!options || typeof options !== "object") {
      throw new TypeError(
        "Actor(initialState, driver, options) requires an options object"
      );
    }
    this._state = initialState;
    this._driver = driver;
    this._transition = resolveTransition(options, "Actor");
    this._phase = typeof options.phase === "function" ? options.phase : undefined;
    this._isTerminal =
      typeof options.isTerminal === "function" ? options.isTerminal : undefined;
    this._ctx = options.ctx;
    const maxSteps =
      options.maxEffectSteps !== undefined
        ? options.maxEffectSteps
        : DEFAULT_MAX_EFFECT_STEPS;
    if (
      typeof maxSteps !== "number" ||
      !Number.isInteger(maxSteps) ||
      maxSteps < 0
    ) {
      throw new RangeError(
        "Actor: maxEffectSteps must be a non-negative integer"
      );
    }
    this._maxEffectSteps = maxSteps;
  }

  get state() {
    return this._state;
  }

  get phase() {
    return this._phase ? this._phase(this._state) : undefined;
  }

  get isTerminal() {
    return this._isTerminal ? Boolean(this._isTerminal(this._state)) : false;
  }

  get ctx() {
    return this._ctx;
  }

  get driver() {
    return this._driver;
  }

  async run() {
    while (!this.isTerminal) {
      const event = await this._driver.nextEvent(this._state);
      if (event === null || event === undefined) {
        break;
      }

      const queue = [event];
      let head = 0;
      let effectSteps = 0;

      while (head < queue.length) {
        if (this.isTerminal) {
          break;
        }
        const ev = queue[head++];
        const result = this._transition(this._state, ev, this._ctx);
        if (!Array.isArray(result) || result.length !== 2) {
          throw new TypeError(
            "Actor: transition must return a [nextState, effects] tuple"
          );
        }
        const [nextState, effects] = result;
        this._state = nextState;

        if (Array.isArray(effects) && effects.length > 0) {
          for (let i = 0; i < effects.length; i++) {
            const out = await this._driver.handle(effects[i]);
            if (out !== undefined && out !== null && !this.isTerminal) {
              const followUps = Array.isArray(out) ? out : [out];
              for (let j = 0; j < followUps.length; j++) {
                if (effectSteps >= this._maxEffectSteps) {
                  throw new Error(
                    `Actor: maxEffectSteps (${this._maxEffectSteps}) exceeded; possible runaway effect cycle`
                  );
                }
                effectSteps += 1;
                queue.push(followUps[j]);
              }
            }
          }
        }
      }
    }

    return this._state;
  }

  then(onfulfilled, onrejected) {
    return this.run().then(onfulfilled, onrejected);
  }
}

function createActor(initialState, driver, options) {
  return new Actor(initialState, driver, options);
}

function createDriver(initialState, options) {
  return new AsyncDriver(initialState, options);
}

module.exports = {
  verify,
  checkLockOrder,
  canonicalize,
  formatReport,
  assertVerified,
  defineMachine,
  Actor,
  createActor,
  AsyncDriver,
  createDriver,
};
