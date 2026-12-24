"use strict";

const fs = require("node:fs");
const path = require("node:path");

let _nativeCache = null;

const PREBUILT_PLATFORMS_NOTE =
  "Prebuilt native verification binaries target Linux x64 & arm64 (glibc & Alpine/musl), macOS arm64, and Windows x64, while pure-JS runtime APIs (Machine, Actor, replay) work on all platforms.";

function isMusl(env = {}) {
  const platform = env.platform ?? process.platform;
  if (platform !== "linux") {
    return false;
  }

  const getReport =
    "getReport" in env
      ? env.getReport
      : process.report && typeof process.report.getReport === "function"
        ? () => {
            const excludeNetwork = process.report.excludeNetwork;
            process.report.excludeNetwork = true;
            try {
              return process.report.getReport();
            } finally {
              process.report.excludeNetwork = excludeNetwork;
            }
          }
        : null;

  if (typeof getReport === "function") {
    try {
      const raw = getReport();
      const report = typeof raw === "string" ? JSON.parse(raw) : raw;
      if (
        report &&
        typeof report === "object" &&
        report.header &&
        typeof report.header === "object"
      ) {
        return !report.header.glibcVersionRuntime;
      }
    } catch {
      // Fall back to filesystem detection when process.report is unavailable.
    }
  }

  const existsSync = env.existsSync ?? fs.existsSync;
  try {
    return Boolean(existsSync("/etc/alpine-release"));
  } catch {
    return false;
  }
}

function getNativeCandidates(env = {}) {
  const platform = env.platform ?? process.platform;
  const arch = env.arch ?? process.arch;
  const baseDir = env.baseDir ?? __dirname;
  const musl =
    typeof env.isMusl === "boolean" ? env.isMusl : isMusl({ ...env, platform });

  const nodeNames = [];
  if (platform === "linux") {
    if (musl) {
      nodeNames.push(
        `spectre_js.linux-${arch}-musl.node`,
        `spectre_js.linux-${arch}.node`,
        "spectre_js.node"
      );
    } else {
      nodeNames.push(
        `spectre_js.linux-${arch}-gnu.node`,
        `spectre_js.linux-${arch}.node`,
        "spectre_js.node"
      );
    }
  } else {
    nodeNames.push(`spectre_js.${platform}-${arch}.node`, "spectre_js.node");
  }

  const candidates = nodeNames.map((name) => ({
    path: path.join(baseDir, name),
    useDlopen: false,
  }));

  const libName =
    platform === "darwin"
      ? "libspectre_js.dylib"
      : platform === "win32"
        ? "spectre_js.dll"
        : "libspectre_js.so";

  candidates.push(
    { path: path.join(baseDir, "target", "release", libName), useDlopen: true },
    { path: path.join(baseDir, "target", "debug", libName), useDlopen: true }
  );

  return candidates;
}

function resolveNativeCandidate(env = {}) {
  const existsSync = env.existsSync ?? fs.existsSync;
  const candidates = getNativeCandidates(env);
  for (const candidate of candidates) {
    if (existsSync(candidate.path)) {
      return candidate;
    }
  }
  return null;
}

function loadNativeFromPath(nativePath, useDlopen = false) {
  try {
    if (useDlopen) {
      const mod = { exports: {} };
      process.dlopen(mod, nativePath);
      return mod.exports;
    }
    return require(nativePath);
  } catch (err) {
    const detail = err && err.message ? err.message : String(err);
    throw new Error(
      `Failed to load Spectre native verification addon at ${nativePath} on ${process.platform}-${process.arch}: ${detail}. ` +
        `${PREBUILT_PLATFORMS_NOTE} ` +
        `On other platforms, build the native addon locally with \`cargo build --manifest-path bindings/typescript/Cargo.toml --release\`.`,
      { cause: err }
    );
  }
}

function getNative() {
  if (_nativeCache !== null) {
    return _nativeCache;
  }

  const resolved = resolveNativeCandidate();
  if (resolved !== null) {
    _nativeCache = loadNativeFromPath(resolved.path, resolved.useDlopen);
    return _nativeCache;
  }

  const expectedNodes = getNativeCandidates()
    .filter((c) => !c.useDlopen)
    .map((c) => path.basename(c.path))
    .join(", ");

  throw new Error(
    `Spectre native verification addon is not available for ${process.platform}-${process.arch} ` +
      `(expected one of: ${expectedNodes}). ` +
      `${PREBUILT_PLATFORMS_NOTE} ` +
      `verify(), graph(), and checkLockOrder() require a native prebuild for this platform ` +
      `(or build locally with \`cargo build --manifest-path bindings/typescript/Cargo.toml --release\`).`
  );
}

/**
 * Deterministic, unambiguous canonical serialization with insertion-ordered object keys.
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
    const items = Array.from(value, canonicalize);
    return `#set([${items.join(",")}])`;
  }
  if (value instanceof Map) {
    const entries = Array.from(
      value.entries(),
      ([k, v]) => `[${canonicalize(k)},${canonicalize(v)}]`
    );
    return `#map([${entries.join(",")}])`;
  }
  if (value instanceof RegExp) {
    return `#regexp(${JSON.stringify(value.source)},${JSON.stringify(value.flags)})`;
  }
  if (ArrayBuffer.isView(value)) {
    const bytes = new Uint8Array(
      value.buffer,
      value.byteOffset,
      value.byteLength
    );
    const ctorName =
      value.constructor && value.constructor.name
        ? value.constructor.name
        : "View";
    return `#typed(${ctorName},[${Array.from(bytes).join(",")}])`;
  }
  if (t === "object") {
    if (value instanceof SmtValue) {
      const proto = Object.getPrototypeOf(value);
      if (proto === SmtEnumClass.prototype) {
        return `#smt(Enum,${canonicalize(value.variants)},${canonicalize(value.get())})`;
      }
      if (
        proto === SmtBoolClass.prototype ||
        (proto && Object.getPrototypeOf(proto) === SmtIntField.prototype)
      ) {
        return `#smt(${value._typeName},${canonicalize(value.get())})`;
      }
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      const ctorName =
        value.constructor && value.constructor.name
          ? value.constructor.name
          : "Object";
      throw new TypeError(
        `custom class instance (${ctorName}) cannot be safely canonicalized because class instances may hold #private fields or methods; use plain objects or provide a custom stateKey`
      );
    }
    if (Object.getOwnPropertySymbols(value).length > 0) {
      throw new TypeError(
        "symbol-keyed properties cannot be safely canonicalized; use string keys or a custom stateKey"
      );
    }
    const keys = Object.keys(value);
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
const PREVIEW_RUNNER_ID = Symbol("spectre.previewRunnerId");
let nextRunnerId = 1;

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

function internStringMap(cache, value) {
  const key = canonicalize(value);
  if (!cache.has(key)) {
    cache.set(key, value);
  }
  return key;
}

function normalizeRules(rules, wrap) {
  if (!rules || rules.length === 0) return undefined;
  return rules.map((entry) => ({
    name: entry.name,
    check: wrap(entry.check),
  }));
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

function resolvePhaseFn(phase) {
  if (typeof phase === "string") {
    const key = phase;
    return (state) => state[key];
  }
  return phase;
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
  const phaseFn = resolvePhaseFn(opts.phase);
  if (typeof phaseFn !== "function") {
    throw new TypeError(
      `${callerName}: phase must be a function or state property key when using transitions`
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
  const terminalFn = opts.terminal;
  return (state, event, ctx) => {
    const p = phaseFn(state);
    const key = String(p);
    const handler = handlers[key];
    if (handler !== undefined) {
      return handler(state, event, ctx);
    }
    if (terminalFn && terminalFn(state)) {
      return [state, EMPTY_ARRAY];
    }
    throw new Error(
      `no transition handler registered for non-terminal phase ${JSON.stringify(p)}`
    );
  };
}

function buildMachineBridge(opts, callerName = "Machine") {
  if (typeof opts.events !== "function") {
    throw new TypeError(
      `${callerName}: \`events\` is required for verification and graph extraction (pass a function (state) => Event[] or an array of events)`
    );
  }
  const userTransition = resolveTransition(opts, callerName);
  const ctx = opts.ctx;
  const states = createInterner();
  const events = createInterner();
  const effects = createInterner();
  const phases = createInterner();
  const statePhases = [];

  const seedKeys = [];
  if (opts.seeds !== undefined) {
    if (!Array.isArray(opts.seeds) || opts.seeds.length === 0) {
      throw new TypeError(`${callerName}: seeds must be a non-empty array of initial states`);
    }
    for (const s of opts.seeds) {
      seedKeys.push(states.intern(s));
    }
  } else if ("init" in opts && opts.init !== undefined) {
    seedKeys.push(states.intern(opts.init));
  }
  if (seedKeys.length === 0) {
    throw new TypeError(`${callerName}: requires an initial state`);
  }
  const initKey = seedKeys[0];

  const rawPhaseFn = resolvePhaseFn(opts.phase);

  const getPhaseId = (stateId) => {
    let pId = statePhases[stateId];
    if (pId === undefined) {
      const state = states.get(stateId);
      const p = rawPhaseFn ? rawPhaseFn(state) : "default";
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
    const beforeKey =
      typeof state === "object" && state !== null
        ? states.keyOf(stateId)
        : null;
    const res = userTransition(state, event, ctx);
    if (beforeKey !== null && canonicalize(state) !== beforeKey) {
      throw new TypeError(
        "transition mutated input state in place; return a new state instead"
      );
    }
    if (res === null) {
      return null;
    }
    if (!Array.isArray(res) || res.length < 1) {
      throw new TypeError(
        "transition(state, event) must return a tuple [nextState, effects] or null"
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

  const observedEventKeys = opts.trackObservedEvents ? new Set() : null;

  const eventsFn = (stateId) => {
    const list = opts.events(states.get(stateId));
    if (!Array.isArray(list)) {
      throw new TypeError("events(state) must return an array");
    }
    const len = list.length;
    if (len === 0) return EMPTY_ARRAY;
    const out = new Array(len);
    for (let i = 0; i < len; i++) {
      const evId = events.intern(list[i]);
      out[i] = evId;
      if (observedEventKeys !== null) {
        observedEventKeys.add(events.keyOf(evId));
      }
    }
    return out;
  };

  const phaseFn = getPhaseId;

  const isTerminalFn = opts.terminal
    ? (stateId) => Boolean(opts.terminal(states.get(stateId)))
    : undefined;

  const stateKeys = opts.stateKey ? createInterner() : null;
  const stateKeyFn = opts.stateKey
    ? (stateId) => stateKeys.intern(opts.stateKey(states.get(stateId)))
    : undefined;

  const rawAssumptions =
    opts.assumptions && opts.assumptions.length > 0 ? opts.assumptions : null;
  const rawInvariants =
    opts.invariants && opts.invariants.length > 0 ? opts.invariants : null;
  const rawPre = opts.pre && opts.pre.length > 0 ? opts.pre : null;
  const rawPost = opts.post && opts.post.length > 0 ? opts.post : null;

  const wrapInv = (fn) => (stateId) => fn(states.get(stateId));
  const wrapPost = (fn) => (prevId, eventId, nextId, effectIds) =>
    fn(
      states.get(prevId),
      events.get(eventId),
      states.get(nextId),
      effectIds.map((id) => effects.get(id))
    );

  const assumptions = normalizeRules(
    opts.assumptions,
    (fn) => (stateId, eventId) => fn(states.get(stateId), events.get(eventId))
  );
  const invariants = normalizeRules(opts.invariants, wrapInv);
  const pre = normalizeRules(
    opts.pre,
    (fn) => (stateId, eventId) => fn(states.get(stateId), events.get(eventId))
  );
  const post =
    opts.post && opts.post.length > 0
      ? opts.post.map((entry) => ({
          name: entry.name,
          check: wrapPost(entry.check),
          acceptedOnly: Boolean(entry.acceptedOnly),
        }))
      : undefined;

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
    const collectBatchPhases = () => {
      const ps = [];
      for (let k = 3; k < outLen; k += 4) {
        ps.push(batchBuf[k]);
      }
      return ps;
    };
    const batchLen = stateIds.length;
    for (let i = 0; i < batchLen; i++) {
      const stateId = stateIds[i];
      const state = states.get(stateId);
      const beforeKey =
        typeof state === "object" && state !== null
          ? states.keyOf(stateId)
          : null;
      const evList = userEvents(state);
      if (!Array.isArray(evList)) {
        throw new TypeError("events(state) must return an array");
      }
      const evLen = evList.length;
      for (let j = 0; j < evLen; j++) {
        const ev = evList[j];
        if (rawAssumptions !== null) {
          let assumed = true;
          for (let r = 0; r < rawAssumptions.length; r++) {
            const rule = rawAssumptions[r];
            if (evalRuleJs(rule.check(state, ev), rule.name) !== null) {
              assumed = false;
              break;
            }
          }
          if (!assumed) {
            continue;
          }
        }
        const evId = events.intern(ev);
        if (observedEventKeys !== null) {
          observedEventKeys.add(events.keyOf(evId));
        }
        if (rawPre !== null) {
          for (let r = 0; r < rawPre.length; r++) {
            const rule = rawPre[r];
            const msg = evalRuleJs(rule.check(state, ev), rule.name);
            if (msg !== null) {
              return {
                batchIdx: i,
                eventId: evId,
                kind: "pre",
                rule: rule.name,
                message: msg,
                batchTransitions: outLen >>> 2,
                batchPhases: collectBatchPhases(),
              };
            }
          }
        }
        const res = userTransition(state, ev, ctx);
        if (beforeKey !== null && canonicalize(state) !== beforeKey) {
          throw new TypeError(
            "transition mutated input state in place; return a new state instead"
          );
        }
        if (res === null) {
          if (rawPost !== null) {
            for (let r = 0; r < rawPost.length; r++) {
              const rule = rawPost[r];
              if (rule.acceptedOnly) continue;
              const msg = evalRuleJs(
                rule.check(state, ev, state, EMPTY_ARRAY),
                rule.name
              );
              if (msg !== null) {
                return {
                  batchIdx: i,
                  eventId: evId,
                  kind: "post",
                  rule: rule.name,
                  message: msg,
                  batchTransitions: outLen >>> 2,
                  batchPhases: collectBatchPhases(),
                };
              }
            }
          }
          continue;
        }
        if (!Array.isArray(res) || res.length < 1) {
          throw new TypeError(
            "transition(state, event) must return a tuple [nextState, effects] or null"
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
                kind: "post",
                rule: rule.name,
                message: msg,
                batchTransitions: outLen >>> 2,
                batchPhases: collectBatchPhases(),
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
                kind: "invariant",
                rule: rule.name,
                message: msg,
                batchTransitions: outLen >>> 2,
                batchPhases: collectBatchPhases(),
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
    observedEventKeys,
    transition,
    eventsFn,
    phaseFn,
    describe,
    isTerminalFn,
    stateKeyFn,
    assumptions,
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

const DEFAULT_MAX_EFFECT_STEPS = 1000;
const NOOP_DRIVER = Object.freeze({
  nextEvent() {
    return null;
  },
  handle() {},
});

class Actor {
  constructor(initialState, driver, options) {
    let resolvedDriver;
    if (driver === null || driver === undefined) {
      resolvedDriver = NOOP_DRIVER;
    } else {
      if (typeof driver !== "object") {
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
      if (
        driver.onCommit !== undefined &&
        typeof driver.onCommit !== "function"
      ) {
        throw new TypeError("Actor: driver.onCommit must be a function");
      }
      resolvedDriver = driver;
    }
    if (!options || typeof options !== "object" || Array.isArray(options)) {
      throw new TypeError(
        "Actor(initialState, driver, options) requires an options object"
      );
    }
    const historyLimit =
      options.historyLimit === undefined ? 1024 : options.historyLimit;
    if (
      typeof historyLimit !== "number" ||
      !Number.isInteger(historyLimit) ||
      historyLimit < 0
    ) {
      throw new TypeError(
        "Actor: historyLimit must be a non-negative integer"
      );
    }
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

    this._state = initialState;
    this._driver = resolvedDriver;
    this._machine = options._machine || null;
    this._transition = this._machine
      ? this._machine._transition
      : resolveTransition(options, "Actor");
    const resolvedPhase = this._machine
      ? this._machine._phase
      : resolvePhaseFn(options.phase);
    this._phase = typeof resolvedPhase === "function" ? resolvedPhase : undefined;
    this._terminal = this._machine
      ? this._machine._terminal
      : typeof options.terminal === "function"
        ? options.terminal
        : undefined;
    this._ctx = this._machine ? this._machine._ctx : options.ctx;
    this._historyLimit = historyLimit;
    this._checkRules = options.checkRules !== false;
    this._history = [];
    this._actorId = nextRunnerId++;
    this._revision = 0;
    this._pendingEffects = [];
    this._pendingEvents = [];
    this._running = false;
    this._maxEffectSteps = maxSteps;

    if (this._machine && this._checkRules) {
      this._machine._checkInvariants(this._state, this._history);
    }
  }

  get state() {
    return this._state;
  }

  get phase() {
    return this._phase ? this._phase(this._state) : undefined;
  }

  get isTerminal() {
    return this._terminal ? Boolean(this._terminal(this._state)) : false;
  }

  get trace() {
    return this._history.slice();
  }

  get ctx() {
    return this._ctx;
  }

  get driver() {
    return this._driver;
  }

  get pendingEffects() {
    return this._pendingEffects.slice();
  }

  get pendingEvents() {
    return this._pendingEvents.slice();
  }

  _recordEvent(event) {
    if (this._historyLimit > 0) {
      if (this._history.length >= this._historyLimit) {
        this._history.splice(
          0,
          this._history.length - this._historyLimit + 1
        );
      }
      this._history.push(event);
    }
  }

  _evaluate(event) {
    const currentState = this._state;
    const m = this._machine;
    const checkRules = Boolean(m && this._checkRules);
    const failTrace = () => this._history.concat([event]);

    if (checkRules) {
      for (let i = 0; i < m._pre.length; i++) {
        const rule = m._pre[i];
        const msg = evalRuleJs(rule.check(currentState, event), rule.name);
        if (msg !== null) {
          throw new Error(
            formatRunnerViolation("pre", rule.name, msg, failTrace())
          );
        }
      }
    }

    let beforeKey = null;
    if (m && typeof currentState === "object" && currentState !== null) {
      if (typeof m._stateKey === "function") {
        beforeKey = canonicalize(m._stateKey(currentState));
      } else {
        try {
          beforeKey = canonicalize(currentState);
        } catch (_) {
          beforeKey = null;
        }
      }
    }

    const res = this._transition(currentState, event, this._ctx);
    if (beforeKey !== null) {
      const afterKey =
        typeof m._stateKey === "function"
          ? canonicalize(m._stateKey(currentState))
          : canonicalize(currentState);
      if (afterKey !== beforeKey) {
        throw new TypeError(
          "transition mutated input state in place; return a new state instead"
        );
      }
    }

    let nextState;
    let fxList;
    let rejected = false;
    if (res === null) {
      nextState = currentState;
      fxList = [];
      rejected = true;
    } else {
      if (!Array.isArray(res) || res.length < 1) {
        throw new TypeError(
          "transition(state, event) must return a tuple [nextState, effects] or null"
        );
      }
      nextState = res[0];
      fxList = res[1] === undefined ? [] : res[1];
      if (!Array.isArray(fxList)) {
        throw new TypeError(
          "transition(state, event) second tuple element (effects) must be an array"
        );
      }
    }

    if (checkRules) {
      for (let i = 0; i < m._post.length; i++) {
        const rule = m._post[i];
        if (rule.acceptedOnly && rejected) continue;
        const msg = evalRuleJs(
          rule.check(currentState, event, nextState, fxList),
          rule.name
        );
        if (msg !== null) {
          throw new Error(
            formatRunnerViolation("post", rule.name, msg, failTrace())
          );
        }
      }

      if (
        m._onEnter.length > 0 ||
        m._onExit.length > 0 ||
        m._onTransition.length > 0 ||
        m._forbidTransition.length > 0 ||
        m._noEffectsIn.length > 0 ||
        m._forbidEffectIn.length > 0
      ) {
        const prevPhaseKey = canonicalize(m._phase(currentState));
        const nextPhaseKey = canonicalize(m._phase(nextState));
        for (let i = 0; i < m._onEnter.length; i++) {
          const rule = m._onEnter[i];
          const targetKey = canonicalize(rule.phase);
          if (prevPhaseKey !== targetKey && nextPhaseKey === targetKey) {
            const msg = evalRuleJs(
              rule.check(currentState, event, nextState, fxList),
              rule.name
            );
            if (msg !== null) {
              throw new Error(
                formatRunnerViolation("post", rule.name, msg, failTrace())
              );
            }
          }
        }
        for (let i = 0; i < m._onExit.length; i++) {
          const rule = m._onExit[i];
          const targetKey = canonicalize(rule.phase);
          if (prevPhaseKey === targetKey && nextPhaseKey !== targetKey) {
            const msg = evalRuleJs(
              rule.check(currentState, event, nextState, fxList),
              rule.name
            );
            if (msg !== null) {
              throw new Error(
                formatRunnerViolation("post", rule.name, msg, failTrace())
              );
            }
          }
        }
        for (let i = 0; i < m._onTransition.length; i++) {
          const rule = m._onTransition[i];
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
                formatRunnerViolation("post", rule.name, msg, failTrace())
              );
            }
          }
        }
        for (let i = 0; i < m._forbidTransition.length; i++) {
          const rule = m._forbidTransition[i];
          if (
            prevPhaseKey === canonicalize(rule.from) &&
            nextPhaseKey === canonicalize(rule.to)
          ) {
            const fromLabel = canonicalize(rule.from);
            const toLabel = canonicalize(rule.to);
            throw new Error(
              formatRunnerViolation(
                "post",
                `forbid_transition(${fromLabel} -> ${toLabel})`,
                `forbidden transition ${fromLabel} -> ${toLabel}`,
                failTrace()
              )
            );
          }
        }
        for (let i = 0; i < m._noEffectsIn.length; i++) {
          const p = m._noEffectsIn[i];
          if (prevPhaseKey === canonicalize(p) && fxList.length > 0) {
            const label = canonicalize(p);
            throw new Error(
              formatRunnerViolation(
                "post",
                `no_effects_in(${label})`,
                `emitted effect(s) while in phase ${label}`,
                failTrace()
              )
            );
          }
        }
        for (let i = 0; i < m._forbidEffectIn.length; i++) {
          const rule = m._forbidEffectIn[i];
          if (
            prevPhaseKey === canonicalize(rule.phase) &&
            fxList.some(rule.pred)
          ) {
            throw new Error(
              formatRunnerViolation(
                "post",
                rule.name,
                `${rule.name} violated`,
                failTrace()
              )
            );
          }
        }
      }

      for (let i = 0; i < m._effectRequires.length; i++) {
        const rule = m._effectRequires[i];
        if (fxList.some(rule.isEffect)) {
          const msg = evalRuleJs(
            rule.allowedWhen(currentState, event, nextState),
            rule.name
          );
          if (msg !== null) {
            throw new Error(
              formatRunnerViolation("post", rule.name, msg, failTrace())
            );
          }
        }
      }

      if (
        m._terminalImmutable &&
        typeof m._terminal === "function" &&
        m._terminal(currentState) &&
        (canonicalize(nextState) !== canonicalize(currentState) ||
          fxList.length > 0)
      ) {
        throw new Error(
          formatRunnerViolation(
            "post",
            "terminal_immutable",
            "terminal state mutated or emitted effects",
            failTrace()
          )
        );
      }

      if (!rejected) {
        m._checkInvariants(nextState, failTrace());
      }
    }

    return { accepted: !rejected, next: nextState, effects: fxList };
  }

  step(event) {
    if (this._running) {
      throw new Error("cannot mutate Actor while run() is in progress");
    }
    const { accepted, next, effects } = this._evaluate(event);
    this._state = next;
    this._revision += 1;
    this._recordEvent(event);
    return { accepted, state: next, effects };
  }

  preview(event) {
    const { accepted, next, effects } = this._evaluate(event);
    return {
      accepted,
      event,
      next,
      effects,
      revision: this._revision,
      [PREVIEW_RUNNER_ID]: this._actorId,
    };
  }

  _commitPreview(preview) {
    if (
      !preview ||
      typeof preview !== "object" ||
      typeof preview.revision !== "number" ||
      !("next" in preview) ||
      !("event" in preview)
    ) {
      throw new TypeError(
        "commit(preview) expects the Preview object returned by actor.preview(event)"
      );
    }
    if (preview[PREVIEW_RUNNER_ID] !== this._actorId) {
      throw new Error("cannot commit Preview from a different Actor");
    }
    if (preview.revision !== this._revision) {
      throw new Error(
        `cannot commit stale Preview (preview revision ${preview.revision}, actor revision ${this._revision})`
      );
    }
    this._state = preview.next;
    this._revision += 1;
    this._recordEvent(preview.event);
  }

  commit(preview) {
    if (this._running) {
      throw new Error("cannot mutate Actor while run() is in progress");
    }
    this._commitPreview(preview);
  }

  rollback(prevState) {
    if (this._running) {
      throw new Error("cannot mutate Actor while run() is in progress");
    }
    this._pendingEffects.length = 0;
    this._pendingEvents.length = 0;
    this._state = prevState;
    this._history.length = 0;
    this._revision += 1;
  }

  validate(state) {
    if (this._machine) {
      this._machine._checkInvariants(state, this._history);
    }
  }

  async _drain(hasEvent, initialEvent) {
    if (hasEvent) {
      this._pendingEvents.push(initialEvent);
    }
    let effectSteps = 0;
    const onCommit =
      typeof this._driver.onCommit === "function"
        ? this._driver.onCommit.bind(this._driver)
        : null;

    while (true) {
      while (this._pendingEffects.length > 0) {
        const effect = this._pendingEffects.shift();
        const out = await this._driver.handle(effect);
        if (out !== undefined && out !== null && !this.isTerminal) {
          const followUps = Array.isArray(out) ? out : [out];
          if (followUps.length > 0) {
            this._pendingEvents.push(...followUps);
            effectSteps += followUps.length;
            if (effectSteps > this._maxEffectSteps) {
              throw new Error(
                `Actor: maxEffectSteps (${this._maxEffectSteps}) exceeded; possible runaway effect cycle`
              );
            }
          }
        }
      }

      if (this._pendingEvents.length === 0 || this.isTerminal) {
        break;
      }

      const ev = this._pendingEvents[0];
      let preview;
      try {
        preview = this.preview(ev);
      } catch (err) {
        this._pendingEvents.shift();
        throw err;
      }
      if (!preview.accepted) {
        this._commitPreview(preview);
        this._pendingEvents.shift();
        continue;
      }
      const nextState = preview.next;
      const effectsList = preview.effects.slice();
      if (onCommit !== null) {
        await onCommit(nextState, effectsList);
      }
      this._commitPreview(preview);
      this._pendingEvents.shift();
      if (effectsList.length > 0) {
        this._pendingEffects.push(...effectsList);
      }
    }
  }

  async run() {
    if (this._running) {
      throw new Error("Actor.run() is already in progress");
    }
    this._running = true;
    try {
      if (this._pendingEffects.length > 0 || this._pendingEvents.length > 0) {
        await this._drain(false, undefined);
      }

      while (!this.isTerminal) {
        const event = await this._driver.nextEvent(this._state);
        if (event === null || event === undefined) {
          break;
        }

        await this._drain(true, event);
      }

      return this._state;
    } finally {
      this._running = false;
    }
  }

  then(onfulfilled, onrejected) {
    return this.run().then(onfulfilled, onrejected);
  }
}

class Machine {
  constructor(spec) {
    if (!spec || typeof spec !== "object") {
      throw new TypeError("new Machine(spec) requires a specification object");
    }
    if (!("init" in spec) || spec.init === undefined) {
      throw new TypeError("Machine: `init` is required");
    }
    const resolvedPhase = resolvePhaseFn(spec.phase);
    if (spec.phase !== undefined && typeof resolvedPhase !== "function") {
      throw new TypeError("Machine: phase must be a function or state property key");
    }
    if (spec.terminal !== undefined && typeof spec.terminal !== "function") {
      throw new TypeError("Machine: terminal must be a function");
    }
    if (spec.stateKey !== undefined && typeof spec.stateKey !== "function") {
      throw new TypeError("Machine: stateKey must be a function");
    }

    this._init = spec.init;
    this._ctx = spec.ctx;
    this._phase = resolvedPhase || (() => "default");
    this._terminal = spec.terminal;
    this._stateKey = spec.stateKey;
    this._transition = resolveTransition(spec, "Machine");

    if (spec.events === undefined) {
      this._events = undefined;
    } else if (typeof spec.events === "function") {
      this._events = spec.events;
    } else if (Array.isArray(spec.events)) {
      const staticEvents = spec.events.slice();
      this._events = () => staticEvents;
    } else {
      throw new TypeError(
        "Machine: events must be a function (state) => Event[] or an array of events"
      );
    }

    this._allowedPhaseKeys =
      spec.phases !== undefined
        ? (() => {
            if (typeof spec.phases === "string" || !Array.isArray(spec.phases)) {
              throw new TypeError("Machine: phases must be an array of phases");
            }
            return new Set(spec.phases.map(canonicalize));
          })()
        : null;

    if (
      this._allowedPhaseKeys !== null &&
      spec.transitions !== undefined &&
      spec.transitions !== null &&
      typeof spec.transitions === "object" &&
      !Array.isArray(spec.transitions)
    ) {
      const allowedTransitionKeys = new Set(spec.phases.map(String));
      for (const k of Object.keys(spec.transitions)) {
        if (!allowedTransitionKeys.has(k)) {
          throw new Error(`unknown phase '${k}'`);
        }
      }
    }

    this._assumptions = [];
    this._invariants = [];
    this._pre = [];
    this._post = [];
    this._inPhase = [];
    this._onEnter = [];
    this._onExit = [];
    this._onTransition = [];
    this._forbidTransition = [];
    this._noEffectsIn = [];
    this._forbidEffectIn = [];
    this._effectRequires = [];
    this._canAlwaysReach = [];
    this._countTransitions = [];
    this._trackMax = [];
    this._lints = [];
    this._terminalImmutable = false;
    this._canAlwaysReachTerminal = false;
    this._requirePhases = undefined;
    this._warnVacuousRules = false;
    this._warnHighBranching = undefined;
    this._warnDeadEvents = false;
    this._warnDeadEventsExpected = undefined;
    this._warnDeadEnds = false;
  }

  _validatePhase(p) {
    if (
      this._allowedPhaseKeys !== null &&
      !this._allowedPhaseKeys.has(canonicalize(p))
    ) {
      throw new Error(`unknown phase '${String(p)}'`);
    }
  }

  // -------------------------------------------------------------------------
  // Layer 0 Primitives
  // -------------------------------------------------------------------------

  assume(name, pred) {
    if (typeof pred !== "function") {
      throw new TypeError("assume: predicate must be a function");
    }
    this._assumptions.push({ name, check: pred });
    return this;
  }

  invariant(name, fn) {
    if (typeof fn !== "function") {
      throw new TypeError("invariant: check must be a function");
    }
    this._invariants.push({ name, check: fn });
    return this;
  }

  pre(name, fn) {
    if (typeof fn !== "function") {
      throw new TypeError("pre: check must be a function");
    }
    this._pre.push({ name, check: fn });
    return this;
  }

  post(name, fn) {
    if (typeof fn !== "function") {
      throw new TypeError("post: check must be a function");
    }
    this._post.push({ name, check: fn, acceptedOnly: false });
    return this;
  }

  postAccepted(name, fn) {
    if (typeof fn !== "function") {
      throw new TypeError("postAccepted: check must be a function");
    }
    this._post.push({ name, check: fn, acceptedOnly: true });
    return this;
  }

  canAlwaysReach(name, pred) {
    if (typeof pred !== "function") {
      throw new TypeError("canAlwaysReach: predicate must be a function");
    }
    this._canAlwaysReach.push({ name, check: pred });
    return this;
  }

  countTransitions(name, pred) {
    if (typeof pred !== "function") {
      throw new TypeError("countTransitions: predicate must be a function");
    }
    if (this._countTransitions.some((r) => r.name === name)) {
      throw new Error(`duplicate transition counter name: \`${name}\``);
    }
    this._countTransitions.push({ name, check: pred });
    return this;
  }

  trackMax(name, value) {
    if (typeof value !== "function") {
      throw new TypeError("trackMax: value must be a function");
    }
    if (this._trackMax.some((r) => r.name === name)) {
      throw new Error(`duplicate state maximum tracker name: \`${name}\``);
    }
    this._trackMax.push({ name, check: value });
    return this;
  }

  lint(name, fn) {
    if (typeof fn !== "function") {
      throw new TypeError("lint: check must be a function");
    }
    this._lints.push({ name, check: fn });
    return this;
  }

  // -------------------------------------------------------------------------
  // Layer 1 Derived Helpers
  // -------------------------------------------------------------------------

  never(name, pred) {
    if (typeof pred !== "function") {
      throw new TypeError("never: predicate must be a function");
    }
    return this.invariant(name, (state) => !pred(state));
  }

  inPhase(phase, name, pred) {
    this._validatePhase(phase);
    if (typeof pred !== "function") {
      throw new TypeError("inPhase: predicate must be a function");
    }
    this._inPhase.push({ phase, name, check: pred });
    return this;
  }

  onEnter(phase, name, pred) {
    this._validatePhase(phase);
    if (typeof pred !== "function") {
      throw new TypeError("onEnter: predicate must be a function");
    }
    this._onEnter.push({ phase, name, check: pred });
    return this;
  }

  onExit(phase, name, pred) {
    this._validatePhase(phase);
    if (typeof pred !== "function") {
      throw new TypeError("onExit: predicate must be a function");
    }
    this._onExit.push({ phase, name, check: pred });
    return this;
  }

  onTransition(fromPhase, toPhase, name, pred) {
    this._validatePhase(fromPhase);
    this._validatePhase(toPhase);
    if (typeof pred !== "function") {
      throw new TypeError("onTransition: predicate must be a function");
    }
    this._onTransition.push({ from: fromPhase, to: toPhase, name, check: pred });
    return this;
  }

  forbidPhase(phase) {
    this._validatePhase(phase);
    const phaseKey = canonicalize(phase);
    const label = String(phase);
    return this.invariant(
      `forbidPhase(${label})`,
      (state) =>
        canonicalize(this._phase(state)) !== phaseKey ||
        `reached forbidden phase ${label}`
    );
  }

  forbidTransition(fromPhase, toPhase) {
    this._validatePhase(fromPhase);
    this._validatePhase(toPhase);
    this._forbidTransition.push({ from: fromPhase, to: toPhase });
    return this;
  }

  noEffectsIn(phase) {
    this._validatePhase(phase);
    this._noEffectsIn.push(phase);
    return this;
  }

  forbidEffectIn(phase, name, isEffect) {
    this._validatePhase(phase);
    if (typeof isEffect !== "function") {
      throw new TypeError("forbidEffectIn: isEffect must be a function");
    }
    this._forbidEffectIn.push({ phase, name, pred: isEffect });
    return this;
  }

  effectRequires(name, isEffect, allowedWhen) {
    if (typeof isEffect !== "function") {
      throw new TypeError("effectRequires: isEffect must be a function");
    }
    if (typeof allowedWhen !== "function") {
      throw new TypeError("effectRequires: allowedWhen must be a function");
    }
    this._effectRequires.push({ name, isEffect, allowedWhen });
    return this;
  }

  allowPhaseTransitions(allowed, maybeFn) {
    if (typeof allowed === "string" && typeof maybeFn === "function") {
      const fn = maybeFn;
      return this.post(allowed, (old, _ev, next, _fx) =>
        fn(this._phase(old), this._phase(next)) || "disallowed phase transition"
      );
    }
    if (typeof allowed === "function") {
      const fn = allowed;
      return this.post("allow_phase_transitions", (old, _ev, next, _fx) =>
        fn(this._phase(old), this._phase(next)) || "disallowed phase transition"
      );
    }
    if (allowed && typeof allowed[Symbol.iterator] === "function" && typeof allowed !== "string") {
      const pairSet = new Set();
      for (const pair of allowed) {
        if (!Array.isArray(pair) || pair.length !== 2) {
          throw new TypeError(
            "allowPhaseTransitions: each entry must be a [fromPhase, toPhase] tuple"
          );
        }
        const [from, to] = pair;
        this._validatePhase(from);
        this._validatePhase(to);
        pairSet.add(`${canonicalize(from)}\0${canonicalize(to)}`);
      }
      return this.post("allow_phase_transitions", (old, _ev, next, _fx) => {
        const oldP = this._phase(old);
        const nextP = this._phase(next);
        const oldKey = canonicalize(oldP);
        const nextKey = canonicalize(nextP);
        if (pairSet.has(`${oldKey}\0${nextKey}`)) {
          return true;
        }
        return `disallowed phase transition ${String(oldP)} -> ${String(nextP)}`;
      });
    }
    throw new TypeError(
      "allowPhaseTransitions: expected an array of [fromPhase, toPhase] tuples or a predicate function"
    );
  }

  canAlwaysReachTerminal() {
    this._canAlwaysReachTerminal = true;
    return this;
  }

  terminalImmutable() {
    this._terminalImmutable = true;
    return this;
  }

  requirePhases(phases) {
    const arr = Array.from(phases);
    for (const p of arr) this._validatePhase(p);
    this._requirePhases = arr;
    return this;
  }

  warnVacuousRules() {
    this._warnVacuousRules = true;
    return this;
  }

  warnHighBranching(maxBranching) {
    this._warnHighBranching = maxBranching;
    return this;
  }

  warnDeadEvents(events) {
    this._warnDeadEvents = true;
    if (events !== undefined) {
      if (typeof events === "string" || typeof events[Symbol.iterator] !== "function") {
        throw new TypeError("warnDeadEvents: events must be an iterable of events");
      }
      this._warnDeadEventsExpected = Array.from(events);
    }
    return this;
  }

  warnDeadEnds() {
    this._warnDeadEnds = true;
    return this;
  }

  // -------------------------------------------------------------------------
  // Verification & Runtime
  // -------------------------------------------------------------------------

  verify(opts) {
    let options;
    if (typeof opts === "number") {
      options = { maxStates: opts, fuzz: false };
    } else if (opts === undefined || opts === null) {
      options = {};
    } else if (typeof opts === "object" && !Array.isArray(opts)) {
      options = opts;
    } else {
      throw new TypeError(
        "Machine.verify: expected a maxStates number or options object"
      );
    }
    const fuzz = normalizeFuzzOption(options.fuzz);
    validateMaxStates(options.maxStates, fuzz !== undefined);
    validateMaxDepth(options.maxDepth);
    const expectedDeadEvents = this._warnDeadEventsExpected;
    const bridge = buildMachineBridge(
      {
        init: this._init,
        seeds: options.seeds,
        transition: this._transition,
        events: this._events,
        phase: this._phase,
        terminal: this._terminal,
        ctx: this._ctx,
        stateKey: this._stateKey,
        assumptions: this._assumptions,
        invariants: this._invariants,
        pre: this._pre,
        post: this._post,
        inPhase: this._inPhase,
        onEnter: this._onEnter,
        onExit: this._onExit,
        onTransition: this._onTransition,
        forbidTransition: this._forbidTransition,
        noEffectsIn: this._noEffectsIn,
        forbidEffectIn: this._forbidEffectIn,
        effectRequires: this._effectRequires,
        canAlwaysReach: this._canAlwaysReach,
        countTransitions: this._countTransitions,
        trackMax: this._trackMax,
        trackObservedEvents: Boolean(expectedDeadEvents && expectedDeadEvents.length > 0),
      },
      "Machine.verify"
    );

    const requirePhases =
      this._requirePhases !== undefined
        ? Array.from(this._requirePhases, (p) => bridge.phases.intern(p))
        : undefined;

    const allLints = this._lints.slice();
    if (expectedDeadEvents && expectedDeadEvents.length > 0) {
      allLints.push({
        name: "dead_events",
        check: () => {
          const unseen = [];
          const seenKeys = new Set();
          for (const ev of expectedDeadEvents) {
            const k = canonicalize(ev);
            if (!bridge.observedEventKeys.has(k) && !seenKeys.has(k)) {
              seenKeys.add(k);
              unseen.push(k);
            }
          }
          if (unseen.length > 0) {
            return `event(s) never generated during verification: ${unseen.join(", ")}`;
          }
          return true;
        },
      });
    }

    const lints = normalizeRules(
      allLints,
      (fn) => (rawSnap) => fn(buildLintReportView(rawSnap, bridge.phases))
    );

    const raw = getNative().verifyRaw({
      seeds: bridge.seedKeys,
      transition: bridge.transition,
      events: bridge.eventsFn,
      phase: bridge.phaseFn,
      expandBatch: bridge.expandBatch,
      describe: bridge.describe,
      assumptions: bridge.assumptions,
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
      terminalImmutable: this._terminalImmutable ? true : undefined,
      canAlwaysReachTerminal: this._canAlwaysReachTerminal ? true : undefined,
      canAlwaysReach: bridge.canAlwaysReach,
      countTransitions: bridge.countTransitions,
      trackMax: bridge.trackMax,
      isTerminal: bridge.isTerminalFn,
      maxStates: options.maxStates,
      maxDepth: options.maxDepth,
      fuzz,
      requirePhases,
      warnDeadEnds: this._warnDeadEnds ? true : undefined,
      warnVacuousRules: this._warnVacuousRules ? true : undefined,
      warnHighBranching: this._warnHighBranching,
      warnDeadEvents: this._warnDeadEvents ? true : undefined,
      lints,
      stateKey: bridge.stateKeyFn,
    });
    return hydrateReport(raw, bridge, fuzz !== undefined);
  }

  graph(maxStates) {
    validateMaxStates(maxStates, false);
    const bridge = buildMachineBridge(
      {
        init: this._init,
        transition: this._transition,
        events: this._events,
        phase: this._phase,
        terminal: this._terminal,
        ctx: this._ctx,
        stateKey: this._stateKey,
      },
      "Machine.graph"
    );

    const raw = getNative().graphRaw({
      init: bridge.initKey,
      transition: bridge.transition,
      events: bridge.eventsFn,
      phase: bridge.phaseFn,
      describe: bridge.describe,
      isTerminal: bridge.isTerminalFn,
      stateKey: bridge.stateKeyFn,
      maxStates,
    });

    const mermaid = raw.mermaid;
    const dot = raw.dot;
    const latex = raw.latex;
    return {
      initial: bridge.phases.get(raw.initial),
      phases: raw.phases.map((id) => bridge.phases.get(id)),
      terminals: raw.terminals.map((id) => bridge.phases.get(id)),
      edges: raw.edges.map((e) => ({
        from: bridge.phases.get(e.from),
        to: bridge.phases.get(e.to),
        events: e.events,
      })),
      toMermaid() {
        return mermaid;
      },
      toDot() {
        return dot;
      },
      toLatex() {
        return latex;
      },
    };
  }

  _checkInvariants(state, trace) {
    for (let i = 0; i < this._invariants.length; i++) {
      const rule = this._invariants[i];
      const msg = evalRuleJs(rule.check(state), rule.name);
      if (msg !== null) {
        throw new Error(formatRunnerViolation("invariant", rule.name, msg, trace));
      }
    }
    if (this._inPhase.length > 0) {
      const statePhaseKey = canonicalize(this._phase(state));
      for (let i = 0; i < this._inPhase.length; i++) {
        const rule = this._inPhase[i];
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
  }

  replay(trace) {
    const a = this.actor();
    const effects = [];
    for (const event of trace) {
      const outcome = a.step(event);
      for (let i = 0; i < outcome.effects.length; i++) {
        effects.push(outcome.effects[i]);
      }
    }
    return { state: a.state, effects };
  }

  actor(driverOrOptions, options) {
    let driver = null;
    let opts = options;
    if (driverOrOptions !== undefined && driverOrOptions !== null) {
      if (
        typeof driverOrOptions === "object" &&
        !Array.isArray(driverOrOptions) &&
        !("nextEvent" in driverOrOptions) &&
        !("handle" in driverOrOptions) &&
        options === undefined
      ) {
        opts = driverOrOptions;
      } else {
        driver = driverOrOptions;
      }
    }
    if (
      opts !== undefined &&
      opts !== null &&
      (typeof opts !== "object" || Array.isArray(opts))
    ) {
      throw new TypeError("Machine.actor: options must be an object");
    }
    const resolvedOpts = opts || {};
    const initialState =
      "init" in resolvedOpts && resolvedOpts.init !== undefined
        ? resolvedOpts.init
        : this._init;
    return new Actor(initialState, driver, {
      _machine: this,
      ...resolvedOpts,
    });
  }
}

function checkLockOrder(opts) {
  validateMaxStates(opts && opts.maxStates, false);
  const bridge = buildMachineBridge(opts, "checkLockOrder");
  const resources = new Map();

  const heldFn = (stateKey, eventKey) => {
    const list = opts.held(bridge.states.get(stateKey), bridge.events.get(eventKey));
    if (!Array.isArray(list)) {
      throw new TypeError("held(state, event) must return an array");
    }
    return list.map((r) => internStringMap(resources, r));
  };

  const requestedFn = (stateKey, eventKey) => {
    const list = opts.requested(
      bridge.states.get(stateKey),
      bridge.events.get(eventKey)
    );
    if (!Array.isArray(list)) {
      throw new TypeError("requested(state, event) must return an array");
    }
    return list.map((r) => internStringMap(resources, r));
  };

  const raw = getNative().checkLockOrderRaw({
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

const I128_MIN = -(1n << 127n);
const I128_MAX = (1n << 127n) - 1n;
const SAFE_INT_MIN_BIG = BigInt(Number.MIN_SAFE_INTEGER);
const SAFE_INT_MAX_BIG = BigInt(Number.MAX_SAFE_INTEGER);

function formatI128(value, context) {
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new TypeError(`${context} must be a safe integer or bigint`);
    }
    return String(value);
  }
  if (typeof value === "bigint") {
    if (value < I128_MIN || value > I128_MAX) {
      throw new RangeError(`${context} must fit within signed 128-bit integer range`);
    }
    return value.toString();
  }
  throw new TypeError(`${context} must be an integer or bigint`);
}

function parseCounterexampleValue(str) {
  const big = BigInt(str);
  if (big >= SAFE_INT_MIN_BIG && big <= SAFE_INT_MAX_BIG) {
    return Number(big);
  }
  return big;
}

function toSymIntNode(value, context) {
  if (value instanceof SymInt) {
    return value._node;
  }
  if (typeof value === "number" || typeof value === "bigint") {
    return { op: "const", value: formatI128(value, context) };
  }
  throw new TypeError(`${context}: expected SymInt, number, or bigint`);
}

function toSymBoolNode(value, context) {
  if (value instanceof SymBool) {
    return value._node;
  }
  if (typeof value === "boolean") {
    return { op: "const", value };
  }
  throw new TypeError(`${context}: expected SymBool or boolean`);
}

function toUpdateNode(value, context) {
  if (value instanceof SymInt) {
    return value._node;
  }
  if (value instanceof SymBool) {
    return {
      op: "ite",
      cond: value._node,
      thenExpr: { op: "const", value: "1" },
      elseExpr: { op: "const", value: "0" },
    };
  }
  if (typeof value === "boolean") {
    return { op: "const", value: value ? "1" : "0" };
  }
  if (typeof value === "number" || typeof value === "bigint") {
    return { op: "const", value: formatI128(value, context) };
  }
  throw new TypeError(`${context}: expected SymInt, SymBool, number, bigint, or boolean`);
}

class SymInt {
  constructor(node) {
    this._node = node;
  }

  static var(name) {
    if (typeof name !== "string") {
      throw new TypeError("SymInt.var(name) requires a string");
    }
    return new SymInt({ op: "var", name });
  }

  static const(value) {
    return new SymInt({ op: "const", value: formatI128(value, "SymInt.const") });
  }

  static constant(value) {
    return SymInt.const(value);
  }

  static ite(cond, thenExpr, elseExpr) {
    return new SymInt({
      op: "ite",
      cond: toSymBoolNode(cond, "SymInt.ite(cond)"),
      thenExpr: toSymIntNode(thenExpr, "SymInt.ite(thenExpr)"),
      elseExpr: toSymIntNode(elseExpr, "SymInt.ite(elseExpr)"),
    });
  }

  static min(a, b) {
    return new SymInt({
      op: "min",
      a: toSymIntNode(a, "SymInt.min(a)"),
      b: toSymIntNode(b, "SymInt.min(b)"),
    });
  }

  static max(a, b) {
    return new SymInt({
      op: "max",
      a: toSymIntNode(a, "SymInt.max(a)"),
      b: toSymIntNode(b, "SymInt.max(b)"),
    });
  }

  add(other) {
    return new SymInt({ op: "add", a: this._node, b: toSymIntNode(other, "SymInt.add") });
  }

  sub(other) {
    return new SymInt({ op: "sub", a: this._node, b: toSymIntNode(other, "SymInt.sub") });
  }

  mul(other) {
    return new SymInt({ op: "mul", a: this._node, b: toSymIntNode(other, "SymInt.mul") });
  }

  div(other) {
    return new SymInt({ op: "div", a: this._node, b: toSymIntNode(other, "SymInt.div") });
  }

  mod(other) {
    return new SymInt({ op: "mod", a: this._node, b: toSymIntNode(other, "SymInt.mod") });
  }

  neg() {
    return new SymInt({ op: "neg", a: this._node });
  }

  eq(other) {
    return new SymBool({ op: "eq", a: this._node, b: toSymIntNode(other, "SymInt.eq") });
  }

  ne(other) {
    return new SymBool({ op: "ne", a: this._node, b: toSymIntNode(other, "SymInt.ne") });
  }

  lt(other) {
    return new SymBool({ op: "lt", a: this._node, b: toSymIntNode(other, "SymInt.lt") });
  }

  le(other) {
    return new SymBool({ op: "le", a: this._node, b: toSymIntNode(other, "SymInt.le") });
  }

  gt(other) {
    return new SymBool({ op: "gt", a: this._node, b: toSymIntNode(other, "SymInt.gt") });
  }

  ge(other) {
    return new SymBool({ op: "ge", a: this._node, b: toSymIntNode(other, "SymInt.ge") });
  }
}

class SymBool {
  constructor(node) {
    this._node = node;
  }

  static const(value) {
    if (typeof value !== "boolean") {
      throw new TypeError("SymBool.const(value) requires a boolean");
    }
    return new SymBool({ op: "const", value });
  }

  static constant(value) {
    return SymBool.const(value);
  }

  static var(name) {
    if (typeof name !== "string") {
      throw new TypeError("SymBool.var(name) requires a string");
    }
    return SymInt.var(name).eq(1);
  }

  and(other) {
    return new SymBool({ op: "and", a: this._node, b: toSymBoolNode(other, "SymBool.and") });
  }

  or(other) {
    return new SymBool({ op: "or", a: this._node, b: toSymBoolNode(other, "SymBool.or") });
  }

  not() {
    return new SymBool({ op: "not", a: this._node });
  }

  implies(other) {
    return new SymBool({
      op: "implies",
      a: this._node,
      b: toSymBoolNode(other, "SymBool.implies"),
    });
  }
}

class BuiltIn {
  get name() {
    return "built-in";
  }
}

class Z3 {
  constructor(binary) {
    if (binary !== undefined && binary !== null && typeof binary !== "string") {
      throw new TypeError("Z3(binary) requires a string path or undefined");
    }
    this._binary = binary === undefined || binary === null ? null : binary;
  }

  static withBinary(binary) {
    if (typeof binary !== "string") {
      throw new TypeError("Z3.withBinary(binary) requires a string");
    }
    return new Z3(binary);
  }

  static cachedBinaryPath() {
    return getNative().smtCachedBinaryPathRaw("z3");
  }

  static ensureInstalled() {
    const bin = getNative().smtEnsureInstalledRaw("z3");
    return new Z3(bin);
  }

  get name() {
    return "z3";
  }

  get binary() {
    if (this._binary !== null) {
      return this._binary;
    }
    return getNative().smtDefaultBinaryRaw("z3");
  }
}

class Cvc5 {
  constructor(binary) {
    if (binary !== undefined && binary !== null && typeof binary !== "string") {
      throw new TypeError("Cvc5(binary) requires a string path or undefined");
    }
    this._binary = binary === undefined || binary === null ? null : binary;
  }

  static withBinary(binary) {
    if (typeof binary !== "string") {
      throw new TypeError("Cvc5.withBinary(binary) requires a string");
    }
    return new Cvc5(binary);
  }

  static cachedBinaryPath() {
    return getNative().smtCachedBinaryPathRaw("cvc5");
  }

  static ensureInstalled() {
    const bin = getNative().smtEnsureInstalledRaw("cvc5");
    return new Cvc5(bin);
  }

  get name() {
    return "cvc5";
  }

  get binary() {
    if (this._binary !== null) {
      return this._binary;
    }
    return getNative().smtDefaultBinaryRaw("cvc5");
  }
}

const SmtBackend = Object.freeze({
  BuiltIn,
  Z3,
  Cvc5,
});

class SmtReport {
  constructor(raw) {
    this.status = raw.status;
    this.isProved = raw.isProved;
    this.isCounterexample = raw.isCounterexample;
    this.isInductiveStep = raw.isInductiveStep;
    this.isVacuous = raw.isVacuous;
    this.isUnknown = raw.isUnknown;
    this.method = raw.method ?? null;
    this.phase = raw.phase ?? null;
    this.invariant = raw.invariant ?? null;
    this.reason = raw.reason ?? null;
    if (Array.isArray(raw.counterexample)) {
      const cex = {};
      for (const entry of raw.counterexample) {
        Object.defineProperty(cex, entry.name, {
          value: parseCounterexampleValue(entry.value),
          enumerable: true,
          configurable: true,
          writable: true,
        });
      }
      this.counterexample = cex;
    } else {
      this.counterexample = null;
    }
    this.obligationsChecked = raw.obligationsChecked;
    this.elapsedMs = raw.elapsedMs;
    this.assumptions = Array.isArray(raw.assumptions) ? raw.assumptions.slice() : [];
    this._pretty = raw.pretty;
    this._compact = raw.compact;
    this._json = raw.json;
  }

  assertOk() {
    if (!this.isProved) {
      throw new Error(`SMT proof failed:\n${this._pretty}`);
    }
    return this;
  }

  formatPretty() {
    return this._pretty;
  }

  formatCompact() {
    return this._compact;
  }

  formatJson() {
    return this._json;
  }

  toString() {
    return this._pretty;
  }
}

function buildVarRecord(entries) {
  const out = {};
  for (const entry of entries) {
    Object.defineProperty(out, entry.name, {
      value: parseCounterexampleValue(entry.value),
      enumerable: true,
      configurable: true,
      writable: true,
    });
  }
  return out;
}

function serializeVarMap(obj, context) {
  const proto = obj !== null && typeof obj === "object" ? Object.getPrototypeOf(obj) : undefined;
  if (
    obj === null ||
    typeof obj !== "object" ||
    Array.isArray(obj) ||
    (proto !== Object.prototype && proto !== null)
  ) {
    throw new TypeError(`${context} must return a plain object mapping variable names to integers`);
  }
  const entries = [];
  for (const [k, v] of Object.entries(obj)) {
    let valStr;
    if (typeof v === "boolean") {
      valStr = v ? "1" : "0";
    } else if (typeof v === "bigint") {
      valStr = v.toString();
    } else if (typeof v === "number" && Number.isSafeInteger(v)) {
      valStr = String(v);
    } else {
      throw new TypeError(
        `${context}[${JSON.stringify(k)}] must be a safe integer, bigint, or boolean`
      );
    }
    entries.push({ name: k, value: valStr });
  }
  return entries;
}

function resolveSmtBackend(backend) {
  if (backend === undefined || backend === null || backend instanceof BuiltIn) {
    return { kind: "builtin", binary: undefined };
  }
  if (backend instanceof Z3) {
    return { kind: "z3", binary: backend._binary ?? undefined };
  }
  if (backend instanceof Cvc5) {
    return { kind: "cvc5", binary: backend._binary ?? undefined };
  }
  if (typeof backend === "string") {
    if (backend === "builtin" || backend === "built-in") {
      return { kind: "builtin", binary: undefined };
    }
    if (backend === "z3" || backend === "cvc5") {
      return { kind: backend, binary: undefined };
    }
    throw new RangeError(
      `unknown SMT backend ${JSON.stringify(backend)}; expected "builtin", "z3", "cvc5", BuiltIn, Z3, or Cvc5`
    );
  }
  throw new TypeError(
    `backend must be "builtin", "z3", "cvc5", BuiltIn, Z3, or Cvc5`
  );
}

class SmtProof {
  constructor() {
    this._vars = [];
    this._inits = [];
    this._assumptions = [];
    this._invariants = [];
    this._transitions = [];
  }

  var(name, min, max) {
    if (typeof name !== "string") {
      throw new TypeError("SmtProof.var(name, min, max): name must be a string");
    }
    this._vars.push({
      name,
      min: formatI128(min, "SmtProof.var(min)"),
      max: formatI128(max, "SmtProof.var(max)"),
      isBool: false,
    });
    return this;
  }

  unboundedVar(name) {
    if (typeof name !== "string") {
      throw new TypeError("SmtProof.unboundedVar(name): name must be a string");
    }
    this._vars.push({ name, isBool: false });
    return this;
  }

  boolVar(name) {
    if (typeof name !== "string") {
      throw new TypeError("SmtProof.boolVar(name): name must be a string");
    }
    this._vars.push({ name, isBool: true });
    return this;
  }

  init(expr) {
    this._inits.push(toSymBoolNode(expr, "SmtProof.init"));
    return this;
  }

  assume(name, expr) {
    if (typeof name !== "string") {
      throw new TypeError("SmtProof.assume(name, expr): name must be a string");
    }
    this._assumptions.push({
      name,
      cond: toSymBoolNode(expr, "SmtProof.assume"),
    });
    return this;
  }

  invariant(name, expr) {
    if (typeof name !== "string") {
      throw new TypeError("SmtProof.invariant(name, expr): name must be a string");
    }
    this._invariants.push({
      name,
      cond: toSymBoolNode(expr, "SmtProof.invariant"),
    });
    return this;
  }

  transition(name, guard, updates, params) {
    if (typeof name !== "string") {
      throw new TypeError("SmtProof.transition(name, guard, updates): name must be a string");
    }
    const guardNode = toSymBoolNode(guard, "SmtProof.transition(guard)");
    const proto =
      updates !== null && typeof updates === "object"
        ? Object.getPrototypeOf(updates)
        : undefined;
    if (
      updates === null ||
      typeof updates !== "object" ||
      Array.isArray(updates) ||
      (proto !== Object.prototype && proto !== null)
    ) {
      throw new TypeError("SmtProof.transition(updates) must be a plain object mapping variable names to expressions");
    }
    const updateList = [];
    for (const [k, v] of Object.entries(updates)) {
      updateList.push({
        name: k,
        expr: toUpdateNode(v, `SmtProof.transition update '${k}'`),
      });
    }
    const paramList = [];
    if (params !== undefined && params !== null) {
      const pProto = typeof params === "object" ? Object.getPrototypeOf(params) : undefined;
      if (
        typeof params !== "object" ||
        Array.isArray(params) ||
        (pProto !== Object.prototype && pProto !== null)
      ) {
        throw new TypeError("SmtProof.transition(params) must be a plain object mapping parameter names to [min, max] or null");
      }
      for (const [k, bounds] of Object.entries(params)) {
        if (bounds === null) {
          paramList.push({ name: k });
        } else if (Array.isArray(bounds) && bounds.length === 2) {
          paramList.push({
            name: k,
            min: formatI128(bounds[0], `SmtProof.transition param '${k}' min`),
            max: formatI128(bounds[1], `SmtProof.transition param '${k}' max`),
          });
        } else {
          throw new TypeError(
            `SmtProof.transition param '${k}' bounds must be a [min, max] tuple or null`
          );
        }
      }
    }
    this._transitions.push({
      name,
      guard: guardNode,
      updates: updateList,
      params: paramList,
    });
    return this;
  }

  transitionAlways(name, updates, params) {
    return this.transition(name, SymBool.const(true), updates, params);
  }

  _buildSpec() {
    return {
      vars: this._vars,
      inits: this._inits,
      assumptions: this._assumptions,
      invariants: this._invariants,
      transitions: this._transitions,
    };
  }

  toSmtlib2Base() {
    return getNative().smtToSmtlib2BaseRaw(this._buildSpec());
  }

  toSmtlib2Step(transitionIdx) {
    if (
      typeof transitionIdx !== "number" ||
      !Number.isInteger(transitionIdx) ||
      transitionIdx < 0 ||
      transitionIdx >= this._transitions.length
    ) {
      throw new RangeError(
        `transitionIdx ${transitionIdx} out of range (have ${this._transitions.length} transitions)`
      );
    }
    return getNative().smtToSmtlib2StepRaw(this._buildSpec(), transitionIdx);
  }

  verify(backend, config) {
    const resolved = resolveSmtBackend(backend);
    let timeoutMs;
    let heuristicProbes;
    let rngSeed;
    if (config !== undefined && config !== null) {
      if (typeof config !== "object") {
        throw new TypeError("SmtProof.verify(backend, config): config must be an object");
      }
      if (config.timeoutMs !== undefined) {
        if (typeof config.timeoutMs !== "number" || !Number.isFinite(config.timeoutMs) || config.timeoutMs < 0) {
          throw new TypeError("SmtConfig.timeoutMs must be a non-negative number");
        }
        timeoutMs = config.timeoutMs;
      }
      if (config.heuristicProbes !== undefined) {
        if (typeof config.heuristicProbes !== "number" || !Number.isInteger(config.heuristicProbes) || config.heuristicProbes < 0) {
          throw new TypeError("SmtConfig.heuristicProbes must be a non-negative integer");
        }
        heuristicProbes = config.heuristicProbes;
      }
      if (config.rngSeed !== undefined) {
        if (typeof config.rngSeed === "number") {
          if (!Number.isSafeInteger(config.rngSeed) || config.rngSeed < 0) {
            throw new TypeError("SmtConfig.rngSeed must be a non-negative integer or bigint");
          }
          rngSeed = String(config.rngSeed);
        } else if (typeof config.rngSeed === "bigint") {
          if (config.rngSeed < 0n) {
            throw new TypeError("SmtConfig.rngSeed must be non-negative");
          }
          rngSeed = config.rngSeed.toString();
        } else {
          throw new TypeError("SmtConfig.rngSeed must be a non-negative integer or bigint");
        }
      }
    }

    const raw = getNative().smtVerifyRaw(
      this._buildSpec(),
      resolved.kind,
      resolved.binary,
      timeoutMs,
      heuristicProbes,
      rngSeed
    );
    return new SmtReport(raw);
  }

  static forMachine(machine, opts) {
    if (!(machine instanceof Machine)) {
      throw new TypeError("SmtProof.forMachine(machine, opts): machine must be a Machine");
    }
    if (!opts || typeof opts !== "object" || opts.events === undefined) {
      throw new TypeError(
        "SmtProof.forMachine(machine, opts): opts must be an object with { events, step? }"
      );
    }
    const init = machine._init;
    if (init === null || typeof init !== "object" || Array.isArray(init)) {
      throw new TypeError(
        "SmtProof.forMachine requires machine.init to be a plain object with smt.* fields"
      );
    }

    const proof = new SmtProof();
    const smtFields = Object.create(null);
    const opaqueKeys = new Set();

    for (const key of Object.keys(init)) {
      const val = init[key];
      if (val instanceof SmtValue) {
        const bounds = val._smtBounds();
        if (bounds === null) {
          proof.unboundedVar(key);
        } else {
          proof.var(key, bounds[0], bounds[1]);
        }
        proof.init(SymInt.var(key).eq(val._smtConcrete()));
        smtFields[key] = val._smtMakeSym(key);
      } else {
        opaqueKeys.add(key);
      }
    }

    const smtFieldNames = Object.keys(smtFields);
    if (smtFieldNames.length === 0) {
      throw new Error(
        "SmtProof.forMachine requires at least one smt.* field on machine.init"
      );
    }

    const symState = new Proxy(smtFields, {
      get(target, prop, receiver) {
        if (typeof prop === "string" && opaqueKeys.has(prop)) {
          throw new TypeError(
            `Non-SMT field ${JSON.stringify(prop)} cannot be accessed during symbolic SMT extraction; ` +
              "use an smt.* type (smt.I64, smt.U64, smt.I32, smt.U32, smt.Int, smt.Bool, smt.Enum)"
          );
        }
        return Reflect.get(target, prop, receiver);
      },
      has(target, prop) {
        if (typeof prop === "string" && opaqueKeys.has(prop)) {
          throw new TypeError(
            `Non-SMT field ${JSON.stringify(prop)} cannot be accessed during symbolic SMT extraction; ` +
              "use an smt.* type (smt.I64, smt.U64, smt.I32, smt.U32, smt.Int, smt.Bool, smt.Enum)"
          );
        }
        return Reflect.has(target, prop);
      },
      ownKeys(target) {
        return Reflect.ownKeys(target);
      },
      getOwnPropertyDescriptor(target, prop) {
        if (typeof prop === "string" && opaqueKeys.has(prop)) {
          throw new TypeError(
            `Non-SMT field ${JSON.stringify(prop)} cannot be accessed during symbolic SMT extraction; ` +
              "use an smt.* type (smt.I64, smt.U64, smt.I32, smt.U32, smt.Int, smt.Bool, smt.Enum)"
          );
        }
        return Reflect.getOwnPropertyDescriptor(target, prop);
      },
    });

    const stepFn = opts.step !== undefined ? opts.step : machine._transition;
    if (typeof stepFn !== "function") {
      throw new TypeError("SmtProof.forMachine: step/transition must be a function");
    }

    const eventEntries = Array.isArray(opts.events)
      ? opts.events
      : Object.entries(opts.events);

    const prevMode = smtSymbolicMode;
    smtSymbolicMode = true;
    try {
      for (const entry of eventEntries) {
        if (!Array.isArray(entry) || entry.length !== 2 || typeof entry[0] !== "string") {
          throw new TypeError(
            "SmtProof.forMachine: events must be a Record<string, template> or [name, template][]"
          );
        }
        const [trName, evTemplate] = entry;
        const { symEvent, params } = buildSymbolicEvent(trName, evTemplate);
        const res = stepFn(symState, symEvent, machine._ctx);
        if (!(res instanceof SmtStep)) {
          throw new TypeError(
            `SmtProof.forMachine: transition/step for ${JSON.stringify(trName)} must return smt.Step ` +
              "(use smt.when / smt.whenWith / smt.run)"
          );
        }

        const liveBranches = res._branches.filter(
          (b) => !(!b.guard.isSymbolic && !b.guard.get())
        );
        const multi = liveBranches.length > 1;
        let priorNeg = null;

        for (let idx = 0; idx < liveBranches.length; idx++) {
          const branch = liveBranches[idx];
          const rawGuard = branch.guard.asSym();
          const effGuard = priorNeg === null ? rawGuard : priorNeg.and(rawGuard);
          const branchName = multi ? `${trName}#${idx}` : trName;

          const nextState = branch.nextState;
          if (nextState === null || typeof nextState !== "object") {
            throw new TypeError(
              `SmtProof.forMachine: nextState for ${JSON.stringify(branchName)} must be an object`
            );
          }

          const updates = Object.create(null);
          for (const fname of smtFieldNames) {
            if (!Object.prototype.hasOwnProperty.call(nextState, fname)) {
              throw new TypeError(
                `SmtProof.forMachine: nextState missing SMT field ${JSON.stringify(fname)}`
              );
            }
            const nval = nextState[fname];
            if (!(nval instanceof SmtValue)) {
              throw new TypeError(
                `SmtProof.forMachine: nextState[${JSON.stringify(fname)}] must be an smt.* value`
              );
            }
            const initVal = init[fname];
            if (initVal instanceof SmtEnumClass) {
              if (
                !(nval instanceof SmtEnumClass) ||
                nval._variants.length !== initVal._variants.length ||
                nval._variants.some((v, i) => v !== initVal._variants[i])
              ) {
                throw new TypeError(
                  `SmtProof.forMachine: nextState[${JSON.stringify(fname)}] enum variants must match init`
                );
              }
            }
            updates[fname] = nval._smtExpr();
          }

          if (Object.keys(params).length > 0) {
            proof.transition(branchName, effGuard, updates, params);
          } else {
            proof.transition(branchName, effGuard, updates);
          }

          const neg = rawGuard.not();
          priorNeg = priorNeg === null ? neg : priorNeg.and(neg);
        }
      }
    } finally {
      smtSymbolicMode = prevMode;
    }

    return new SmtProofBuilder(proof, symState);
  }
}

// ============================================================================
// Dual-Mode SMT Machine Types (`smt.I64`, `smt.U64`, `smt.Bool`, `smt.Enum`, ...)
// ============================================================================

const I32_MIN = -(1n << 31n);
const I32_MAX = (1n << 31n) - 1n;
const U32_MAX = (1n << 32n) - 1n;
const I64_MIN = -(1n << 63n);
const I64_MAX = (1n << 63n) - 1n;
const U64_MAX = (1n << 64n) - 1n;

const SMT_CTOR_META = Symbol("spectre.smtCtorMeta");
let smtSymbolicMode = false;

function toBigIntStrict(val, label) {
  if (typeof val === "bigint") return val;
  if (typeof val === "number" && Number.isInteger(val)) {
    if (!Number.isSafeInteger(val)) {
      throw new RangeError(`${label}: unsafe integer ${val}; pass a bigint instead`);
    }
    return BigInt(val);
  }
  throw new TypeError(`${label}: expected integer number or bigint, got ${typeof val}`);
}

class SmtValue {
  _smtBounds() {
    throw new Error("not implemented");
  }
  _smtConcrete() {
    throw new Error("not implemented");
  }
  _smtExpr() {
    throw new Error("not implemented");
  }
  _smtMakeSym(_name) {
    throw new Error("not implemented");
  }
}

function asSmtBool(val) {
  if (val instanceof SmtBoolClass) return val;
  if (typeof val === "boolean") return new SmtBoolClass(val);
  if (val instanceof SymBool) return SmtBoolClass._fromSym(val);
  throw new TypeError(`expected smt.Bool or boolean, got ${typeof val}`);
}

class SmtBoolClass extends SmtValue {
  constructor(value) {
    super();
    if (typeof value !== "boolean") {
      throw new TypeError(`smt.Bool expects boolean, got ${typeof value}`);
    }
    this._typeName = "Bool";
    this._value = value;
    this._sym = null;
    this._symVar = null;
  }

  static _fromSym(expr) {
    const obj = Object.create(SmtBoolClass.prototype);
    obj._typeName = "Bool";
    obj._value = null;
    obj._sym = expr;
    obj._symVar = null;
    return obj;
  }

  static _fromSymVar(name) {
    const obj = Object.create(SmtBoolClass.prototype);
    obj._typeName = "Bool";
    obj._value = null;
    obj._sym = SymBool.var(name);
    obj._symVar = name;
    return obj;
  }

  get isSymbolic() {
    return this._sym !== null;
  }

  get() {
    if (this._value === null) {
      throw new TypeError("cannot call .get() on a symbolic smt.Bool");
    }
    return this._value;
  }

  asSym() {
    if (this._sym !== null) return this._sym;
    return SymBool.const(this._value);
  }

  _smtBounds() {
    return [0n, 1n];
  }

  _smtConcrete() {
    return this.get() ? 1n : 0n;
  }

  _smtExpr() {
    if (this._value !== null) return SymInt.const(this._value ? 1n : 0n);
    if (this._symVar !== null) return SymInt.var(this._symVar);
    return SymInt.ite(this._sym, 1n, 0n);
  }

  _smtMakeSym(name) {
    return SmtBoolClass._fromSymVar(name);
  }

  and(other) {
    const rhs = asSmtBool(other);
    if (this._value !== null && rhs._value !== null) {
      return new SmtBoolClass(this._value && rhs._value);
    }
    return SmtBoolClass._fromSym(this.asSym().and(rhs.asSym()));
  }

  or(other) {
    const rhs = asSmtBool(other);
    if (this._value !== null && rhs._value !== null) {
      return new SmtBoolClass(this._value || rhs._value);
    }
    return SmtBoolClass._fromSym(this.asSym().or(rhs.asSym()));
  }

  not() {
    if (this._value !== null) {
      return new SmtBoolClass(!this._value);
    }
    return SmtBoolClass._fromSym(this.asSym().not());
  }

  implies(other) {
    const rhs = asSmtBool(other);
    if (this._value !== null && rhs._value !== null) {
      return new SmtBoolClass(!this._value || rhs._value);
    }
    return SmtBoolClass._fromSym(this.asSym().implies(rhs.asSym()));
  }

  eq(other) {
    const rhs = asSmtBool(other);
    if (this._value !== null && rhs._value !== null) {
      return new SmtBoolClass(this._value === rhs._value);
    }
    const a = this.asSym();
    const b = rhs.asSym();
    return SmtBoolClass._fromSym(a.implies(b).and(b.implies(a)));
  }

  ne(other) {
    return this.eq(other).not();
  }
}

SmtBoolClass[SMT_CTOR_META] = {
  bounds: [0n, 1n],
  makeSym: (name) => SmtBoolClass._fromSymVar(name),
};

class SmtIntField extends SmtValue {
  constructor(value, typeName, bounds) {
    super();
    const v = toBigIntStrict(value, `smt.${typeName}`);
    if (bounds !== null) {
      const [lo, hi] = bounds;
      if (v < lo || v > hi) {
        throw new RangeError(
          `smt.${typeName} value ${v} outside bounds [${lo}, ${hi}]`
        );
      }
    }
    this._typeName = typeName;
    this._bounds = bounds;
    this._value = v;
    this._sym = null;
    this._deferredError = null;
  }

  static _fromRaw(cls, value) {
    const obj = Object.create(cls.prototype);
    obj._typeName = cls._TYPE_NAME;
    obj._bounds = cls._BOUNDS;
    obj._value = value;
    obj._sym = null;
    obj._deferredError = null;
    return obj;
  }

  static _fromDeferredError(cls, err) {
    const obj = Object.create(cls.prototype);
    obj._typeName = cls._TYPE_NAME;
    obj._bounds = cls._BOUNDS;
    obj._value = 0n;
    obj._sym = null;
    obj._deferredError = err;
    return obj;
  }

  static _fromSym(cls, expr) {
    const obj = Object.create(cls.prototype);
    obj._typeName = cls._TYPE_NAME;
    obj._bounds = cls._BOUNDS;
    obj._value = null;
    obj._sym = expr;
    obj._deferredError = null;
    return obj;
  }

  get isSymbolic() {
    return this._sym !== null;
  }

  get() {
    if (this._value === null) {
      throw new TypeError(`cannot call .get() on a symbolic smt.${this._typeName}`);
    }
    if (this._deferredError !== null) {
      throw this._deferredError;
    }
    if (this._bounds !== null) {
      const [lo, hi] = this._bounds;
      if (this._value < lo || this._value > hi) {
        throw new RangeError(
          `arithmetic overflow/underflow in smt.${this._typeName}: ` +
            `value ${this._value} outside [${lo}, ${hi}]`
        );
      }
    }
    return this._value;
  }

  asSym() {
    if (this._deferredError !== null) {
      throw this._deferredError;
    }
    if (this._sym !== null) return this._sym;
    return SymInt.const(this._value);
  }

  _firstDeferredError(other) {
    if (this._deferredError !== null) return this._deferredError;
    if (other instanceof SmtIntField && other._deferredError !== null) {
      return other._deferredError;
    }
    return null;
  }

  _smtBounds() {
    return this._bounds;
  }

  _smtConcrete() {
    return this.get();
  }

  _smtExpr() {
    return this.asSym();
  }

  _smtMakeSym(name) {
    return SmtIntField._fromSym(this.constructor, SymInt.var(name));
  }

  _coerce(other) {
    if (other instanceof SmtIntField) {
      return { val: other._value, sym: other._sym };
    }
    if (other instanceof SymInt) {
      return { val: null, sym: other };
    }
    if (typeof other === "bigint" || (typeof other === "number" && Number.isInteger(other))) {
      return { val: toBigIntStrict(other, `smt.${this._typeName}`), sym: null };
    }
    throw new TypeError(
      `unsupported operand type for smt.${this._typeName}: ${typeof other}`
    );
  }

  add(other) {
    const err = this._firstDeferredError(other);
    if (err !== null) return SmtIntField._fromDeferredError(this.constructor, err);
    const { val, sym } = this._coerce(other);
    if (this._value !== null && val !== null) {
      return SmtIntField._fromRaw(this.constructor, this._value + val);
    }
    const rhs = sym !== null ? sym : SymInt.const(val);
    return SmtIntField._fromSym(this.constructor, this.asSym().add(rhs));
  }

  sub(other) {
    const err = this._firstDeferredError(other);
    if (err !== null) return SmtIntField._fromDeferredError(this.constructor, err);
    const { val, sym } = this._coerce(other);
    if (this._value !== null && val !== null) {
      return SmtIntField._fromRaw(this.constructor, this._value - val);
    }
    const rhs = sym !== null ? sym : SymInt.const(val);
    return SmtIntField._fromSym(this.constructor, this.asSym().sub(rhs));
  }

  mul(other) {
    const err = this._firstDeferredError(other);
    if (err !== null) return SmtIntField._fromDeferredError(this.constructor, err);
    const { val, sym } = this._coerce(other);
    if (this._value !== null && val !== null) {
      return SmtIntField._fromRaw(this.constructor, this._value * val);
    }
    const rhs = sym !== null ? sym : SymInt.const(val);
    return SmtIntField._fromSym(this.constructor, this.asSym().mul(rhs));
  }

  div(other) {
    const err = this._firstDeferredError(other);
    if (err !== null) return SmtIntField._fromDeferredError(this.constructor, err);
    const { val, sym } = this._coerce(other);
    if (this._value !== null && val !== null) {
      if (val === 0n) {
        return SmtIntField._fromDeferredError(
          this.constructor,
          new RangeError("division by zero")
        );
      }
      // Euclidean division matching SMT-LIB2 `div`
      let q = this._value / val;
      let r = this._value % val;
      if (r < 0n) {
        q += val > 0n ? -1n : 1n;
      }
      return SmtIntField._fromRaw(this.constructor, q);
    }
    const rhs = sym !== null ? sym : SymInt.const(val);
    return SmtIntField._fromSym(this.constructor, this.asSym().div(rhs));
  }

  mod(other) {
    const err = this._firstDeferredError(other);
    if (err !== null) return SmtIntField._fromDeferredError(this.constructor, err);
    const { val, sym } = this._coerce(other);
    if (this._value !== null && val !== null) {
      if (val === 0n) {
        return SmtIntField._fromDeferredError(
          this.constructor,
          new RangeError("modulo by zero")
        );
      }
      let r = this._value % val;
      if (r < 0n) {
        r += val > 0n ? val : -val;
      }
      return SmtIntField._fromRaw(this.constructor, r);
    }
    const rhs = sym !== null ? sym : SymInt.const(val);
    return SmtIntField._fromSym(this.constructor, this.asSym().mod(rhs));
  }

  neg() {
    if (this._deferredError !== null) {
      return SmtIntField._fromDeferredError(this.constructor, this._deferredError);
    }
    if (this._value !== null) {
      return SmtIntField._fromRaw(this.constructor, -this._value);
    }
    return SmtIntField._fromSym(this.constructor, this.asSym().neg());
  }

  eq(other) {
    const err = this._firstDeferredError(other);
    if (err !== null) throw err;
    const { val, sym } = this._coerce(other);
    if (this._value !== null && val !== null) {
      return new SmtBoolClass(this._value === val);
    }
    const rhs = sym !== null ? sym : SymInt.const(val);
    return SmtBoolClass._fromSym(this.asSym().eq(rhs));
  }

  ne(other) {
    const err = this._firstDeferredError(other);
    if (err !== null) throw err;
    const { val, sym } = this._coerce(other);
    if (this._value !== null && val !== null) {
      return new SmtBoolClass(this._value !== val);
    }
    const rhs = sym !== null ? sym : SymInt.const(val);
    return SmtBoolClass._fromSym(this.asSym().ne(rhs));
  }

  lt(other) {
    const err = this._firstDeferredError(other);
    if (err !== null) throw err;
    const { val, sym } = this._coerce(other);
    if (this._value !== null && val !== null) {
      return new SmtBoolClass(this._value < val);
    }
    const rhs = sym !== null ? sym : SymInt.const(val);
    return SmtBoolClass._fromSym(this.asSym().lt(rhs));
  }

  le(other) {
    const err = this._firstDeferredError(other);
    if (err !== null) throw err;
    const { val, sym } = this._coerce(other);
    if (this._value !== null && val !== null) {
      return new SmtBoolClass(this._value <= val);
    }
    const rhs = sym !== null ? sym : SymInt.const(val);
    return SmtBoolClass._fromSym(this.asSym().le(rhs));
  }

  gt(other) {
    const err = this._firstDeferredError(other);
    if (err !== null) throw err;
    const { val, sym } = this._coerce(other);
    if (this._value !== null && val !== null) {
      return new SmtBoolClass(this._value > val);
    }
    const rhs = sym !== null ? sym : SymInt.const(val);
    return SmtBoolClass._fromSym(this.asSym().gt(rhs));
  }

  ge(other) {
    const err = this._firstDeferredError(other);
    if (err !== null) throw err;
    const { val, sym } = this._coerce(other);
    if (this._value !== null && val !== null) {
      return new SmtBoolClass(this._value >= val);
    }
    const rhs = sym !== null ? sym : SymInt.const(val);
    return SmtBoolClass._fromSym(this.asSym().ge(rhs));
  }
}

function makeIntSubclass(typeName, bounds) {
  class Sub extends SmtIntField {
    constructor(value) {
      super(value, typeName, bounds);
    }
    static ite(cond, thenVal, elseVal) {
      const c = asSmtBool(cond);
      if (!c.isSymbolic) {
        const chosen = c.get() ? thenVal : elseVal;
        return chosen instanceof Sub ? chosen : new Sub(chosen);
      }
      const t = thenVal instanceof SmtIntField ? thenVal.asSym() : SymInt.const(toBigIntStrict(thenVal, `smt.${typeName}.ite`));
      const e = elseVal instanceof SmtIntField ? elseVal.asSym() : SymInt.const(toBigIntStrict(elseVal, `smt.${typeName}.ite`));
      return SmtIntField._fromSym(Sub, SymInt.ite(c.asSym(), t, e));
    }
  }
  Sub._TYPE_NAME = typeName;
  Sub._BOUNDS = bounds;
  Sub[SMT_CTOR_META] = {
    bounds,
    makeSym: (name) => SmtIntField._fromSym(Sub, SymInt.var(name)),
  };
  return new Proxy(Sub, {
    apply(target, _thisArg, args) {
      return new target(...args);
    },
  });
}

const SmtI64 = makeIntSubclass("I64", [I64_MIN, I64_MAX]);
const SmtU64 = makeIntSubclass("U64", [0n, U64_MAX]);
const SmtI32 = makeIntSubclass("I32", [I32_MIN, I32_MAX]);
const SmtU32 = makeIntSubclass("U32", [0n, U32_MAX]);
const SmtInt = makeIntSubclass("Int", null);

const SmtBool = new Proxy(SmtBoolClass, {
  apply(target, _thisArg, args) {
    return new target(...args);
  },
});

class SmtEnumClass extends SmtValue {
  constructor(value, variants) {
    super();
    if (!Array.isArray(variants) || variants.length === 0) {
      throw new TypeError("smt.Enum(value, variants): variants must be a non-empty array");
    }
    const resolved = Object.freeze([...variants]);
    if (!resolved.includes(value)) {
      throw new RangeError(
        `smt.Enum value ${JSON.stringify(value)} not in variants ${JSON.stringify(resolved)}`
      );
    }
    this._typeName = "Enum";
    this._variants = resolved;
    this._value = value;
    this._sym = null;
  }

  static _fromSym(expr, variants) {
    const obj = Object.create(SmtEnumClass.prototype);
    obj._typeName = "Enum";
    obj._variants = variants;
    obj._value = null;
    obj._sym = expr;
    return obj;
  }

  get isSymbolic() {
    return this._sym !== null;
  }

  get variants() {
    return this._variants;
  }

  get() {
    if (this._sym !== null) {
      throw new TypeError("cannot call .get() on a symbolic smt.Enum");
    }
    return this._value;
  }

  asSym() {
    if (this._sym !== null) return this._sym;
    return SymInt.const(this._variants.indexOf(this._value));
  }

  _smtBounds() {
    return [0n, BigInt(this._variants.length - 1)];
  }

  _smtConcrete() {
    return BigInt(this._variants.indexOf(this.get()));
  }

  _smtExpr() {
    return this.asSym();
  }

  _smtMakeSym(name) {
    return SmtEnumClass._fromSym(SymInt.var(name), this._variants);
  }

  _coerceOther(other) {
    if (other instanceof SmtEnumClass) {
      if (
        other._variants.length !== this._variants.length ||
        other._variants.some((v, i) => v !== this._variants[i])
      ) {
        throw new TypeError("cannot compare smt.Enum values with different variant sets");
      }
      return { val: other._value, sym: other._sym };
    }
    if (this._variants.includes(other)) {
      return { val: other, sym: null };
    }
    throw new RangeError(
      `${JSON.stringify(other)} is not a valid variant of ${JSON.stringify(this._variants)}`
    );
  }

  eq(other) {
    const { val, sym } = this._coerceOther(other);
    if (this._sym === null && sym === null) {
      return new SmtBoolClass(this._value === val);
    }
    const rhs = sym !== null ? sym : SymInt.const(this._variants.indexOf(val));
    return SmtBoolClass._fromSym(this.asSym().eq(rhs));
  }

  ne(other) {
    const { val, sym } = this._coerceOther(other);
    if (this._sym === null && sym === null) {
      return new SmtBoolClass(this._value !== val);
    }
    const rhs = sym !== null ? sym : SymInt.const(this._variants.indexOf(val));
    return SmtBoolClass._fromSym(this.asSym().ne(rhs));
  }

  is(variant) {
    return this.eq(variant);
  }
}

const SmtEnum = new Proxy(SmtEnumClass, {
  apply(target, _thisArg, args) {
    return new target(...args);
  },
});

class SmtStep {
  constructor(branches = []) {
    this._branches = branches;
  }

  static reject() {
    return new SmtStep([]);
  }

  orElse(other) {
    if (!(other instanceof SmtStep)) {
      throw new TypeError("Step.orElse expects an smt.Step");
    }
    return new SmtStep([...this._branches, ...other._branches]);
  }
}

function smtWhen(cond, nextState) {
  return new SmtStep([{ guard: asSmtBool(cond), nextState, effects: [] }]);
}

function smtWhenWith(cond, nextState, effects) {
  const fx = Array.isArray(effects) ? effects : Array.from(effects);
  return new SmtStep([{ guard: asSmtBool(cond), nextState, effects: fx }]);
}

function smtRun(step) {
  if (!(step instanceof SmtStep)) {
    throw new TypeError("smt.run expects an smt.Step");
  }
  if (smtSymbolicMode) {
    return step;
  }
  for (const branch of step._branches) {
    if (branch.guard.isSymbolic) {
      throw new TypeError(
        "smt.run called with a symbolic guard outside SmtProof.forMachine"
      );
    }
    if (branch.guard.get()) {
      return [branch.nextState, branch.effects];
    }
  }
  return null;
}

function buildSymbolicEvent(trName, template) {
  const params = Object.create(null);

  function freshName(path) {
    const base = path ? `${trName}__${path}` : `${trName}__arg`;
    let name = base;
    let suffix = 1;
    while (Object.prototype.hasOwnProperty.call(params, name)) {
      name = `${base}_${suffix}`;
      suffix += 1;
    }
    return name;
  }

  function convert(val, path) {
    if (val !== null && val !== undefined && val[SMT_CTOR_META]) {
      const meta = val[SMT_CTOR_META];
      const paramName = freshName(path);
      params[paramName] = meta.bounds;
      return meta.makeSym(paramName);
    }
    if (val instanceof SmtValue) {
      const paramName = freshName(path);
      params[paramName] = val._smtBounds();
      return val._smtMakeSym(paramName);
    }
    if (Array.isArray(val)) {
      return val.map((item, idx) => convert(item, path ? `${path}_${idx}` : String(idx)));
    }
    if (val !== null && typeof val === "object") {
      const proto = Object.getPrototypeOf(val);
      if (proto === Object.prototype || proto === null) {
        const out = {};
        for (const k of Object.keys(val)) {
          out[k] = convert(val[k], path ? `${path}_${k}` : k);
        }
        return out;
      }
      if (containsSmtValue(val)) {
        throw new TypeError(
          `SmtProof.forMachine: non-plain event object for ${JSON.stringify(trName)} contains smt.* values; ` +
            "use plain objects or arrays for event templates"
        );
      }
    }
    return val;
  }

  function containsSmtValue(val, seen = new Set()) {
    if (val instanceof SmtValue) return true;
    if (val !== null && val !== undefined && val[SMT_CTOR_META]) return true;
    if (val === null || typeof val !== "object") return false;
    if (seen.has(val)) return false;
    seen.add(val);
    if (Array.isArray(val)) {
      return val.some((item) => containsSmtValue(item, seen));
    }
    if (val instanceof Map) {
      for (const [k, v] of val.entries()) {
        if (containsSmtValue(k, seen) || containsSmtValue(v, seen)) return true;
      }
      return false;
    }
    if (val instanceof Set) {
      for (const item of val.values()) {
        if (containsSmtValue(item, seen)) return true;
      }
      return false;
    }
    for (const k of Object.keys(val)) {
      if (containsSmtValue(val[k], seen)) return true;
    }
    return false;
  }

  const symEvent = convert(template, "");
  return { symEvent, params };
}

class SmtProofBuilder {
  constructor(proof, symState) {
    this._proof = proof;
    this._symState = symState;
  }

  invariant(name, pred) {
    const cond = asSmtBool(pred(this._symState));
    this._proof.invariant(name, cond.asSym());
    return this;
  }

  assume(name, pred) {
    const cond = asSmtBool(pred(this._symState));
    this._proof.assume(name, cond.asSym());
    return this;
  }

  toSmtlib2Base() {
    return this._proof.toSmtlib2Base();
  }

  toSmtlib2Step(transitionIdx) {
    return this._proof.toSmtlib2Step(transitionIdx);
  }

  verify(backend, config) {
    return this._proof.verify(backend, config);
  }

  asProof() {
    return this._proof;
  }

  intoProof() {
    return this._proof;
  }
}

const smt = Object.freeze({
  I64: SmtI64,
  U64: SmtU64,
  I32: SmtI32,
  U32: SmtU32,
  Int: SmtInt,
  Bool: SmtBool,
  Enum: SmtEnum,
  Step: SmtStep,
  when: smtWhen,
  whenWith: smtWhenWith,
  run: smtRun,
  SmtProofBuilder,
  SymInt,
  SymBool,
  SmtProof,
  SmtReport,
  BuiltIn,
  Z3,
  Cvc5,
});

function canonicalPair(a, b) {
  return a <= b ? [a, b] : [b, a];
}

function isPartitionedPair(partitioned, a, b) {
  if (a === b || partitioned.length === 0) {
    return false;
  }
  const [lo, hi] = canonicalPair(a, b);
  for (let i = 0; i < partitioned.length; i++) {
    if (partitioned[i][0] === lo && partitioned[i][1] === hi) {
      return true;
    }
  }
  return false;
}

class Network {
  constructor(options = {}) {
    if (!options || typeof options !== "object") {
      throw new TypeError("Network options must be an object");
    }
    const maxInFlight =
      options.maxInFlight === undefined ? 4 : options.maxInFlight;
    if (
      typeof maxInFlight !== "number" ||
      !Number.isInteger(maxInFlight) ||
      maxInFlight < 0
    ) {
      throw new RangeError("Network.maxInFlight must be a non-negative integer");
    }
    this.maxInFlight = maxInFlight;
    this.drop = Boolean(options.drop);
    this.duplicate = Boolean(options.duplicate);
    this.reorder = Boolean(options.reorder);
    this.crash = Boolean(options.crash);
    this.partition = Boolean(options.partition);
    Object.freeze(this);
  }

  static fifo(maxInFlight = 4, options = {}) {
    return new Network({
      maxInFlight,
      drop: false,
      duplicate: false,
      reorder: false,
      crash: false,
      partition: false,
      ...options,
    });
  }

  static unreliable(maxInFlight = 4, options = {}) {
    return new Network({
      maxInFlight,
      drop: true,
      duplicate: true,
      reorder: true,
      crash: false,
      partition: false,
      ...options,
    });
  }

  withDrop(enabled) {
    return new Network({ ...this, drop: Boolean(enabled) });
  }

  withDuplicate(enabled) {
    return new Network({ ...this, duplicate: Boolean(enabled) });
  }

  withReorder(enabled) {
    return new Network({ ...this, reorder: Boolean(enabled) });
  }

  withCrash(enabled) {
    return new Network({ ...this, crash: Boolean(enabled) });
  }

  withPartition(enabled) {
    return new Network({ ...this, partition: Boolean(enabled) });
  }
}

class System extends Machine {
  constructor(spec) {
    if (!spec || typeof spec !== "object") {
      throw new TypeError("new System(spec) requires a specification object");
    }
    const { machines, route } = spec;
    if (!machines || typeof machines !== "object" || Array.isArray(machines)) {
      throw new TypeError("System: `machines` must be a non-empty object of nodeId -> Machine");
    }
    const sortedIds = Object.keys(machines).sort();
    if (sortedIds.length === 0) {
      throw new RangeError("System: `machines` must contain at least one Machine");
    }
    if (typeof route !== "function") {
      throw new TypeError("System: `route` must be a function (sender, effect) => [dest, event][]");
    }
    const net = spec.network === undefined ? Network.fifo() : spec.network;
    if (!(net instanceof Network)) {
      throw new TypeError("System: `network` must be a Network instance");
    }

    const initNodes = Object.create(null);
    const nodeMachines = new Map();
    for (const nid of sortedIds) {
      const m = machines[nid];
      if (!(m instanceof Machine)) {
        throw new TypeError(`System: machines[${JSON.stringify(nid)}] must be a Machine`);
      }
      nodeMachines.set(nid, m);
      Object.defineProperty(initNodes, nid, {
        value: { state: m._init, alive: true },
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }

    const crashHandlers = new Map();
    if (spec.onCrash !== undefined) {
      if (!spec.onCrash || typeof spec.onCrash !== "object" || Array.isArray(spec.onCrash)) {
        throw new TypeError("System: `onCrash` must be an object of nodeId -> (state) => state");
      }
      for (const nid of Object.keys(spec.onCrash)) {
        if (!nodeMachines.has(nid)) {
          throw new Error(`System: onCrash references unknown node ${JSON.stringify(nid)}`);
        }
        if (typeof spec.onCrash[nid] !== "function") {
          throw new TypeError(`System: onCrash[${JSON.stringify(nid)}] must be a function`);
        }
        crashHandlers.set(nid, spec.onCrash[nid]);
      }
    }

    const extEvents = [];
    if (spec.externalEvents !== undefined) {
      if (!Array.isArray(spec.externalEvents)) {
        throw new TypeError("System: `externalEvents` must be an array of [nodeId, event] tuples");
      }
      for (const item of spec.externalEvents) {
        if (!Array.isArray(item) || item.length !== 2) {
          throw new TypeError("System: each externalEvents entry must be a [nodeId, event] tuple");
        }
        const to = String(item[0]);
        if (!nodeMachines.has(to)) {
          throw new Error(`System: externalEvents references unknown node ${JSON.stringify(to)}`);
        }
        extEvents.push([to, item[1]]);
      }
    }

    function cloneNodesWith(nodes, nid, value) {
      const copy = Object.create(null);
      for (let i = 0; i < sortedIds.length; i++) {
        const id = sortedIds[i];
        Object.defineProperty(copy, id, {
          value: id === nid ? value : nodes[id],
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return copy;
    }

    function cloneNodes(nodes) {
      const copy = Object.create(null);
      for (let i = 0; i < sortedIds.length; i++) {
        const id = sortedIds[i];
        Object.defineProperty(copy, id, {
          value: nodes[id],
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return copy;
    }

    const {
      maxInFlight,
      drop: allowDrop,
      duplicate: allowDup,
      reorder: allowReorder,
      crash: allowCrash,
      partition: allowPartition,
    } = net;

    function collectRouted(sender, effects) {
      const out = [];
      for (let i = 0; i < effects.length; i++) {
        const routed = route(sender, effects[i]);
        if (!routed) continue;
        for (const pair of routed) {
          const dest = pair[0];
          if (!nodeMachines.has(dest)) {
            throw new Error(
              `System: route returned unknown destination node ${JSON.stringify(dest)}`
            );
          }
          out.push({ from: sender, to: dest, event: pair[1] });
        }
      }
      return out;
    }

    function sysTransition(state, event) {
      if (!event || typeof event !== "object") {
        return null;
      }
      const { nodes, network: inFlight, partitioned } = state;

      switch (event.type) {
        case "inject": {
          const { to, event: ev } = event;
          if (!nodeMachines.has(to)) return null;
          const node = nodes[to];
          if (!node || !node.alive) return null;
          const m = nodeMachines.get(to);
          const res = m._transition(node.state, ev, m._ctx);
          if (res === null || res === undefined) return null;
          const [nextNodeState, effects] = res;
          const effectsArr =
            effects === undefined || effects === null ? [] : Array.from(effects);
          const routed = collectRouted(to, effectsArr);
          if (inFlight.length + routed.length > maxInFlight) {
            return null;
          }
          const nextNodes = cloneNodesWith(nodes, to, { state: nextNodeState, alive: true });
          const nextNet = inFlight.concat(routed);
          return [
            { nodes: nextNodes, network: nextNet, partitioned: partitioned.slice() },
            effectsArr.map((eff) => [to, eff]),
          ];
        }

        case "deliver": {
          const idx = event.index;
          if (!Number.isInteger(idx) || idx < 0 || idx >= inFlight.length) return null;
          const env = inFlight[idx];
          if (!allowReorder) {
            for (let i = 0; i < idx; i++) {
              if (inFlight[i].from === env.from && inFlight[i].to === env.to) {
                return null;
              }
            }
          }
          if (isPartitionedPair(partitioned, env.from, env.to)) return null;
          if (!nodeMachines.has(env.to)) return null;
          const node = nodes[env.to];
          if (!node || !node.alive) return null;
          const m = nodeMachines.get(env.to);
          const res = m._transition(node.state, env.event, m._ctx);
          if (res === null || res === undefined) {
            const nextNet = inFlight.slice();
            nextNet.splice(idx, 1);
            return [{ nodes: cloneNodes(nodes), network: nextNet, partitioned: partitioned.slice() }, []];
          }
          const [nextNodeState, effects] = res;
          const effectsArr =
            effects === undefined || effects === null ? [] : Array.from(effects);
          const routed = collectRouted(env.to, effectsArr);
          if (inFlight.length - 1 + routed.length > maxInFlight) {
            return null;
          }
          const nextNet = inFlight.slice();
          nextNet.splice(idx, 1);
          nextNet.push(...routed);
          const nextNodes = cloneNodesWith(nodes, env.to, {
            state: nextNodeState,
            alive: true,
          });
          return [
            { nodes: nextNodes, network: nextNet, partitioned: partitioned.slice() },
            effectsArr.map((eff) => [env.to, eff]),
          ];
        }

        case "drop": {
          const idx = event.index;
          if (!allowDrop || !Number.isInteger(idx) || idx < 0 || idx >= inFlight.length) {
            return null;
          }
          const nextNet = inFlight.slice();
          nextNet.splice(idx, 1);
          return [{ nodes: cloneNodes(nodes), network: nextNet, partitioned: partitioned.slice() }, []];
        }

        case "duplicate": {
          const idx = event.index;
          if (
            !allowDup ||
            !Number.isInteger(idx) ||
            idx < 0 ||
            idx >= inFlight.length ||
            inFlight.length >= maxInFlight
          ) {
            return null;
          }
          const nextNet = inFlight.slice();
          nextNet.splice(idx + 1, 0, { ...inFlight[idx] });
          return [{ nodes: cloneNodes(nodes), network: nextNet, partitioned: partitioned.slice() }, []];
        }

        case "crash": {
          const nid = event.node;
          if (!allowCrash || !nodeMachines.has(nid)) return null;
          const node = nodes[nid];
          if (!node || !node.alive) return null;
          const handler = crashHandlers.get(nid);
          const crashedState = handler ? handler(node.state) : node.state;
          const nextNodes = cloneNodesWith(nodes, nid, { state: crashedState, alive: false });
          return [
            { nodes: nextNodes, network: inFlight.slice(), partitioned: partitioned.slice() },
            [],
          ];
        }

        case "restart": {
          const nid = event.node;
          if (!allowCrash || !nodeMachines.has(nid)) return null;
          const node = nodes[nid];
          if (!node || node.alive) return null;
          const nextNodes = cloneNodesWith(nodes, nid, { state: node.state, alive: true });
          return [
            { nodes: nextNodes, network: inFlight.slice(), partitioned: partitioned.slice() },
            [],
          ];
        }

        case "partition": {
          const { a, b } = event;
          if (!allowPartition || a === b || !nodeMachines.has(a) || !nodeMachines.has(b)) {
            return null;
          }
          if (isPartitionedPair(partitioned, a, b)) return null;
          const pair = canonicalPair(a, b);
          const nextPart = partitioned.concat([pair]).sort((p1, p2) =>
            p1[0] !== p2[0] ? (p1[0] < p2[0] ? -1 : 1) : p1[1] < p2[1] ? -1 : p1[1] > p2[1] ? 1 : 0
          );
          return [
            { nodes: cloneNodes(nodes), network: inFlight.slice(), partitioned: nextPart },
            [],
          ];
        }

        case "heal": {
          const { a, b } = event;
          if (!allowPartition || a === b) return null;
          if (!isPartitionedPair(partitioned, a, b)) return null;
          const [lo, hi] = canonicalPair(a, b);
          const nextPart = partitioned.filter((p) => !(p[0] === lo && p[1] === hi));
          return [
            { nodes: cloneNodes(nodes), network: inFlight.slice(), partitioned: nextPart },
            [],
          ];
        }

        default:
          return null;
      }
    }

    function sysEvents(state) {
      const evts = [];
      const { nodes, network: inFlight, partitioned } = state;

      for (let i = 0; i < extEvents.length; i++) {
        const [to, ev] = extEvents[i];
        const node = nodeMachines.has(to) ? nodes[to] : undefined;
        if (node && node.alive) {
          evts.push({ type: "inject", to, event: ev });
        }
      }

      if (allowReorder) {
        for (let idx = 0; idx < inFlight.length; idx++) {
          const env = inFlight[idx];
          const node = nodeMachines.has(env.to) ? nodes[env.to] : undefined;
          if (node && node.alive && !isPartitionedPair(partitioned, env.from, env.to)) {
            evts.push({ type: "deliver", index: idx });
          }
        }
      } else {
        const seenLinks = new Set();
        for (let idx = 0; idx < inFlight.length; idx++) {
          const env = inFlight[idx];
          const linkKey = JSON.stringify([env.from, env.to]);
          if (seenLinks.has(linkKey)) continue;
          seenLinks.add(linkKey);
          const node = nodeMachines.has(env.to) ? nodes[env.to] : undefined;
          if (node && node.alive && !isPartitionedPair(partitioned, env.from, env.to)) {
            evts.push({ type: "deliver", index: idx });
          }
        }
      }

      if (allowDrop) {
        for (let idx = 0; idx < inFlight.length; idx++) {
          evts.push({ type: "drop", index: idx });
        }
      }

      if (allowDup && inFlight.length < maxInFlight) {
        for (let idx = 0; idx < inFlight.length; idx++) {
          evts.push({ type: "duplicate", index: idx });
        }
      }

      if (allowCrash) {
        for (let i = 0; i < sortedIds.length; i++) {
          const nid = sortedIds[i];
          if (nodes[nid].alive) {
            evts.push({ type: "crash", node: nid });
          } else {
            evts.push({ type: "restart", node: nid });
          }
        }
      }

      if (allowPartition) {
        for (let i = 0; i < sortedIds.length; i++) {
          for (let j = i + 1; j < sortedIds.length; j++) {
            const a = sortedIds[i];
            const b = sortedIds[j];
            if (isPartitionedPair(partitioned, a, b)) {
              evts.push({ type: "heal", a, b });
            } else {
              evts.push({ type: "partition", a, b });
            }
          }
        }
      }

      return evts;
    }

    function sysIsTerminal(state) {
      if (state.network.length > 0) return false;
      for (let i = 0; i < sortedIds.length; i++) {
        const nid = sortedIds[i];
        const node = state.nodes[nid];
        if (!node.alive) return false;
        const termFn = nodeMachines.get(nid)._terminal;
        if (!termFn || !termFn(node.state)) {
          return false;
        }
      }
      return true;
    }

    function sysPhase(state) {
      if (sysIsTerminal(state)) return "terminal";
      let anyCrashed = false;
      for (let i = 0; i < sortedIds.length; i++) {
        if (!state.nodes[sortedIds[i]].alive) {
          anyCrashed = true;
          break;
        }
      }
      const anyPart = state.partitioned.length > 0;
      if (anyCrashed && anyPart) return "degraded";
      if (anyCrashed) return "crashed";
      if (anyPart) return "partitioned";
      return "running";
    }

    const hasChildStateKey = sortedIds.some(
      (nid) => nodeMachines.get(nid)._stateKey !== undefined
    );
    const sysStateKey = hasChildStateKey
      ? (state) => {
          const keyedNodes = Object.create(null);
          for (let i = 0; i < sortedIds.length; i++) {
            const nid = sortedIds[i];
            const node = state.nodes[nid];
            const keyFn = nodeMachines.get(nid)._stateKey;
            Object.defineProperty(keyedNodes, nid, {
              value: {
                state: keyFn ? keyFn(node.state) : node.state,
                alive: node.alive,
              },
              enumerable: true,
              writable: true,
              configurable: true,
            });
          }
          return {
            nodes: keyedNodes,
            network: state.network,
            partitioned: state.partitioned,
          };
        }
      : undefined;

    super({
      init: {
        nodes: initNodes,
        network: [],
        partitioned: [],
      },
      transition: sysTransition,
      events: sysEvents,
      phase: sysPhase,
      terminal: sysIsTerminal,
      stateKey: sysStateKey,
    });
  }

  static create(spec) {
    return new System(spec);
  }
}

module.exports = {
  Machine,
  Actor,
  Network,
  System,
  checkLockOrder,
  SymInt,
  SymBool,
  SmtProof,
  SmtProofBuilder,
  SmtReport,
  SmtBackend,
  BuiltIn,
  Z3,
  Cvc5,
  smt,
};

Object.defineProperty(module.exports, Symbol.for("spectre.internal.native"), {
  value: Object.freeze({
    isMusl,
    getNativeCandidates,
    resolveNativeCandidate,
  }),
  enumerable: false,
});
