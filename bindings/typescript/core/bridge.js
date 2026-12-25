"use strict";

const { canonicalize } = require("./canonicalize.js");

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

module.exports = {
  internStringMap,
  normalizeRules,
  evalRuleJs,
  resolvePhaseFn,
  resolveTransition,
  buildMachineBridge,
};
