"use strict";

const {
  isMusl,
  getNativeCandidates,
  resolveNativeCandidate,
  getNative,
} = require("./native.js");
const { canonicalize, registerSmtTypes } = require("./canonicalize.js");
const {
  internStringMap,
  normalizeRules,
  evalRuleJs,
  resolvePhaseFn,
  resolveTransition,
  buildMachineBridge,
} = require("./bridge.js");
const {
  buildLintReportView,
  hydrateReport,
  validateMaxStates,
  validateMaxDepth,
  normalizeFuzzOption,
  formatRunnerViolation,
} = require("./report.js");
const { Actor } = require("./actor.js");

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
    this._fuzzNetwork = undefined;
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

    const fuzzNetwork = this._fuzzNetwork
      ? {
          dropRate: this._fuzzNetwork.dropRate,
          duplicateRate: this._fuzzNetwork.duplicateRate,
          reorder: this._fuzzNetwork.reorderEnabled,
          crashRate: this._fuzzNetwork.crashRate,
          partitionRate: this._fuzzNetwork.partitionRate,
          maxInFlight: this._fuzzNetwork.inFlightLimit,
          maxFaults: this._fuzzNetwork.faultLimit,
        }
      : undefined;

    const classifyEvent = this._fuzzNetwork
      ? (evId) => {
          const ev = bridge.events.get(evId);
          if (ev && typeof ev === "object") {
            switch (ev.type) {
              case "drop":
                return 1;
              case "duplicate":
                return 2;
              case "crash":
                return 3;
              case "partition":
                return 4;
              default:
                return 0;
            }
          }
          return 0;
        }
      : undefined;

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
      fuzzNetwork,
      classifyEvent,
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
    const a = this.actor({ checkRules: true });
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

module.exports = {
  Machine,
  Actor,
  getNative,
  canonicalize,
  registerSmtTypes,
  buildMachineBridge,
  validateMaxStates,
  internStringMap,
  isMusl,
  getNativeCandidates,
  resolveNativeCandidate,
};
