"use strict";

const { canonicalize } = require("./canonicalize.js");
const { evalRuleJs, resolvePhaseFn, resolveTransition } = require("./bridge.js");
const { formatRunnerViolation } = require("./report.js");

const PREVIEW_RUNNER_ID = Symbol("spectre.previewRunnerId");
let nextRunnerId = 1;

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
    this._checkRules = options.checkRules === true;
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

module.exports = {
  Actor,
};
