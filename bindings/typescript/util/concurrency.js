"use strict";

/**
 * Layer 1 lock-order cycle checking composed on top of `core/machine.js`.
 */
function createCheckLockOrder({
  getNative,
  buildMachineBridge,
  validateMaxStates,
  internStringMap,
}) {
  return function checkLockOrder(opts) {
    validateMaxStates(opts && opts.maxStates, false);
    const bridge = buildMachineBridge(opts, "checkLockOrder");
    const resources = new Map();

    const heldFn = (stateKey, eventKey) => {
      const list = opts.held(
        bridge.states.get(stateKey),
        bridge.events.get(eventKey)
      );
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
        edges: (raw.edges || []).map(([h, r]) => [
          resources.get(h),
          resources.get(r),
        ]),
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
  };
}

module.exports = { createCheckLockOrder };
