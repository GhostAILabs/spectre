"use strict";

/**
 * Layer 1 network fault presets composed strictly on top of `core/system.js`'s `Network`.
 */
function createNetworkPresets({ Network }) {
  const network = Object.freeze({
    clean() {
      return new Network();
    },
    flaky() {
      return new Network().drop(0.05).duplicate(0.02).reorder(true);
    },
    chaos() {
      return new Network()
        .drop(0.05)
        .duplicate(0.02)
        .reorder(true)
        .crash(0.01)
        .partition(0.02);
    },
  });

  return Object.freeze({ network });
}

module.exports = { createNetworkPresets };
