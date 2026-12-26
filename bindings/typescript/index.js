"use strict";

// Thin public façade re-exporting Layer 0 (`core/`) and Layer 1 (`util/`) modules
// with 100% backwards-compatible public exports.

const {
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
} = require("./core/machine.js");

const { createSmtModule } = require("./core/smt.js");
const {
  SmtValue,
  SmtEnumClass,
  SmtBoolClass,
  SmtIntField,
  SmtProof,
  SmtProofBuilder,
  SmtReport,
  SmtBackend,
  BuiltIn,
  Z3,
  Cvc5,
  smt,
} = createSmtModule({ getNative, Machine });
registerSmtTypes({ SmtValue, SmtEnumClass, SmtBoolClass, SmtIntField });

const { createSystemModule } = require("./core/system.js");
const { Network, System } = createSystemModule({ Machine, canonicalize });

const { eventSpace } = require("./core/event_space.js");

const { createNetworkPresets } = require("./util/network.js");
const util = createNetworkPresets({ Network });

const { createCheckLockOrder } = require("./util/concurrency.js");
const checkLockOrder = createCheckLockOrder({
  getNative,
  buildMachineBridge,
  validateMaxStates,
  internStringMap,
});

module.exports = {
  Machine,
  Actor,
  Network,
  System,
  eventSpace,
  util,
  checkLockOrder,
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
  configurable: false,
  writable: false,
});
