"use strict";

// Dual-mode SMT types (`smt.*`) and `SmtProof.forMachine` inductive proof builder.

function createSmtModule({ getNative, Machine }) {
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

class _NativeSmtProof {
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

}

class SmtProof {
  constructor() {
    throw new TypeError("SmtProof cannot be constructed directly; use SmtProof.forMachine(...)");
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

    const proof = new _NativeSmtProof();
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

    const checkProp = (prop) => {
      if (typeof prop === "string" && !Object.prototype.hasOwnProperty.call(smtFields, prop)) {
        const label = opaqueKeys.has(prop) ? "Non-SMT field" : "Undeclared field";
        throw new TypeError(
          `${label} ${JSON.stringify(prop)} cannot be accessed during symbolic SMT extraction; ` +
            "use an smt.* type (smt.I64, smt.U64, smt.I32, smt.U32, smt.Int, smt.Bool, smt.Enum) declared on machine.init"
        );
      }
    };
    const readonlyTrap = () => {
      throw new TypeError(
        "SmtProof.forMachine: symbolic state is read-only; return a new state object instead of mutating it in place"
      );
    };
    const symState = new Proxy(smtFields, {
      get(target, prop, receiver) { checkProp(prop); return Reflect.get(target, prop, receiver); },
      has(target, prop) { checkProp(prop); return Reflect.has(target, prop); },
      set: readonlyTrap,
      deleteProperty: readonlyTrap,
      ownKeys(target) { return Reflect.ownKeys(target); },
      getOwnPropertyDescriptor(target, prop) { checkProp(prop); return Reflect.getOwnPropertyDescriptor(target, prop); },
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

        const liveBranches = [];
        for (const b of res._branches) {
          if (!b.guard.isSymbolic) {
            if (b.guard.get()) {
              liveBranches.push(b);
              break;
            }
            continue;
          }
          liveBranches.push(b);
        }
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

// Dual-Mode SMT Machine Types (`smt.I64`, `smt.U64`, `smt.Bool`, `smt.Enum`, ...)
const I32_MIN = -(1n << 31n), I32_MAX = (1n << 31n) - 1n, U32_MAX = (1n << 32n) - 1n;
const I64_MIN = -(1n << 63n), I64_MAX = (1n << 63n) - 1n, U64_MAX = (1n << 64n) - 1n;
const SMT_CTOR_META = Symbol("spectre.smtCtorMeta");
let smtSymbolicMode = false;

const callableCtor = (cls) => new Proxy(cls, { apply: (target, _thisArg, args) => new target(...args) });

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

class SmtValue {}

function asSmtBool(val) {
  if (val instanceof SmtBoolClass) return val;
  if (typeof val === "boolean") return new SmtBoolClass(val);
  if (val instanceof SymBool) return SmtBoolClass._fromSym(val);
  throw new TypeError(`expected smt.Bool or boolean, got ${typeof val}`);
}

class SmtBoolClass extends SmtValue {
  constructor(value) {
    super();
    if (typeof value !== "boolean") throw new TypeError(`smt.Bool expects boolean, got ${typeof value}`);
    this._typeName = "Bool";
    this._value = value;
    this._sym = null;
    this._symVar = null;
  }

  static _make(sym, symVar = null) {
    const obj = Object.create(SmtBoolClass.prototype);
    obj._typeName = "Bool";
    obj._value = null;
    obj._sym = sym;
    obj._symVar = symVar;
    return obj;
  }

  static _fromSym(expr) { return SmtBoolClass._make(expr); }
  static _fromSymVar(name) { return SmtBoolClass._make(SymBool.var(name), name); }

  get isSymbolic() { return this._sym !== null; }
  get() {
    if (this._value === null) throw new TypeError("cannot call .get() on a symbolic smt.Bool");
    return this._value;
  }
  asSym() { return this._sym !== null ? this._sym : SymBool.const(this._value); }
  _smtBounds() { return [0n, 1n]; }
  _smtConcrete() { return this.get() ? 1n : 0n; }
  _smtExpr() {
    if (this._value !== null) return SymInt.const(this._value ? 1n : 0n);
    return this._symVar !== null ? SymInt.var(this._symVar) : SymInt.ite(this._sym, 1n, 0n);
  }
  _smtMakeSym(name) { return SmtBoolClass._fromSymVar(name); }

  _binop(other, cOp, sOp) {
    const rhs = asSmtBool(other);
    if (this._value !== null && rhs._value !== null) return new SmtBoolClass(cOp(this._value, rhs._value));
    return SmtBoolClass._fromSym(sOp(this.asSym(), rhs.asSym()));
  }

  and(other) { return this._binop(other, (a, b) => a && b, (a, b) => a.and(b)); }
  or(other) { return this._binop(other, (a, b) => a || b, (a, b) => a.or(b)); }
  not() { return this._value !== null ? new SmtBoolClass(!this._value) : SmtBoolClass._fromSym(this.asSym().not()); }
  implies(other) { return this._binop(other, (a, b) => !a || b, (a, b) => a.implies(b)); }
  eq(other) { return this._binop(other, (a, b) => a === b, (a, b) => a.implies(b).and(b.implies(a))); }
  ne(other) { return this.eq(other).not(); }
}

SmtBoolClass[SMT_CTOR_META] = { bounds: [0n, 1n], makeSym: (name) => SmtBoolClass._fromSymVar(name) };

class SmtIntField extends SmtValue {
  constructor(value, typeName, bounds) {
    super();
    const v = toBigIntStrict(value, `smt.${typeName}`);
    if (bounds !== null && (v < bounds[0] || v > bounds[1])) {
      throw new RangeError(`smt.${typeName} value ${v} outside bounds [${bounds[0]}, ${bounds[1]}]`);
    }
    this._typeName = typeName;
    this._bounds = bounds;
    this._value = v;
    this._sym = null;
    this._deferredError = null;
  }

  static _make(cls, value, sym = null, err = null) {
    const obj = Object.create(cls.prototype);
    obj._typeName = cls._TYPE_NAME;
    obj._bounds = cls._BOUNDS;
    obj._value = value;
    obj._sym = sym;
    obj._deferredError = err;
    return obj;
  }

  get isSymbolic() { return this._sym !== null; }

  get() {
    if (this._value === null) throw new TypeError(`cannot call .get() on a symbolic smt.${this._typeName}`);
    if (this._deferredError !== null) throw this._deferredError;
    if (this._bounds !== null && (this._value < this._bounds[0] || this._value > this._bounds[1])) {
      throw new RangeError(
        `arithmetic overflow/underflow in smt.${this._typeName}: ` +
          `value ${this._value} outside [${this._bounds[0]}, ${this._bounds[1]}]`
      );
    }
    return this._value;
  }

  asSym() {
    if (this._deferredError !== null) throw this._deferredError;
    return this._sym !== null ? this._sym : SymInt.const(this._value);
  }

  _firstDeferredError(other) {
    if (this._deferredError !== null) return this._deferredError;
    return other instanceof SmtIntField ? other._deferredError : null;
  }

  _smtBounds() { return this._bounds; }
  _smtConcrete() { return this.get(); }
  _smtExpr() { return this.asSym(); }
  _smtMakeSym(name) { return SmtIntField._make(this.constructor, null, SymInt.var(name)); }

  _coerce(other) {
    if (other instanceof SmtIntField) return { val: other._value, sym: other._sym };
    if (other instanceof SymInt) return { val: null, sym: other };
    if (typeof other === "bigint" || (typeof other === "number" && Number.isInteger(other))) {
      return { val: toBigIntStrict(other, `smt.${this._typeName}`), sym: null };
    }
    throw new TypeError(`unsupported operand type for smt.${this._typeName}: ${typeof other}`);
  }

  _binop(other, cOp, sOp, divErr = null) {
    const err = this._firstDeferredError(other);
    if (err !== null) return SmtIntField._make(this.constructor, 0n, null, err);
    const { val, sym } = this._coerce(other);
    if (this._value !== null && val !== null) {
      if (divErr !== null && val === 0n) {
        return SmtIntField._make(this.constructor, 0n, null, new RangeError(divErr));
      }
      return SmtIntField._make(this.constructor, cOp(this._value, val));
    }
    return SmtIntField._make(this.constructor, null, sOp(this.asSym(), sym !== null ? sym : SymInt.const(val)));
  }

  _cmp(other, cOp, sOp) {
    const err = this._firstDeferredError(other);
    if (err !== null) throw err;
    const { val, sym } = this._coerce(other);
    if (this._value !== null && val !== null) return new SmtBoolClass(cOp(this._value, val));
    return SmtBoolClass._fromSym(sOp(this.asSym(), sym !== null ? sym : SymInt.const(val)));
  }

  add(other) { return this._binop(other, (a, b) => a + b, (a, b) => a.add(b)); }
  sub(other) { return this._binop(other, (a, b) => a - b, (a, b) => a.sub(b)); }
  mul(other) { return this._binop(other, (a, b) => a * b, (a, b) => a.mul(b)); }
  div(other) {
    return this._binop(
      other,
      (a, b) => { let q = a / b; if (a % b < 0n) q += b > 0n ? -1n : 1n; return q; },
      (a, b) => a.div(b),
      "division by zero"
    );
  }
  mod(other) {
    return this._binop(
      other,
      (a, b) => { let r = a % b; if (r < 0n) r += b > 0n ? b : -b; return r; },
      (a, b) => a.mod(b),
      "modulo by zero"
    );
  }
  neg() {
    if (this._deferredError !== null) return SmtIntField._make(this.constructor, 0n, null, this._deferredError);
    return this._value !== null
      ? SmtIntField._make(this.constructor, -this._value)
      : SmtIntField._make(this.constructor, null, this.asSym().neg());
  }

  eq(other) { return this._cmp(other, (a, b) => a === b, (a, b) => a.eq(b)); }
  ne(other) { return this._cmp(other, (a, b) => a !== b, (a, b) => a.ne(b)); }
  lt(other) { return this._cmp(other, (a, b) => a < b, (a, b) => a.lt(b)); }
  le(other) { return this._cmp(other, (a, b) => a <= b, (a, b) => a.le(b)); }
  gt(other) { return this._cmp(other, (a, b) => a > b, (a, b) => a.gt(b)); }
  ge(other) { return this._cmp(other, (a, b) => a >= b, (a, b) => a.ge(b)); }
}

function makeIntSubclass(typeName, bounds) {
  class Sub extends SmtIntField {
    constructor(value) { super(value, typeName, bounds); }
    static ite(cond, thenVal, elseVal) {
      const c = asSmtBool(cond);
      if (!c.isSymbolic) {
        const chosen = c.get() ? thenVal : elseVal;
        if (chosen instanceof Sub) return chosen;
        if (chosen instanceof SmtIntField) {
          return chosen.isSymbolic
            ? SmtIntField._make(Sub, null, chosen.asSym())
            : new Sub(chosen.get());
        }
        return new Sub(chosen);
      }
      const toSym = (v) => v instanceof SmtIntField ? v.asSym() : SymInt.const(toBigIntStrict(v, `smt.${typeName}.ite`));
      return SmtIntField._make(Sub, null, SymInt.ite(c.asSym(), toSym(thenVal), toSym(elseVal)));
    }
  }
  Sub._TYPE_NAME = typeName;
  Sub._BOUNDS = bounds;
  Sub[SMT_CTOR_META] = { bounds, makeSym: (name) => SmtIntField._make(Sub, null, SymInt.var(name)) };
  return callableCtor(Sub);
}

const SmtI64 = makeIntSubclass("I64", [I64_MIN, I64_MAX]);
const SmtU64 = makeIntSubclass("U64", [0n, U64_MAX]);
const SmtI32 = makeIntSubclass("I32", [I32_MIN, I32_MAX]);
const SmtU32 = makeIntSubclass("U32", [0n, U32_MAX]);
const SmtInt = makeIntSubclass("Int", null);
const SmtBool = callableCtor(SmtBoolClass);

class SmtEnumClass extends SmtValue {
  constructor(value, variants) {
    super();
    if (!Array.isArray(variants) || variants.length === 0) {
      throw new TypeError("smt.Enum(value, variants): variants must be a non-empty array");
    }
    const resolved = Object.freeze([...variants]);
    if (new Set(resolved).size !== resolved.length) {
      throw new RangeError(
        `smt.Enum(value, variants): duplicate variants are not allowed in ${JSON.stringify(resolved)}`
      );
    }
    if (!resolved.includes(value)) {
      throw new RangeError(`smt.Enum value ${JSON.stringify(value)} not in variants ${JSON.stringify(resolved)}`);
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

  get isSymbolic() { return this._sym !== null; }
  get variants() { return this._variants; }
  get() {
    if (this._sym !== null) throw new TypeError("cannot call .get() on a symbolic smt.Enum");
    return this._value;
  }
  asSym() { return this._sym !== null ? this._sym : SymInt.const(this._variants.indexOf(this._value)); }
  _smtBounds() { return [0n, BigInt(this._variants.length - 1)]; }
  _smtConcrete() { return BigInt(this._variants.indexOf(this.get())); }
  _smtExpr() { return this.asSym(); }
  _smtMakeSym(name) { return SmtEnumClass._fromSym(SymInt.var(name), this._variants); }

  _coerceOther(other) {
    if (other instanceof SmtEnumClass) {
      if (other._variants.length !== this._variants.length || other._variants.some((v, i) => v !== this._variants[i])) {
        throw new TypeError("cannot compare smt.Enum values with different variant sets");
      }
      return { val: other._value, sym: other._sym };
    }
    if (this._variants.includes(other)) return { val: other, sym: null };
    throw new RangeError(`${JSON.stringify(other)} is not a valid variant of ${JSON.stringify(this._variants)}`);
  }

  _cmp(other, cOp, sOp) {
    const { val, sym } = this._coerceOther(other);
    if (this._sym === null && sym === null) return new SmtBoolClass(cOp(this._value, val));
    return SmtBoolClass._fromSym(sOp(this.asSym(), sym !== null ? sym : SymInt.const(this._variants.indexOf(val))));
  }

  eq(other) { return this._cmp(other, (a, b) => a === b, (a, b) => a.eq(b)); }
  ne(other) { return this._cmp(other, (a, b) => a !== b, (a, b) => a.ne(b)); }
  is(variant) { return this.eq(variant); }
}

const SmtEnum = callableCtor(SmtEnumClass);

class SmtStep {
  constructor(branches = []) { this._branches = branches; }
  static reject() { return new SmtStep([]); }
  orElse(other) {
    if (!(other instanceof SmtStep)) throw new TypeError("Step.orElse expects an smt.Step");
    return new SmtStep([...this._branches, ...other._branches]);
  }
}

const smtWhen = (cond, nextState) => new SmtStep([{ guard: asSmtBool(cond), nextState, effects: [] }]);
const smtWhenWith = (cond, nextState, effects) =>
  new SmtStep([{ guard: asSmtBool(cond), nextState, effects: Array.isArray(effects) ? effects : Array.from(effects) }]);

function smtRun(step) {
  if (!(step instanceof SmtStep)) throw new TypeError("smt.run expects an smt.Step");
  if (smtSymbolicMode) return step;
  for (const branch of step._branches) {
    if (branch.guard.isSymbolic) {
      throw new TypeError("smt.run called with a symbolic guard outside SmtProof.forMachine");
    }
    if (branch.guard.get()) return [branch.nextState, branch.effects];
  }
  return null;
}

function buildSymbolicEvent(trName, template) {
  const params = Object.create(null);

  function freshName(path) {
    const base = path ? `${trName}__${path}` : `${trName}__arg`;
    let name = base, suffix = 1;
    while (Object.prototype.hasOwnProperty.call(params, name)) {
      name = `${base}_${suffix++}`;
    }
    return name;
  }

  function convert(val, path) {
    if (val !== null && val !== undefined && val[SMT_CTOR_META]) {
      const meta = val[SMT_CTOR_META], paramName = freshName(path);
      params[paramName] = meta.bounds;
      return meta.makeSym(paramName);
    }
    if (val instanceof SmtValue) {
      const paramName = freshName(path);
      params[paramName] = val._smtBounds();
      return val._smtMakeSym(paramName);
    }
    if (Array.isArray(val)) return val.map((item, idx) => convert(item, path ? `${path}_${idx}` : String(idx)));
    if (val !== null && typeof val === "object") {
      const proto = Object.getPrototypeOf(val);
      if (proto === Object.prototype || proto === null) {
        const out = {};
        for (const k of Object.keys(val)) out[k] = convert(val[k], path ? `${path}_${k}` : k);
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
    if (val instanceof SmtValue || (val !== null && val !== undefined && val[SMT_CTOR_META])) return true;
    if (val === null || typeof val !== "object" || seen.has(val)) return false;
    seen.add(val);
    if (Array.isArray(val)) return val.some((item) => containsSmtValue(item, seen));
    if (val instanceof Map) {
      for (const [k, v] of val.entries()) if (containsSmtValue(k, seen) || containsSmtValue(v, seen)) return true;
      return false;
    }
    if (val instanceof Set) {
      for (const item of val.values()) if (containsSmtValue(item, seen)) return true;
      return false;
    }
    return Object.keys(val).some((k) => containsSmtValue(val[k], seen));
  }

  return { symEvent: convert(template, ""), params };
}

class SmtProofBuilder {
  constructor(proof, symState) {
    this._proof = proof;
    this._symState = symState;
  }
  invariant(name, pred) { this._proof.invariant(name, asSmtBool(pred(this._symState)).asSym()); return this; }
  assume(name, pred) { this._proof.assume(name, asSmtBool(pred(this._symState)).asSym()); return this; }
  toSmtlib2Base() { return this._proof.toSmtlib2Base(); }
  toSmtlib2Step(transitionIdx) { return this._proof.toSmtlib2Step(transitionIdx); }
  verify(backend, config) { return this._proof.verify(backend, config); }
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
  SmtProof,
  SmtReport,
  BuiltIn,
  Z3,
  Cvc5,
});


  return {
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
  };
}

module.exports = { createSmtModule };
