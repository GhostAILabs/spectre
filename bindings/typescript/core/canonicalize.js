"use strict";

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
    // Sparse holes (`[ , ]`) are distinct from explicit `[undefined]`.
    const item = (i) => (i in value ? canonicalize(value[i]) : "#hole");
    if (len === 1) return `[${item(0)}]`;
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
      return `[${item(0)},${item(1)}]`;
    }
    let out = "[";
    for (let i = 0; i < len; i++) {
      if (i > 0) out += ",";
      out += item(i);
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
    if (SmtValue && value instanceof SmtValue) {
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

let SmtValue = null;
let SmtEnumClass = null;
let SmtBoolClass = null;
let SmtIntField = null;

function registerSmtTypes(types) {
  SmtValue = types.SmtValue;
  SmtEnumClass = types.SmtEnumClass;
  SmtBoolClass = types.SmtBoolClass;
  SmtIntField = types.SmtIntField;
}

module.exports = {
  canonicalize,
  registerSmtTypes,
};
