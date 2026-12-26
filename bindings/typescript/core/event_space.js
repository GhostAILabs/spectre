"use strict";

function isPlainObject(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function setOwnDataProperty(obj, key, value) {
  Object.defineProperty(obj, key, {
    value,
    enumerable: true,
    configurable: true,
    writable: true,
  });
}

function checkedOwnKeys(obj, context) {
  const enumKeys = Object.keys(obj);
  const allKeys = Reflect.ownKeys(obj);
  if (allKeys.length !== enumKeys.length) {
    throw new Error(
      `eventSpace: ${context} must not contain symbol or non-enumerable keys`
    );
  }
  return enumKeys;
}

/**
 * Expand a tagged-union domain specification into a deterministic Cartesian
 * product array of concrete event objects.
 *
 * Example:
 * ```js
 * eventSpace({
 *   Submit: { qty: [1, 2, 3], express: [true, false] },
 *   Cancel: {},
 * })
 * ```
 *
 * Fails loudly if the spec is empty, contains symbol/non-enumerable keys, or
 * if any domain is not a dense non-empty Array.
 */
function eventSpace(spec, options) {
  if (!isPlainObject(spec)) {
    throw new Error("eventSpace: spec must be a plain object mapping variant names to field domains");
  }

  const variantNames = checkedOwnKeys(spec, "spec");
  if (variantNames.length === 0) {
    throw new Error("eventSpace: spec must define at least one event variant (cannot be empty)");
  }

  let tag = "type";
  if (options !== undefined) {
    if (!isPlainObject(options)) {
      throw new Error("eventSpace: options must be a plain object");
    }
    checkedOwnKeys(options, "options");
    if (options.tag !== undefined) {
      if (typeof options.tag !== "string" || options.tag.length === 0) {
        throw new Error("eventSpace: options.tag must be a non-empty string");
      }
      tag = options.tag;
    }
  }

  const out = [];
  for (const variantName of variantNames) {
    const fields = spec[variantName];
    if (!isPlainObject(fields)) {
      throw new Error(
        `eventSpace: variant "${variantName}" must map to a plain object of field domains`
      );
    }

    const fieldNames = checkedOwnKeys(fields, `variant "${variantName}"`);
    if (fieldNames.includes(tag)) {
      throw new Error(
        `eventSpace: variant "${variantName}" field "${tag}" conflicts with tag key "${tag}"`
      );
    }

    const domains = [];
    for (const fieldName of fieldNames) {
      const domain = fields[fieldName];
      if (!Array.isArray(domain)) {
        throw new Error(
          `eventSpace: domain for "${variantName}.${fieldName}" must be an Array`
        );
      }
      if (domain.length === 0) {
        throw new Error(
          `eventSpace: domain for "${variantName}.${fieldName}" must not be empty`
        );
      }
      for (let i = 0; i < domain.length; i++) {
        if (!Object.prototype.hasOwnProperty.call(domain, i)) {
          throw new Error(
            `eventSpace: domain for "${variantName}.${fieldName}" must not be a sparse array (missing index ${i})`
          );
        }
      }
      domains.push(domain);
    }

    if (fieldNames.length === 0) {
      const obj = {};
      setOwnDataProperty(obj, tag, variantName);
      out.push(obj);
      continue;
    }

    // Deterministic Cartesian product in declaration order (outer = first field, inner = last field).
    const current = new Array(fieldNames.length);
    function emit(depth) {
      if (depth === fieldNames.length) {
        const obj = {};
        setOwnDataProperty(obj, tag, variantName);
        for (let i = 0; i < fieldNames.length; i++) {
          setOwnDataProperty(obj, fieldNames[i], current[i]);
        }
        out.push(obj);
        return;
      }
      const domain = domains[depth];
      for (let i = 0; i < domain.length; i++) {
        current[depth] = domain[i];
        emit(depth + 1);
      }
    }
    emit(0);
  }

  return out;
}

module.exports = { eventSpace };
