"use strict";

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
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
 * Fails loudly if any domain is not an Array or is empty.
 */
function eventSpace(spec, options) {
  if (!isPlainObject(spec)) {
    throw new Error("eventSpace: spec must be a plain object mapping variant names to field domains");
  }

  let tag = "type";
  if (options !== undefined) {
    if (!isPlainObject(options)) {
      throw new Error("eventSpace: options must be a plain object");
    }
    if (options.tag !== undefined) {
      if (typeof options.tag !== "string" || options.tag.length === 0) {
        throw new Error("eventSpace: options.tag must be a non-empty string");
      }
      tag = options.tag;
    }
  }

  const out = [];
  for (const variantName of Object.keys(spec)) {
    const fields = spec[variantName];
    if (!isPlainObject(fields)) {
      throw new Error(
        `eventSpace: variant "${variantName}" must map to a plain object of field domains`
      );
    }

    const fieldNames = Object.keys(fields);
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
      domains.push(domain);
    }

    if (fieldNames.length === 0) {
      out.push({ [tag]: variantName });
      continue;
    }

    // Deterministic Cartesian product in declaration order (outer = first field, inner = last field).
    const current = new Array(fieldNames.length);
    function emit(depth) {
      if (depth === fieldNames.length) {
        const obj = { [tag]: variantName };
        for (let i = 0; i < fieldNames.length; i++) {
          obj[fieldNames[i]] = current[i];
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
