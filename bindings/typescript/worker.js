"use strict";

const readline = require("node:readline");
const PROTOCOL_VERSION = 1;

function canonicalJson(value, path = []) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "string") return JSON.stringify(value);
  if (t === "number") {
    if (!Number.isFinite(value)) throw new TypeError(`non-finite number (${value})`);
    if (Object.is(value, -0)) throw new TypeError("cannot serialize -0; normalize to 0");
    if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
      throw new TypeError(`cannot serialize unsafe integer (${value})`);
    }
    return String(value);
  }
  if (t !== "object") throw new TypeError(`cannot serialize value of type \`${t}\``);
  if (path.includes(value)) throw new TypeError("cannot serialize cyclic values");
  if (Object.getOwnPropertySymbols(value).length > 0) {
    throw new TypeError("cannot serialize symbol-keyed properties");
  }

  path.push(value);
  try {
    if (Array.isArray(value)) {
      if (Object.getPrototypeOf(value) !== Array.prototype) {
        throw new TypeError("cannot serialize non-plain array subclass");
      }
      if (Object.getOwnPropertyNames(value).length !== value.length + 1) {
        throw new TypeError("cannot serialize sparse arrays or array expando properties");
      }
      const parts = new Array(value.length);
      for (let i = 0; i < value.length; i++) {
        const d = Object.getOwnPropertyDescriptor(value, i);
        if (!d || !d.enumerable || d.get || d.set) {
          throw new TypeError(`non-plain array element at index ${i}`);
        }
        parts[i] = canonicalJson(d.value, path);
      }
      return `[${parts.join(",")}]`;
    }

    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      const ctor = value.constructor?.name || "Object";
      throw new TypeError(`cannot serialize non-plain class instance (${ctor})`);
    }
    const keys = Object.getOwnPropertyNames(value).sort();
    const parts = new Array(keys.length);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      const d = Object.getOwnPropertyDescriptor(value, k);
      if (!d.enumerable) throw new TypeError(`non-enumerable property ${JSON.stringify(k)}`);
      if (d.get || d.set) throw new TypeError(`accessor property ${JSON.stringify(k)}`);
      if (d.value === undefined) throw new TypeError(`undefined property ${JSON.stringify(k)}`);
      parts[i] = `${JSON.stringify(k)}:${canonicalJson(d.value, path)}`;
    }
    return `{${parts.join(",")}}`;
  } finally {
    path.pop();
  }
}

function isMachineLike(obj) {
  return (
    obj !== null &&
    typeof obj === "object" &&
    "_init" in obj &&
    typeof obj._transition === "function" &&
    typeof obj._phase === "function"
  );
}

function normalizeRegistry(machines) {
  if (!machines || typeof machines !== "object" || Array.isArray(machines)) {
    throw new TypeError("serve(machines) requires an object mapping names to Machine instances");
  }
  const registry = Object.create(null);
  const names = Object.keys(machines).sort();
  if (names.length === 0) throw new TypeError("serve(machines) requires at least one machine");
  for (const name of names) {
    const entry = machines[name];
    if (isMachineLike(entry)) {
      registry[name] = { machine: entry, onCrash: null };
    } else if (entry && typeof entry === "object" && isMachineLike(entry.machine)) {
      if (entry.onCrash !== undefined && typeof entry.onCrash !== "function") {
        throw new TypeError(`serve(): onCrash for ${JSON.stringify(name)} must be a function`);
      }
      registry[name] = { machine: entry.machine, onCrash: entry.onCrash || null };
    } else {
      throw new TypeError(`serve(): entry ${JSON.stringify(name)} must be a Machine or { machine, onCrash? }`);
    }
  }
  return { registry, names };
}

function encodeWireState(machine, state) {
  const stateJson = canonicalJson(state);
  const normalized = JSON.parse(stateJson);
  const phase = String(machine._phase(normalized));
  const terminal = typeof machine._terminal === "function" ? Boolean(machine._terminal(normalized)) : false;
  return `{"state":${stateJson},"phase":${JSON.stringify(phase)},"terminal":${terminal}}`;
}

function createLineHandler(machines) {
  const { registry, names } = normalizeRegistry(machines);
  const namesJson = JSON.stringify(names);
  const getEntry = (name) => {
    if (typeof name !== "string" || !Object.prototype.hasOwnProperty.call(registry, name)) {
      throw new Error(`unknown machine ${JSON.stringify(name)} (available: ${names.join(", ")})`);
    }
    return registry[name];
  };

  return function handleRequestJson(req) {
    try {
      if (!req || typeof req !== "object" || typeof req.op !== "string") {
        return '{"ok":false,"error":"invalid request: missing string `op` field"}';
      }
      switch (req.op) {
        case "hello":
          if (req.v !== PROTOCOL_VERSION) {
            return `{"ok":false,"error":${JSON.stringify(`unsupported protocol version ${JSON.stringify(req.v)}`)}}`;
          }
          return `{"ok":true,"result":{"v":${PROTOCOL_VERSION},"machines":${namesJson}}}`;
        case "init": {
          const { machine } = getEntry(req.machine);
          return `{"ok":true,"result":${encodeWireState(machine, machine._init)}}`;
        }
        case "step": {
          const { machine } = getEntry(req.machine);
          if (!Object.prototype.hasOwnProperty.call(req, "state") || !Object.prototype.hasOwnProperty.call(req, "event")) {
            return '{"ok":false,"error":"step request requires `state` and `event` fields"}';
          }
          const out = machine._transition(req.state, req.event, machine._ctx);
          if (out === null) return '{"ok":true,"result":null}';
          if (out === undefined) {
            throw new TypeError("transition() returned undefined; return null to reject or [nextState, effects]");
          }
          if (!Array.isArray(out) || (out.length !== 1 && out.length !== 2)) {
            throw new TypeError("transition() must return null, [nextState], or [nextState, effectsArray]");
          }
          const rawEffects = out.length === 1 || out[1] === undefined ? [] : out[1];
          if (!Array.isArray(rawEffects)) {
            throw new TypeError("transition() effects must be an array");
          }
          const stateJson = canonicalJson(out[0]);
          const normalized = JSON.parse(stateJson);
          const phase = String(machine._phase(normalized));
          const terminal = typeof machine._terminal === "function" ? Boolean(machine._terminal(normalized)) : false;
          const effectsJson = canonicalJson(rawEffects);
          return `{"ok":true,"result":{"state":${stateJson},"phase":${JSON.stringify(phase)},"terminal":${terminal},"effects":${effectsJson}}}`;
        }
        case "crash": {
          const { machine, onCrash } = getEntry(req.machine);
          if (!Object.prototype.hasOwnProperty.call(req, "state")) {
            return '{"ok":false,"error":"crash request requires `state` field"}';
          }
          return `{"ok":true,"result":${encodeWireState(machine, onCrash ? onCrash(req.state) : req.state)}}`;
        }
        default:
          return `{"ok":false,"error":${JSON.stringify(`unknown op ${JSON.stringify(req.op)}`)}}`;
      }
    } catch (err) {
      return `{"ok":false,"error":${JSON.stringify(err?.message ?? String(err))}}`;
    }
  };
}

/** @internal */
function createWorkerHandler(machines) {
  const handleJson = createLineHandler(machines);
  return (req) => JSON.parse(handleJson(req));
}

async function serve(machines, options = {}) {
  const input = options.input || process.stdin;
  const output = options.output || process.stdout;
  const stderr = options.stderr || process.stderr;
  const handleJson = createLineHandler(machines);
  const prevConsole = globalThis.console;
  if (options.redirectConsole !== false) globalThis.console = new console.Console(stderr, stderr);

  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  let streamError = null;
  const onOutputError = (err) => {
    if (!streamError) streamError = err;
    rl.close();
  };
  output.on("error", onOutputError);
  try {
    for await (const rawLine of rl) {
      const trimmed = rawLine.trim();
      if (!trimmed) continue;
      let resp;
      try {
        resp = handleJson(JSON.parse(trimmed));
      } catch (err) {
        resp = `{"ok":false,"error":${JSON.stringify(`invalid JSON request: ${err?.message ?? err}`)}}`;
      }
      await new Promise((resolve, reject) => {
        if (streamError) return reject(streamError);
        let wrote = false;
        let drained = false;
        const cleanup = () => {
          output.off("error", onErr);
          output.off("drain", onDrain);
        };
        const done = () => {
          if (wrote && drained) {
            cleanup();
            resolve();
          }
        };
        const onErr = (err) => {
          cleanup();
          reject(err);
        };
        const onDrain = () => {
          drained = true;
          done();
        };
        output.once("error", onErr);
        const ok = output.write(resp + "\n", (err) => {
          if (err) {
            cleanup();
            reject(err);
          } else {
            wrote = true;
            done();
          }
        });
        if (ok) drained = true;
        else output.once("drain", onDrain);
        done();
      });
    }
    if (streamError) throw streamError;
  } finally {
    output.off("error", onOutputError);
    rl.close();
    globalThis.console = prevConsole;
  }
}

module.exports = { serve, createWorkerHandler };
