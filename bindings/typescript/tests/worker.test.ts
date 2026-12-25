import { describe, expect, test } from "bun:test";
import { PassThrough } from "node:stream";
import { Machine } from "../index.js";
import { createWorkerHandler, serve } from "../worker.js";

const counterMachine = new Machine({
  init: { phase: "counting", count: 0, _internalSeq: 0 },
  phase: "phase",
  terminal: (s: any) => s.phase === "done",
  transition(s: any, e: any) {
    if (s.phase === "counting" && e.type === "Inc" && s.count < 2) {
      const next = s.count + 1;
      return [
        {
          phase: next >= 2 ? "done" : "counting",
          count: next,
          _internalSeq: s._internalSeq + 1,
        },
        [{ type: "Counted", value: next }],
      ];
    }
    return null;
  },
});

describe("spectre-worker/v1 (TypeScript)", () => {
  test("handles hello, init, step, and crash with uniform {ok, result} envelope", () => {
    const handler = createWorkerHandler({
      counter: {
        machine: counterMachine,
        onCrash: (s: any) => ({ ...s, _internalSeq: 0 }),
      },
    });

    expect(handler({ op: "hello", v: 1 })).toEqual({
      ok: true,
      result: { v: 1, machines: ["counter"] },
    });
    expect(handler({ op: "hello", v: 99 }).ok).toBe(false);

    const initResp: any = handler({ op: "init", machine: "counter" });
    expect(initResp).toEqual({
      ok: true,
      result: {
        state: { _internalSeq: 0, count: 0, phase: "counting" },
        phase: "counting",
        terminal: false,
      },
    });

    const accepted: any = handler({
      op: "step",
      machine: "counter",
      state: initResp.result.state,
      event: { type: "Inc" },
    });
    expect(accepted).toEqual({
      ok: true,
      result: {
        state: { _internalSeq: 1, count: 1, phase: "counting" },
        phase: "counting",
        terminal: false,
        effects: [{ type: "Counted", value: 1 }],
      },
    });

    const rejected: any = handler({
      op: "step",
      machine: "counter",
      state: initResp.result.state,
      event: { type: "Noop" },
    });
    expect(rejected).toEqual({ ok: true, result: null });

    const crashed: any = handler({
      op: "crash",
      machine: "counter",
      state: accepted.result.state,
    });
    expect(crashed).toEqual({
      ok: true,
      result: {
        state: { _internalSeq: 0, count: 1, phase: "counting" },
        phase: "counting",
        terminal: false,
      },
    });
  });

  test("strict JSON wire domain rejects lossy or non-JSON values", () => {
    const cases: Array<[string, () => unknown, RegExp]> = [
      ["undefined property", () => ({ a: 1, x: undefined }), /undefined/i],
      ["-0", () => ({ n: -0 }), /-0/],
      ["NaN", () => ({ n: NaN }), /non-finite/i],
      ["Infinity", () => ({ n: Infinity }), /non-finite/i],
      ["unsafe integer", () => ({ n: Number.MAX_SAFE_INTEGER + 1 }), /unsafe integer/i],
      ["BigInt", () => ({ n: 1n }), /bigint/i],
      [
        "array subclass",
        () => {
          class Tagged extends Array {}
          return new Tagged(1, 2);
        },
        /non-plain array/i,
      ],
      ["Map", () => new Map(), /non-plain class instance/i],
      ["Date", () => new Date(0), /non-plain class instance/i],
      ["symbol key", () => ({ [Symbol("s")]: 1 }), /symbol/i],
      [
        "non-enumerable property",
        () => Object.defineProperty({ a: 1 }, "hidden", { value: 2, enumerable: false }),
        /non-enumerable/i,
      ],
      [
        "getter property",
        () =>
          Object.defineProperty({ a: 1 }, "g", {
            get: () => 2,
            enumerable: true,
          }),
        /accessor/i,
      ],
      [
        "array expando",
        () => {
          const arr: any = [1, 2];
          arr.extra = 3;
          return arr;
        },
        /expando/i,
      ],
      [
        "sparse array",
        () => {
          const arr = new Array(2);
          arr[0] = 1;
          return arr;
        },
        /sparse/i,
      ],
      [
        "cyclic object",
        () => {
          const c: any = {};
          c.self = c;
          return c;
        },
        /cyclic/i,
      ],
    ];

    for (const [label, makeState, pattern] of cases) {
      const m = new Machine({
        init: makeState(),
        phase: () => "p",
        transition: () => null,
      });
      const resp: any = createWorkerHandler({ m })({ op: "init", machine: "m" });
      expect(resp.ok, `case ${label} should fail`).toBe(false);
      expect(resp.error, `case ${label}`).toMatch(pattern);
    }
  });

  test("rejects forgotten return (undefined) and allows legitimate null initial state", () => {
    const m = new Machine({
      init: null as any,
      phase: (s: any) => (s === null ? "empty" : "set"),
      transition(_s: any, e: any) {
        if (e === "forget") return undefined as any;
        if (e === "reject") return null;
        return [{ v: 1 }, []];
      },
    });
    const handler = createWorkerHandler({ m });

    expect(handler({ op: "init", machine: "m" })).toEqual({
      ok: true,
      result: { state: null, phase: "empty", terminal: false },
    });
    expect(handler({ op: "step", machine: "m", state: null, event: "reject" })).toEqual({
      ok: true,
      result: null,
    });
    const forgot: any = handler({ op: "step", machine: "m", state: null, event: "forget" });
    expect(forgot.ok).toBe(false);
    expect(forgot.error).toMatch(/undefined/i);

    const omittedFx = new Machine({
      init: { n: 0 },
      phase: () => "ready",
      transition: (s: any) => [{ n: s.n + 1 }] as any,
    });
    const omittedResp: any = createWorkerHandler({ m: omittedFx })({
      op: "step",
      machine: "m",
      state: { n: 0 },
      event: "inc",
    });
    expect(omittedResp).toEqual({
      ok: true,
      result: { state: { n: 1 }, phase: "ready", terminal: false, effects: [] },
    });
  });

  test("computes phase and terminal on normalized sorted-key wire state", () => {
    const m = new Machine({
      init: { b: 2, a: 1 } as any,
      // Key-order-sensitive phase/terminal callbacks still agree for equal wire states
      phase: (s: any) => Object.keys(s).join(","),
      terminal: (s: any) => Object.keys(s)[0] === "a",
      transition(_s: any, e: any) {
        if (e === "swap") return [{ b: 2, a: 1 }, []];
        if (e === "sorted") return [{ a: 1, b: 2 }, []];
        return null;
      },
    });
    const handler = createWorkerHandler({ m });
    const s1: any = handler({ op: "step", machine: "m", state: { a: 1, b: 2 }, event: "swap" });
    const s2: any = handler({ op: "step", machine: "m", state: { a: 1, b: 2 }, event: "sorted" });
    expect(s1.result.phase).toBe("a,b");
    expect(s2.result.phase).toBe("a,b");
    expect(s1.result.terminal).toBe(true);
    expect(s2.result.terminal).toBe(true);
  });

  test("serve() speaks NDJSON over stdio, redirects console to stderr, and duck-types machines", async () => {
    const externalMachine = {
      _init: { status: "open" },
      _phase: (s: any) => s.status,
      _terminal: (s: any) => s.status === "closed",
      _transition(s: any, e: any) {
        console.log("stray log:", e);
        return s.status === "open" && e === "close"
          ? [{ status: "closed" }, ["closed"]]
          : null;
      },
    };

    const input = new PassThrough();
    const output = new PassThrough();
    const stderr = new PassThrough();
    let outStr = "";
    let errStr = "";
    output.on("data", (c) => (outStr += c.toString("utf8")));
    stderr.on("data", (c) => (errStr += c.toString("utf8")));

    const serving = serve({ ext: externalMachine as any }, { input, output, stderr });
    input.write(JSON.stringify({ op: "hello", v: 1 }) + "\n");
    input.write(JSON.stringify({ op: "init", machine: "ext" }) + "\n");
    input.write(JSON.stringify({ op: "step", machine: "ext", state: { status: "open" }, event: "close" }) + "\n");
    input.end();
    await serving;

    const lines = outStr.trim().split("\n").map((l) => JSON.parse(l));
    expect(lines).toEqual([
      { ok: true, result: { v: 1, machines: ["ext"] } },
      { ok: true, result: { state: { status: "open" }, phase: "open", terminal: false } },
      { ok: true, result: { state: { status: "closed" }, phase: "closed", terminal: true, effects: ["closed"] } },
    ]);
    expect(errStr).toContain("stray log: close");
  });

  test("serve() rejects cleanly on output stream errors", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const stderr = new PassThrough();
    output._write = (_chunk, _enc, cb) => cb(new Error("broken output pipe"));

    const serving = serve({ counter: counterMachine }, { input, output, stderr });
    input.write(JSON.stringify({ op: "hello", v: 1 }) + "\n");
    input.end();

    await expect(serving).rejects.toThrow("broken output pipe");

    // Idle output error with no subsequent request still unblocks and rejects serve()
    const idleIn = new PassThrough();
    const idleOut = new PassThrough();
    const idleErr = new PassThrough();
    const idleServing = serve({ counter: counterMachine }, { input: idleIn, output: idleOut, stderr: idleErr });
    queueMicrotask(() => idleOut.emit("error", new Error("idle pipe error")));
    await expect(idleServing).rejects.toThrow("idle pipe error");
  });
});
