"use strict";

const path = require("node:path");
const tsRoot = path.resolve(__dirname, "../../../../bindings/typescript");
const { Machine } = require(path.join(tsRoot, "index.js"));
const { serve } = require(path.join(tsRoot, "worker.js"));

const electronClient = new Machine({
  init: {
    phase: "idle",
    pending_order: null,
    confirmed_orders: [],
    retries: 0,
    _uiToast: "",
    _renderTick: 0,
  },
  phase: "phase",
  terminal: (s) => s.phase === "confirmed",
  transition(s, e) {
    if (e && e.type === "SubmitOrder") console.log("[electron_client] submit", e.order_id);
    if (e.type === "SubmitOrder" && s.phase === "idle" && !s.confirmed_orders.includes(e.order_id) && s.confirmed_orders.length < 2) {
      return [
        { ...s, phase: "submitting", pending_order: e.order_id, retries: 0, _uiToast: `sub:${e.order_id}`, _renderTick: (s._renderTick + 1) % 3 },
        [{ type: "SendOrder", order_id: e.order_id }],
      ];
    }
    if (e.type === "RetryTimeout" && s.phase === "submitting" && s.retries < 1) {
      return [
        { ...s, retries: s.retries + 1, _uiToast: `retry:${s.pending_order}`, _renderTick: (s._renderTick + 1) % 3 },
        [{ type: "SendOrder", order_id: s.pending_order }],
      ];
    }
    if (e.type === "BackendAck" && s.phase === "submitting" && s.pending_order === e.order_id) {
      const confirmed = s.confirmed_orders.includes(e.order_id)
        ? s.confirmed_orders
        : [...s.confirmed_orders, e.order_id].sort((a, b) => a - b);
      return [
        { ...s, phase: confirmed.length >= 2 ? "confirmed" : "idle", pending_order: null, confirmed_orders: confirmed, retries: 0, _uiToast: "ack", _renderTick: (s._renderTick + 1) % 3 },
        [],
      ];
    }
    return null;
  },
});

const electronOnCrash = (s) => ({
  phase: s.confirmed_orders.length >= 2 ? "confirmed" : "idle",
  pending_order: null,
  confirmed_orders: s.confirmed_orders,
  retries: 0,
  _uiToast: "recovered",
  _renderTick: 0,
});

const buggyClient = new Machine({
  init: { phase: "idle", pending_order: null, confirmed_orders: [], retries: 0 },
  phase: "phase",
  terminal: (s) => s.phase === "confirmed",
  transition(s, e) {
    if (e.type === "SubmitOrder" && s.phase === "idle" && s.confirmed_orders.length < 2) {
      return [{ ...s, phase: "submitting", pending_order: e.order_id }, [{ type: "SendOrder", order_id: e.order_id }]];
    }
    if (e.type === "BackendAck") {
      // BUG: accepts duplicate acks without deduplicating!
      const confirmed = [...s.confirmed_orders, e.order_id];
      return [{ ...s, phase: confirmed.length >= 2 ? "confirmed" : "idle", pending_order: null, confirmed_orders: confirmed }, []];
    }
    return null;
  },
});

const edgeCases = new Machine({
  init: null,
  phase: (s) => (s === null ? "null_init" : Object.keys(s).join(",")),
  terminal: (s) => s !== null && Object.keys(s)[0] === "a",
  transition(_s, e) {
    if (e === "to_unsorted") return [{ b: 2, a: 1 }, []];
    if (e === "to_sorted") return [{ a: 1, b: 2 }, []];
    if (e === "neg_zero") return [{ n: -0 }, []];
    if (e === "undef_prop") return [{ a: 1, x: undefined }, []];
    if (e === "expando") { const arr = [1]; arr.extra = 2; return [arr, []]; }
    if (e === "forgot_return") return undefined;
    if (e === "bad_effect") return [{ a: 1 }, [{ type: "UnknownFx" }]];
    if (e === "hang") { while (true) {} }
    if (e === "crash_proc") { process.stderr.write("fatal: simulated crash\n"); process.exit(42); }
    return null;
  },
});

serve({
  electron_client: { machine: electronClient, onCrash: electronOnCrash },
  buggy_client: buggyClient,
  edge_cases: edgeCases,
});
