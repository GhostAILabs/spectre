/**
 * Warehouse inventory management state machine (TypeScript).
 *
 * Proves:
 * - Stock always stays within warehouse capacity (`0 <= stock <= MAX_STOCK`).
 * - Phase labels (`Empty`, `InStock`, `Full`, `Closed`) match the concrete stock count.
 * - `Dispatched` effects are only emitted on `Ship` when stock is positive (never when `Empty`).
 * - `Closed` is terminal and immutable, and every reachable state can reach `Closed`.
 * - An intentionally buggy `Restock` guard (`stock <= MAX_STOCK`) is caught with a minimal counterexample.
 */

import assert from "node:assert/strict";
import { Machine, type Driver, type TransitionResult } from "../../../bindings/typescript";

type WarehousePhase = "Empty" | "InStock" | "Full" | "Closed";
type WarehouseEvent = "Restock" | "Ship" | "Reserve" | "ClearWarehouse" | "CloseWarehouse";
type WarehouseEffect = "Dispatched" | "Reserved" | "Cleared";

interface WarehouseState {
  stock: number;
  closed: boolean;
}

const MAX_STOCK = 10;
const ALL_PHASES: readonly WarehousePhase[] = ["Empty", "InStock", "Full", "Closed"];
const EVENTS: readonly WarehouseEvent[] = [
  "Restock",
  "Ship",
  "Reserve",
  "ClearWarehouse",
  "CloseWarehouse",
];

const makeWarehouse = (stock = 0): WarehouseState => ({ stock, closed: false });

const phaseOf = (s: WarehouseState): WarehousePhase => {
  if (s.closed) return "Closed";
  if (s.stock === 0) return "Empty";
  if (s.stock >= MAX_STOCK) return "Full";
  return "InStock";
};

const isTerminal = (s: WarehouseState): boolean => s.closed;

const transition = (
  state: WarehouseState,
  ev: WarehouseEvent,
  allowOverflow: boolean,
): TransitionResult<WarehouseState, WarehouseEffect> => {
  if (state.closed) return null;
  const { stock } = state;
  if (ev === "Restock") {
    const canRestock = allowOverflow ? stock <= MAX_STOCK : stock < MAX_STOCK;
    return canRestock ? [{ ...state, stock: stock + 1 }, []] : null;
  }
  if (ev === "Ship" && stock > 0) {
    return [{ ...state, stock: stock - 1 }, ["Dispatched"]];
  }
  if (ev === "Reserve" && stock >= 1) {
    return [{ ...state, stock: stock - 1 }, ["Reserved"]];
  }
  if (ev === "ClearWarehouse") {
    return [{ ...state, stock: 0 }, stock > 0 ? ["Cleared"] : []];
  }
  if (ev === "CloseWarehouse" && stock === 0) {
    return [{ stock: 0, closed: true }, []];
  }
  return null;
};

const makeModel = (allowOverflow: boolean) =>
  new Machine<WarehouseState, WarehouseEvent, WarehouseEffect, undefined, WarehousePhase>({
    init: makeWarehouse(0),
    transition: (s, ev) => transition(s, ev, allowOverflow),
    events: () => [...EVENTS],
    phase: phaseOf,
    phases: ALL_PHASES,
    terminal: isTerminal,
  })
    .invariant(
      "stock stays within warehouse capacity",
      (s) => s.stock >= 0 && s.stock <= MAX_STOCK,
    )
    .inPhase("Empty", "empty warehouse has zero stock", (s) => s.stock === 0)
    .inPhase("Full", "full warehouse is at max capacity", (s) => s.stock === MAX_STOCK)
    .forbidEffectIn("Empty", "empty warehouse never dispatches", (fx) => fx === "Dispatched")
    .effectRequires(
      "Dispatched only on Ship with positive stock",
      (fx) => fx === "Dispatched",
      (prev, ev, next) => ev === "Ship" && prev.stock > 0 && next.stock === prev.stock - 1,
    )
    .terminalImmutable()
    .canAlwaysReachTerminal()
    .requirePhases(ALL_PHASES);

const model = makeModel(false);
const buggyModel = makeModel(true);

const report = model.verify(1_000).assertOk();
assert.equal(report.phasesReached, ALL_PHASES.length);
console.log(`PASS [Inventory Management]: ${report.formatCompact()}`);

const buggyReport = buggyModel.verify(1_000);
assert.equal(buggyReport.ok, false);
const violation = buggyReport.violation;
if (!violation) {
  throw new Error("expected off-by-one restock bug to produce a violation");
}
assert.equal(violation.rule, "stock stays within warehouse capacity");
assert.equal(violation.trace.length, MAX_STOCK + 1);
console.log(`EXPECTED FAIL [Off-by-One Restock]: ${buggyReport.formatCompact()}`);

const script: WarehouseEvent[] = [
  "Restock",
  "Restock",
  "Reserve",
  "Ship",
  "Ship",
  "CloseWarehouse",
  "Restock",
];
const effects: WarehouseEffect[] = [];
const driver: Driver<WarehouseState, WarehouseEvent, WarehouseEffect> = {
  nextEvent: () => script.shift() ?? null,
  handle(fx) {
    effects.push(fx);
  },
};

const finalState = await model.actor(driver);
assert.deepEqual(finalState, { stock: 0, closed: true });
assert.deepEqual(effects, ["Reserved", "Dispatched"]);
console.log(`Actor finished: ${phaseOf(finalState)} (effects=${JSON.stringify(effects)})`);
