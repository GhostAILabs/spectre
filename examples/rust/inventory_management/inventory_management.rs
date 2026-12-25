//! Machine-derived symbolic inductive proof for a 1-billion-unit warehouse inventory.
//!
//! One `WarehouseMachine` using `smt::U64` runs concretely and derives its inductive
//! proof via `SmtProof::for_machine`: `BuiltIn` discharges `0 <= stock <= 1_000_000_000`
//! in microseconds via interval refinement, and catches an off-by-one guard bug via
//! boundary refutation.

use spectre::smt::backend::BuiltIn;
use spectre::smt::{self, SmtEvent, SmtProof, SmtProofBuilder, SmtState, Symbolic};
use spectre::{HasPhase, Machine};

const MAX_STOCK: u64 = 1_000_000_000;

#[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
struct WarehouseState {
    stock: smt::U64,
}
impl HasPhase for WarehouseState {
    type Phase = ();
    fn phase(&self) {}
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, SmtEvent)]
enum WarehouseEvent {
    Restock,
    Ship,
    Reserve,
    ClearWarehouse,
}

struct WarehouseMachine;

impl Symbolic for WarehouseMachine {
    fn step(s: &WarehouseState, e: &WarehouseEvent) -> smt::Step<WarehouseState> {
        match e {
            WarehouseEvent::Restock => smt::when(
                s.stock.lt(MAX_STOCK),
                WarehouseState {
                    stock: &s.stock + 1u64,
                },
            ),
            WarehouseEvent::Ship | WarehouseEvent::Reserve => smt::when(
                s.stock.gt(0u64),
                WarehouseState {
                    stock: &s.stock - 1u64,
                },
            ),
            WarehouseEvent::ClearWarehouse => smt::when(
                true,
                WarehouseState {
                    stock: smt::U64::new(0),
                },
            ),
        }
    }
}

impl Machine for WarehouseMachine {
    type State = WarehouseState;
    type Event = WarehouseEvent;
    type Effect = ();
    type Ctx = ();
    fn transition(s: &Self::State, e: &Self::Event, _: &()) -> Option<(Self::State, Vec<()>)> {
        smt::run(Self::step(s, e))
    }
}

/// Off-by-one bug: `<=` allows restocking when already at `MAX_STOCK`.
struct BuggyWarehouseMachine;

impl Symbolic for BuggyWarehouseMachine {
    fn step(s: &WarehouseState, e: &WarehouseEvent) -> smt::Step<WarehouseState> {
        match e {
            WarehouseEvent::Restock => smt::when(
                s.stock.le(MAX_STOCK),
                WarehouseState {
                    stock: &s.stock + 1u64,
                },
            ),
            other => WarehouseMachine::step(s, other),
        }
    }
}

impl Machine for BuggyWarehouseMachine {
    type State = WarehouseState;
    type Event = WarehouseEvent;
    type Effect = ();
    type Ctx = ();
    fn transition(s: &Self::State, e: &Self::Event, _: &()) -> Option<(Self::State, Vec<()>)> {
        smt::run(Self::step(s, e))
    }
}

fn inventory_proof<M: Symbolic<State = WarehouseState, Event = WarehouseEvent>>()
-> SmtProofBuilder<M> {
    let init = WarehouseState {
        stock: smt::U64::new(0),
    };
    SmtProof::for_machine::<M>(&init).invariant("stock stays within warehouse capacity", |s| {
        s.stock.le(MAX_STOCK)
    })
}

fn main() {
    println!("=== Valid Warehouse Inventory Proof (0 <= stock <= {MAX_STOCK}) ===");
    let valid_report = inventory_proof::<WarehouseMachine>().verify::<BuiltIn>();
    println!("{}", valid_report.format_pretty());
    assert!(valid_report.is_proved(), "expected valid proof to pass");

    println!("\n=== Off-by-One Bug Proof (guard: stock <= {MAX_STOCK}) ===");
    let buggy_report = inventory_proof::<BuggyWarehouseMachine>().verify::<BuiltIn>();
    println!("{}", buggy_report.format_pretty());
    assert!(
        buggy_report.is_counterexample(),
        "expected off-by-one bug to be refuted"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectre::smt::{SmtOutcome, SmtPhase};

    #[test]
    fn proves_one_billion_stock_bounds_via_interval_refinement() {
        let report = inventory_proof::<WarehouseMachine>().verify::<BuiltIn>();
        assert_eq!(
            report.outcome,
            SmtOutcome::Proved {
                method: "interval-refinement"
            }
        );
    }

    #[test]
    fn catches_off_by_one_restock_bug_via_boundary_refuter() {
        let report = inventory_proof::<BuggyWarehouseMachine>().verify::<BuiltIn>();
        match report.outcome {
            SmtOutcome::Counterexample {
                phase,
                values,
                method,
                ..
            } => {
                assert_eq!(phase, SmtPhase::Step("Restock".to_string()));
                assert_eq!(method, "heuristic-boundary");
                assert_eq!(values.get("stock"), Some(&(MAX_STOCK as i128)));
            }
            other => panic!("expected counterexample, got {other:?}"),
        }
    }
}
