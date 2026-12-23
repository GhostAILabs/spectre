//! Symbolic inductive proof for a 1-billion-unit warehouse inventory invariant.
//!
//! Explicit-state BFS would have to explore `1_000_000_001` concrete states to
//! verify `0 <= stock <= 1_000_000_000`. Spectre's zero-dependency symbolic
//! prover (`--features smt`) discharges the inductive proof in microseconds via
//! Stage 2 interval refinement, and catches an off-by-one guard bug in
//! microseconds via Stage 1 boundary refutation.

use spectre::smt::{SmtBackend, SmtConfig, SmtProof, SymInt};

const MAX_STOCK: i128 = 1_000_000_000;

fn valid_inventory_proof() -> SmtProof {
    let stock = SymInt::var("stock");
    SmtProof::new()
        .var("stock", 0, MAX_STOCK)
        .init(stock.eq(0))
        .invariant(
            "stock stays within warehouse capacity",
            stock.ge(0).and(stock.le(MAX_STOCK)),
        )
        .transition(
            "restock",
            stock.lt(MAX_STOCK),
            [("stock", stock.clone() + 1)],
        )
        .transition("ship", stock.gt(0), [("stock", stock.clone() - 1)])
        .transition("reserve", stock.ge(1), [("stock", stock.clone() - 1)])
        .transition_always("clear_warehouse", [("stock", SymInt::constant(0))])
}

fn buggy_inventory_proof() -> SmtProof {
    let stock = SymInt::var("stock");
    SmtProof::new()
        .var("stock", 0, MAX_STOCK)
        .init(stock.eq(0))
        .invariant(
            "stock stays within warehouse capacity",
            stock.ge(0).and(stock.le(MAX_STOCK)),
        )
        // Off-by-one bug: `<=` allows restocking when already at MAX_STOCK.
        .transition(
            "restock",
            stock.le(MAX_STOCK),
            [("stock", stock.clone() + 1)],
        )
        .transition("ship", stock.gt(0), [("stock", stock.clone() - 1)])
        .transition("reserve", stock.ge(1), [("stock", stock.clone() - 1)])
        .transition_always("clear_warehouse", [("stock", SymInt::constant(0))])
}

fn main() {
    let cfg = SmtConfig {
        backend: SmtBackend::HeuristicOnly,
        ..SmtConfig::default()
    };

    println!("=== Valid Warehouse Inventory Proof (0 <= stock <= {MAX_STOCK}) ===");
    let valid_report = valid_inventory_proof().verify(&cfg);
    println!("{}", valid_report.format_pretty());
    assert!(valid_report.is_proved(), "expected valid proof to pass");

    println!("\n=== Off-by-One Bug Proof (guard: stock <= {MAX_STOCK}) ===");
    let buggy_report = buggy_inventory_proof().verify(&cfg);
    println!("{}", buggy_report.format_pretty());
    assert!(
        buggy_report.is_counterexample(),
        "expected off-by-one bug to be refuted"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectre::smt::SmtOutcome;

    #[test]
    fn proves_one_billion_stock_bounds_via_interval_refinement() {
        let cfg = SmtConfig {
            backend: SmtBackend::HeuristicOnly,
            ..SmtConfig::default()
        };
        let report = valid_inventory_proof().verify(&cfg);
        assert_eq!(
            report.outcome,
            SmtOutcome::Proved {
                method: "interval-refinement"
            }
        );
    }

    #[test]
    fn catches_off_by_one_restock_bug_via_boundary_refuter() {
        let cfg = SmtConfig {
            backend: SmtBackend::HeuristicOnly,
            ..SmtConfig::default()
        };
        let report = buggy_inventory_proof().verify(&cfg);
        match report.outcome {
            SmtOutcome::Counterexample {
                phase,
                values,
                method,
                ..
            } => {
                assert_eq!(phase, "step:restock");
                assert_eq!(method, "heuristic-boundary");
                assert_eq!(values.get("stock"), Some(&MAX_STOCK));
            }
            other => panic!("expected counterexample, got {other:?}"),
        }
    }
}
