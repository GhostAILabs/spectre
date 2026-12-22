//! Symbolic inductive proof for a 1-billion-order capacity invariant.
//!
//! Explicit-state BFS would have to explore `1_000_000_001` concrete states to
//! verify `0 <= orders <= 1_000_000_000`. Spectre's zero-dependency symbolic
//! prover (`--features smt`) discharges the inductive proof in microseconds via
//! Stage 2 interval refinement, and catches an off-by-one guard bug in
//! microseconds via Stage 1 boundary refutation.

use spectre::smt::{SmtBackend, SmtConfig, SmtProof, SymInt};

const ORDER_CAP: i128 = 1_000_000_000;

fn valid_order_cap_proof() -> SmtProof {
    let orders = SymInt::var("orders");
    SmtProof::new()
        .var("orders", 0, ORDER_CAP)
        .init(orders.eq(0))
        .invariant("order_cap", orders.ge(0).and(orders.le(ORDER_CAP)))
        .transition(
            "place_order",
            orders.lt(ORDER_CAP),
            [("orders", orders.clone() + 1)],
        )
        .transition(
            "cancel_order",
            orders.gt(0),
            [("orders", orders.clone() - 1)],
        )
        .transition_always("reset_day", [("orders", SymInt::constant(0))])
}

fn buggy_order_cap_proof() -> SmtProof {
    let orders = SymInt::var("orders");
    SmtProof::new()
        .var("orders", 0, ORDER_CAP)
        .init(orders.eq(0))
        .invariant("order_cap", orders.ge(0).and(orders.le(ORDER_CAP)))
        // Off-by-one bug: `<=` allows placing an order when already at ORDER_CAP.
        .transition(
            "place_order",
            orders.le(ORDER_CAP),
            [("orders", orders.clone() + 1)],
        )
        .transition(
            "cancel_order",
            orders.gt(0),
            [("orders", orders.clone() - 1)],
        )
        .transition_always("reset_day", [("orders", SymInt::constant(0))])
}

fn main() {
    let cfg = SmtConfig {
        backend: SmtBackend::HeuristicOnly,
        ..SmtConfig::default()
    };

    println!("=== Valid Order Cap Proof (0 <= orders <= {ORDER_CAP}) ===");
    let valid_report = valid_order_cap_proof().verify(&cfg);
    println!("{}", valid_report.format_pretty());
    assert!(valid_report.is_proved(), "expected valid proof to pass");

    println!("\n=== Off-by-One Bug Proof (guard: orders <= {ORDER_CAP}) ===");
    let buggy_report = buggy_order_cap_proof().verify(&cfg);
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
    fn proves_one_billion_order_cap_via_interval_refinement() {
        let cfg = SmtConfig {
            backend: SmtBackend::HeuristicOnly,
            ..SmtConfig::default()
        };
        let report = valid_order_cap_proof().verify(&cfg);
        assert_eq!(
            report.outcome,
            SmtOutcome::Proved {
                method: "interval-refinement"
            }
        );
    }

    #[test]
    fn catches_off_by_one_bug_via_boundary_refuter() {
        let cfg = SmtConfig {
            backend: SmtBackend::HeuristicOnly,
            ..SmtConfig::default()
        };
        let report = buggy_order_cap_proof().verify(&cfg);
        match report.outcome {
            SmtOutcome::Counterexample {
                phase,
                values,
                method,
                ..
            } => {
                assert_eq!(phase, "step:place_order");
                assert_eq!(method, "heuristic-boundary");
                assert_eq!(values.get("orders"), Some(&ORDER_CAP));
            }
            other => panic!("expected counterexample, got {other:?}"),
        }
    }
}
