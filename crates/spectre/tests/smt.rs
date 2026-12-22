#![cfg(feature = "smt")]

use std::collections::BTreeMap;

use spectre::smt::{SmtBackend, SmtConfig, SmtOutcome, SmtProof, SymBool, SymInt};

const BILLION: i128 = 1_000_000_000;

#[test]
fn proves_billion_order_bound_via_interval_refinement() {
    let orders = SymInt::var("orders");
    let next_orders = SymInt::ite(
        orders.lt(BILLION),
        orders.clone() + SymInt::constant(1),
        orders.clone(),
    );

    let proof = SmtProof::new()
        .var("orders", 0, BILLION)
        .init(orders.eq(0_i64))
        .invariant("orders_in_bounds", orders.ge(0_i64).and(orders.le(BILLION)))
        .transition(
            "add_order",
            SymBool::constant(true),
            [("orders", next_orders)],
        );

    let cfg = SmtConfig {
        backend: SmtBackend::HeuristicOnly,
        ..SmtConfig::default()
    };

    let report = proof.verify(&cfg);
    assert!(report.is_proved(), "expected proved, got {report:?}");
    assert_eq!(
        report.outcome,
        SmtOutcome::Proved {
            method: "interval-refinement"
        }
    );
}

#[test]
fn catches_subtle_billion_scale_off_by_one_bug() {
    let orders = SymInt::var("orders");
    // Bug: adds 2 whenever orders < 1_000_000_000, so orders == 999_999_999 overflows to 1_000_000_001.
    let buggy_next = SymInt::ite(
        orders.lt(BILLION),
        orders.clone() + SymInt::constant(2),
        orders.clone(),
    );

    let proof = SmtProof::new()
        .var("orders", 0, BILLION)
        .init(orders.eq(0_i64))
        .invariant("orders_in_bounds", orders.ge(0_i64).and(orders.le(BILLION)))
        .transition("add_two", SymBool::constant(true), [("orders", buggy_next)]);

    let cfg = SmtConfig {
        backend: SmtBackend::HeuristicOnly,
        ..SmtConfig::default()
    };

    let report = proof.verify(&cfg);
    assert!(
        report.is_counterexample(),
        "expected counterexample, got {report:?}"
    );
    match report.outcome {
        SmtOutcome::Counterexample {
            phase,
            invariant,
            values,
            method,
        } => {
            assert_eq!(phase, "step:add_two");
            assert_eq!(invariant, "orders_in_bounds");
            assert_eq!(method, "heuristic-boundary");
            assert_eq!(values.get("orders"), Some(&(BILLION - 1)));
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
}

#[test]
fn catches_base_case_violation() {
    let balance = SymInt::var("balance");

    let proof = SmtProof::new()
        .var("balance", -100, 100)
        .init(balance.eq(-5_i64))
        .invariant("non_negative", balance.ge(0_i64));

    let cfg = SmtConfig {
        backend: SmtBackend::HeuristicOnly,
        ..SmtConfig::default()
    };

    let report = proof.verify(&cfg);
    assert!(report.is_counterexample());
    match report.outcome {
        SmtOutcome::Counterexample {
            phase,
            invariant,
            values,
            method,
        } => {
            assert_eq!(phase, "base");
            assert_eq!(invariant, "non_negative");
            assert_eq!(method, "heuristic-boundary");
            assert_eq!(values.get("balance"), Some(&-5));
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
}

#[test]
fn emits_valid_smtlib2_linear_and_nonlinear() {
    let x = SymInt::var("x");
    let y = SymInt::var("y");

    let linear = SmtProof::new()
        .var("x", -5, 10)
        .unbounded_var("y")
        .init(x.eq(-5_i64).and(y.eq(0_i64)))
        .invariant("sum_bound", (x.clone() + y.clone()).ge(-5_i64))
        .transition(
            "inc_x",
            x.lt(10_i64),
            [(
                "x",
                SymInt::min(x.clone() + SymInt::constant(1), SymInt::constant(10)),
            )],
        );

    let base_smt = linear.to_smtlib2_base();
    assert!(base_smt.contains("(set-logic QF_LIA)"));
    assert!(base_smt.contains("(declare-const x Int)"));
    assert!(base_smt.contains("(declare-const y Int)"));
    assert!(base_smt.contains("(- 5)"));
    assert!(base_smt.contains("(check-sat)"));
    assert!(base_smt.contains("(get-model)"));

    let step_smt = linear.to_smtlib2_step(0);
    assert!(step_smt.contains("(set-logic QF_LIA)"));
    assert!(step_smt.contains("(declare-const x__next Int)"));
    assert!(step_smt.contains("(declare-const y__next Int)"));
    assert!(step_smt.contains("(assert (= y__next y))"));
    assert!(step_smt.contains("(check-sat)"));

    // Non-linear multiplication switches logic to QF_NIA.
    let nonlinear = SmtProof::new()
        .unbounded_var("x")
        .unbounded_var("y")
        .init(x.eq(2_i64).and(y.eq(3_i64)))
        .invariant("prod_pos", (x * y).ge(0_i64));
    assert!(nonlinear.to_smtlib2_base().contains("(set-logic QF_NIA)"));
}

/// Build a relational proof (`x + y == 10`, step `x' = x + 1, y' = y - 1`) that
/// pure interval arithmetic cannot discharge on its own (since intervals track
/// `x` and `y` independently), forcing execution into Stage 3.
fn relational_conservation_proof() -> SmtProof {
    let x = SymInt::var("x");
    let y = SymInt::var("y");
    SmtProof::new()
        .var("x", -100, 100)
        .var("y", -100, 100)
        .init(x.eq(0_i64).and(y.eq(10_i64)))
        .invariant("conservation", (x.clone() + y.clone()).eq(10_i64))
        .transition(
            "transfer",
            x.lt(100_i64).and(y.gt(-100_i64)),
            [
                ("x", x.clone() + SymInt::constant(1)),
                ("y", y.clone() - SymInt::constant(1)),
            ],
        )
}

#[test]
fn heuristic_only_returns_unknown_on_relational_invariant() {
    let proof = relational_conservation_proof();
    let cfg = SmtConfig {
        backend: SmtBackend::HeuristicOnly,
        ..SmtConfig::default()
    };
    let report = proof.verify(&cfg);
    assert!(report.is_unknown(), "expected unknown, got {report:?}");
    match report.outcome {
        SmtOutcome::Unknown {
            phase,
            invariant,
            reason,
        } => {
            assert_eq!(phase, "step:transfer");
            assert_eq!(invariant, "conservation");
            assert!(reason.contains("HeuristicOnly"));
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn custom_solver_unsat_sat_negative_model_and_timeout() {
    let proof = relational_conservation_proof();

    // 1. Mock `unsat` -> Proved via "custom"
    let cfg_unsat = SmtConfig {
        backend: SmtBackend::Custom {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "cat >/dev/null; echo unsat".to_string()],
        },
        timeout_ms: 2_000,
        ..SmtConfig::default()
    };
    let report = proof.verify(&cfg_unsat);
    assert_eq!(report.outcome, SmtOutcome::Proved { method: "custom" });

    // 2. Mock `sat` with negative model `(- 5)` -> Counterexample with parsed model
    let mock_sat = r#"cat >/dev/null
printf 'sat\n(model\n  (define-fun x () Int (- 5))\n  (define-fun y () Int 15)\n  (define-fun x__next () Int (- 4))\n)\n'
"#;
    let cfg_sat = SmtConfig {
        backend: SmtBackend::Custom {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), mock_sat.to_string()],
        },
        timeout_ms: 2_000,
        ..SmtConfig::default()
    };
    let report = proof.verify(&cfg_sat);
    let expected_vals = BTreeMap::from([("x".to_string(), -5_i128), ("y".to_string(), 15_i128)]);
    assert_eq!(
        report.outcome,
        SmtOutcome::Counterexample {
            phase: "step:transfer".to_string(),
            invariant: "conservation".to_string(),
            values: expected_vals,
            method: "custom",
        }
    );

    // 3. Mock timeout -> Unknown with timeout reason, killed promptly
    let cfg_timeout = SmtConfig {
        backend: SmtBackend::Custom {
            program: "/bin/sh".to_string(),
            args: vec![
                "-c".to_string(),
                "cat >/dev/null; sleep 5; echo unsat".to_string(),
            ],
        },
        timeout_ms: 100,
        ..SmtConfig::default()
    };
    let report = proof.verify(&cfg_timeout);
    assert!(
        report.is_unknown(),
        "expected timeout unknown, got {report:?}"
    );
    assert!(
        report.elapsed_ms < 2_000,
        "timeout did not kill child promptly: {}ms",
        report.elapsed_ms
    );
    match report.outcome {
        SmtOutcome::Unknown { reason, .. } => {
            assert!(
                reason.contains("timed out"),
                "expected timeout reason, got: {reason}"
            );
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    // 4. Mock `unknown` -> Unknown
    let cfg_unknown = SmtConfig {
        backend: SmtBackend::Custom {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "cat >/dev/null; echo unknown".to_string()],
        },
        timeout_ms: 2_000,
        ..SmtConfig::default()
    };
    let report = proof.verify(&cfg_unknown);
    assert!(report.is_unknown());
}
