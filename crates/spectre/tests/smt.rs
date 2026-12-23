#![cfg(feature = "smt")]

use std::collections::BTreeMap;

use spectre::smt::backend::{BuiltIn, SmtBackend, Z3, solve_via_smtlib_command};
use spectre::smt::{SmtConfig, SmtOutcome, SmtProof, SmtReport, SymInt};

const BILLION: i128 = 1_000_000_000;

#[test]
fn proves_billion_order_bound_via_interval_refinement() {
    let orders = SymInt::var("orders");
    let next_orders = SymInt::ite(orders.lt(BILLION), &orders + 1, &orders);

    let proof = SmtProof::new()
        .var("orders", 0, BILLION)
        .init(orders.eq(0))
        .invariant("orders_in_bounds", orders.ge(0).and(orders.le(BILLION)))
        .transition_always("add_order", [("orders", next_orders)]);

    let report = proof.verify::<BuiltIn>();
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
    let buggy_next = SymInt::ite(orders.lt(BILLION), &orders + 2, &orders);

    let proof = SmtProof::new()
        .var("orders", 0, BILLION)
        .init(orders.eq(0))
        .invariant("orders_in_bounds", orders.ge(0).and(orders.le(BILLION)))
        .transition_always("add_two", [("orders", buggy_next)]);

    let report = proof.verify::<BuiltIn>();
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
        .init(balance.eq(-5))
        .invariant("non_negative", balance.ge(0));

    let report = proof.verify::<BuiltIn>();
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
fn proves_declared_bounds_as_implicit_invariants_step_and_base() {
    let x = SymInt::var("x");

    // Step soundness regression: var("x", 0, 10), init x == 0, unguarded x := x + 1,
    // invariant x != 12 MUST NOT be proved — x = 10 -> 11 violates implicit `bounds:x`.
    let step_proof = SmtProof::new()
        .var("x", 0, 10)
        .init(x.eq(0))
        .invariant("not_twelve", x.ne(12))
        .transition_always("inc", [("x", &x + 1)]);

    let step_report = step_proof.verify::<BuiltIn>();
    assert!(
        step_report.is_counterexample(),
        "expected bounds:x counterexample, got {step_report:?}"
    );
    match step_report.outcome {
        SmtOutcome::Counterexample {
            phase,
            invariant,
            values,
            ..
        } => {
            assert_eq!(phase, "step:inc");
            assert_eq!(invariant, "bounds:x");
            assert_eq!(values.get("x"), Some(&10));
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    // Base soundness regression: init violates declared var bounds.
    let base_proof = SmtProof::new()
        .var("x", 0, 10)
        .init(x.eq(11))
        .invariant("not_twelve", x.ne(12));
    let base_report = base_proof.verify::<BuiltIn>();
    assert!(
        base_report.is_counterexample(),
        "expected base bounds:x counterexample, got {base_report:?}"
    );
    match base_report.outcome {
        SmtOutcome::Counterexample {
            phase,
            invariant,
            values,
            ..
        } => {
            assert_eq!(phase, "base");
            assert_eq!(invariant, "bounds:x");
            assert_eq!(values.get("x"), Some(&11));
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
        .init(x.eq(-5).and(y.eq(0)))
        .invariant("sum_bound", (&x + &y).ge(-5))
        .transition("inc_x", x.lt(10), [("x", SymInt::min(&x + 1, 10))]);

    let base_smt = linear.to_smtlib2_base();
    assert!(base_smt.contains("(set-logic QF_LIA)"));
    assert!(base_smt.contains("(declare-const |x| Int)"));
    assert!(base_smt.contains("(declare-const |y| Int)"));
    assert!(base_smt.contains("(- 5)"));
    assert!(base_smt.contains("(check-sat)"));
    assert!(base_smt.contains("(get-model)"));

    let step_smt = linear.to_smtlib2_step(0);
    assert!(step_smt.contains("(set-logic QF_LIA)"));
    assert!(step_smt.contains("(declare-const |__spectre_next_0_x| Int)"));
    assert!(step_smt.contains("(declare-const |__spectre_next_1_y| Int)"));
    assert!(step_smt.contains("(assert (= |__spectre_next_1_y| |y|))"));
    assert!(step_smt.contains("(check-sat)"));

    // User variable named `a__next` does not collide with internal next-state symbols.
    let a = SymInt::var("a");
    let a_next = SymInt::var("a__next");
    let collision_proof = SmtProof::new()
        .var("a", 0, 10)
        .var("a__next", 0, 10)
        .init(a.eq(0).and(a_next.eq(0)))
        .invariant("ok", a.ge(0))
        .transition("step", a.lt(10), [("a", &a + 1)]);
    let col_smt = collision_proof.to_smtlib2_step(0);
    assert!(col_smt.contains("(declare-const |a| Int)"));
    assert!(col_smt.contains("(declare-const |a__next| Int)"));
    assert!(col_smt.contains("(declare-const |__spectre_next_0_a| Int)"));
    assert!(col_smt.contains("(declare-const |__spectre_next_1_a__next| Int)"));

    // Non-linear multiplication switches logic to QF_NIA.
    let nonlinear = SmtProof::new()
        .unbounded_var("x")
        .unbounded_var("y")
        .init(x.eq(2).and(y.eq(3)))
        .invariant("prod_pos", (&x * &y).ge(0));
    assert!(nonlinear.to_smtlib2_base().contains("(set-logic QF_NIA)"));
}

#[test]
fn rejects_undeclared_invalid_and_duplicate_variables() {
    let orders = SymInt::var("orders");

    // Typo "order" instead of "orders" in transition update MUST NOT return Proved.
    let typo_proof = SmtProof::new()
        .var("orders", 0, 10)
        .init(orders.eq(0))
        .invariant("orders_in_bounds", orders.ge(0).and(orders.le(10)))
        .transition_always("add_order", [("order", &orders + 1)]);
    let report = typo_proof.verify::<BuiltIn>();
    assert!(report.is_unknown(), "expected Unknown, got {report:?}");
    match report.outcome {
        SmtOutcome::Unknown { reason, .. } => {
            assert!(
                reason.contains("undeclared variable") && reason.contains("order"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    // Invalid variable names (empty, contains '|' or '\\') rejected.
    for bad in ["", "a|b", r"a\b"] {
        let p = SmtProof::new()
            .var(bad, 0, 10)
            .init(SymInt::var(bad).eq(0))
            .invariant("ok", SymInt::var(bad).ge(0));
        let r = p.verify::<BuiltIn>();
        assert!(r.is_unknown(), "expected Unknown for '{bad}', got {r:?}");
    }

    // Duplicate variable declaration rejected.
    let dup = SmtProof::new()
        .var("x", 0, 10)
        .var("x", 0, 20)
        .init(SymInt::var("x").eq(0))
        .invariant("ok", SymInt::var("x").ge(0));
    let r = dup.verify::<BuiltIn>();
    assert!(r.is_unknown(), "expected Unknown for duplicate, got {r:?}");
    match r.outcome {
        SmtOutcome::Unknown { reason, .. } => {
            assert!(reason.contains("duplicate"), "unexpected reason: {reason}");
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
}

#[test]
fn deep_ast_returns_unknown_without_stack_overflow() {
    let x = SymInt::var("x");
    let mut expr = x.clone();
    for _ in 0..6_000 {
        expr = expr + 1;
    }

    let proof = SmtProof::new()
        .var("x", 0, 10)
        .init(x.eq(0))
        .invariant("deep", expr.ge(0));

    let report = proof.verify::<BuiltIn>();
    assert!(report.is_unknown(), "expected Unknown, got {report:?}");
    match report.outcome {
        SmtOutcome::Unknown { reason, .. } => {
            assert!(
                reason.contains("depth"),
                "expected depth error, got: {reason}"
            );
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
}

#[test]
fn extreme_i128_bounds_do_not_panic_or_unsoundly_saturate() {
    let x = SymInt::var("x");
    let proof = SmtProof::new()
        .var("x", i128::MIN, i128::MAX)
        .init(x.eq(0))
        .invariant("bounded", x.ge(i128::MIN).and(x.le(i128::MAX)))
        .transition_always("add_one", [("x", &x + 1)]);

    // Must not panic in debug or release builds, and must NOT falsely prove
    // x + 1 <= i128::MAX over mathematical Int when x can be i128::MAX.
    let report = proof.verify::<BuiltIn>();
    assert!(
        !report.is_proved(),
        "overflowing i128::MAX + 1 must not be falsely proved: {report:?}"
    );
}

#[test]
fn enforces_zero_timeout_in_stage1_and_stage2() {
    let orders = SymInt::var("orders");
    let proof = SmtProof::new()
        .var("orders", 0, BILLION)
        .init(orders.eq(0))
        .invariant("orders_in_bounds", orders.ge(0).and(orders.le(BILLION)))
        .transition_always(
            "add_order",
            [(
                "orders",
                SymInt::ite(orders.lt(BILLION), &orders + 1, &orders),
            )],
        );

    let cfg = SmtConfig::default().with_timeout_ms(0);

    let report = proof.verify_with(&BuiltIn, cfg);
    assert!(
        report.is_unknown(),
        "expected timeout Unknown, got {report:?}"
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
        .init(x.eq(0).and(y.eq(10)))
        .invariant("conservation", (&x + &y).eq(10))
        .transition(
            "transfer",
            x.lt(100).and(y.gt(-100)),
            [("x", &x + 1), ("y", &y - 1)],
        )
}

#[test]
fn built_in_returns_unknown_on_relational_invariant() {
    let proof = relational_conservation_proof();
    let report = proof.verify::<BuiltIn>();
    assert!(report.is_unknown(), "expected unknown, got {report:?}");
    match report.outcome {
        SmtOutcome::Unknown {
            phase,
            invariant,
            reason,
        } => {
            assert_eq!(phase, "step:transfer");
            assert_eq!(invariant, "conservation");
            assert!(reason.contains("BuiltIn"));
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
}

#[cfg(unix)]
struct MockSolverScript {
    path: std::path::PathBuf,
}

#[cfg(unix)]
impl MockSolverScript {
    fn new(label: &str, body: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicUsize, Ordering};

        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("spectre_mock_z3_{label}_{pid}_{id}.sh"));
        let script = format!("#!/bin/sh\n{body}\n");
        std::fs::write(&path, script).expect("write mock solver script");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod mock solver script");
        Self { path }
    }

    fn path_str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

#[cfg(unix)]
impl Drop for MockSolverScript {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(unix)]
#[test]
fn z3_backend_unsat_sat_negative_model_timeout_and_grandchild_pipe() {
    let proof = relational_conservation_proof();

    // 1. Mock `unsat` -> Proved via "z3"
    let unsat_script = MockSolverScript::new("unsat", "cat >/dev/null; echo unsat");
    let report = proof.verify_with(
        &Z3::with_binary(unsat_script.path_str()),
        SmtConfig::default().with_timeout_ms(2_000),
    );
    assert_eq!(report.outcome, SmtOutcome::Proved { method: "z3" });

    // 2. Mock `sat` with negative model `(- 5)` and quoted symbol `|y|` -> Counterexample
    let sat_script = MockSolverScript::new(
        "sat",
        r#"cat >/dev/null
printf 'sat\n(model\n  (define-fun x () Int (- 5))\n  (define-fun |y| () Int 15)\n  (define-fun |__spectre_next_0_x| () Int (- 4))\n)\n'"#,
    );
    let report = proof.verify_with(
        &Z3::with_binary(sat_script.path_str()),
        SmtConfig::default().with_timeout_ms(2_000),
    );
    let expected_vals = BTreeMap::from([("x".to_string(), -5_i128), ("y".to_string(), 15_i128)]);
    assert_eq!(
        report.outcome,
        SmtOutcome::Counterexample {
            phase: "step:transfer".to_string(),
            invariant: "conservation".to_string(),
            values: expected_vals,
            method: "z3",
        }
    );

    // 3. Mock timeout -> Unknown with timeout reason, killed promptly
    let timeout_script = MockSolverScript::new("timeout", "cat >/dev/null; sleep 5; echo unsat");
    let report = proof.verify_with(
        &Z3::with_binary(timeout_script.path_str()),
        SmtConfig::default().with_timeout_ms(100),
    );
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

    // 4. Grandchild holding stdout pipe open after child exits must NOT block past deadline.
    let grandchild_script =
        MockSolverScript::new("grandchild", "sleep 3 & cat >/dev/null; echo unknown");
    let report = proof.verify_with(
        &Z3::with_binary(grandchild_script.path_str()),
        SmtConfig::default().with_timeout_ms(250),
    );
    assert!(
        report.is_unknown(),
        "expected unknown on grandchild pipe timeout, got {report:?}"
    );
    assert!(
        report.elapsed_ms < 1_000,
        "grandchild holding stdout blocked past timeout: {}ms",
        report.elapsed_ms
    );

    // 5. Mock `unknown` -> Unknown
    let unknown_script = MockSolverScript::new("unknown", "cat >/dev/null; echo unknown");
    let report = proof.verify_with(
        &Z3::with_binary(unknown_script.path_str()),
        SmtConfig::default().with_timeout_ms(2_000),
    );
    assert!(report.is_unknown());

    // 6. Custom SmtBackend using `solve_via_smtlib_command` helper
    struct CustomMockBackend {
        bin: String,
    }
    impl SmtBackend for CustomMockBackend {
        fn name(&self) -> &'static str {
            "custom-mock"
        }

        fn solve(&self, proof: &SmtProof, config: &SmtConfig) -> SmtReport {
            solve_via_smtlib_command(self.name(), &self.bin, &[], proof, config)
        }
    }
    let custom = CustomMockBackend {
        bin: unsat_script.path_str(),
    };
    let report = proof.verify_with(&custom, SmtConfig::default().with_timeout_ms(2_000));
    assert_eq!(
        report.outcome,
        SmtOutcome::Proved {
            method: "custom-mock"
        }
    );
}

#[test]
fn missing_z3_binary_returns_unknown_cleanly() {
    let proof = relational_conservation_proof();
    let report = proof.verify_with(
        &Z3::with_binary("/nonexistent/spectre-missing-z3-binary"),
        SmtConfig::default(),
    );
    assert!(
        report.is_unknown(),
        "expected Unknown for missing binary, got {report:?}"
    );
}

#[test]
fn smt_report_unified_formatters_proved_counterexample_and_unknown() {
    // 1. Proved report
    let orders = SymInt::var("orders");
    let proved_proof = SmtProof::new()
        .var("orders", 0, 1_000_000_000)
        .init(orders.eq(0))
        .invariant(
            "orders_in_bounds",
            orders.ge(0).and(orders.le(1_000_000_000)),
        )
        .transition_always(
            "add_order",
            [(
                "orders",
                SymInt::ite(orders.lt(1_000_000_000), &orders + 1, &orders),
            )],
        );
    let proved = proved_proof.verify::<BuiltIn>();
    assert!(proved.is_proved());
    let expected_proved_pretty = format!(
        "ok[smt]: proved via interval-refinement ({} queries)",
        proved.obligations_checked
    );
    assert_eq!(proved.format_pretty(), expected_proved_pretty);
    assert_eq!(proved.to_string(), proved.format_pretty());
    assert_eq!(
        proved.format_compact(),
        format!(
            "PASS [smt] proved via interval-refinement ({} queries)",
            proved.obligations_checked
        )
    );
    assert_eq!(
        proved.format_json(),
        format!(
            "{{\"status\":\"proved\",\"method\":\"interval-refinement\",\"queries_run\":{}}}",
            proved.obligations_checked
        )
    );

    // 2. Counterexample report (real boundary refuter check)
    let buggy_proof = SmtProof::new()
        .var("x", 0, 10)
        .init(SymInt::var("x").eq(0))
        .invariant("x_max", SymInt::var("x").le(10))
        .transition_always("inc", [("x", SymInt::var("x") + 1)]);
    let cex = buggy_proof.verify::<BuiltIn>();
    assert!(cex.is_counterexample());
    let cex_pretty = cex.format_pretty();
    assert_eq!(cex.to_string(), cex_pretty);
    assert!(cex_pretty.starts_with("error[smt]: "));
    assert!(cex_pretty.contains("\n  = phase: step:inc\n"));
    assert!(cex_pretty.contains("\n  = method: heuristic-boundary\n"));
    assert!(cex_pretty.contains("\n  = counterexample:\n      x = 10\n"));
    assert!(cex_pretty.ends_with(&format!(
        "\n  = note: {} queries run (step counterexamples witness failed induction)",
        cex.obligations_checked
    )));
    assert!(
        cex.format_compact().contains("FAIL [smt] ")
            && cex
                .format_compact()
                .contains("(step:inc): x=10 [method=heuristic-boundary]")
    );
    let cex_json = cex.format_json();
    assert!(cex_json.starts_with("{\"status\":\"counterexample\",\"phase\":\"step:inc\""));
    assert!(cex_json.contains("\"values\":{\"x\":10}"));
    assert!(cex_json.ends_with(&format!(",\"queries_run\":{}}}", cex.obligations_checked)));
}

#[test]
fn contradictory_init_fails_fast_as_vacuous() {
    // 1. Contradictory range bounds: x > 5 && x < 3
    let x = SymInt::var("x");
    let p1 = SmtProof::new()
        .var("x", 0, 100)
        .init(x.gt(5).and(x.lt(3)))
        .invariant("impossible", x.eq(999));
    let r1 = p1.verify::<BuiltIn>();
    assert!(
        r1.is_vacuous(),
        "expected Vacuous for x > 5 && x < 3, got {r1:?}"
    );
    assert!(!r1.is_proved());
    assert!(
        r1.format_pretty()
            .contains("vacuous proof: initial constraints are contradictory / unsatisfiable")
    );
    assert!(r1.format_compact().starts_with("VACUOUS [smt] init: "));
    assert!(
        r1.format_json()
            .starts_with("{\"status\":\"vacuous\",\"phase\":\"init\"")
    );

    // 2. Contradictory equality: a == 1 && a == 2
    let a = SymInt::var("a");
    let p2 = SmtProof::new()
        .var("a", 0, 10)
        .init(a.eq(1))
        .init(a.eq(2))
        .invariant("always_false", a.lt(0));
    let r2 = p2.verify::<BuiltIn>();
    assert!(
        r2.is_vacuous(),
        "expected Vacuous for a == 1 && a == 2, got {r2:?}"
    );
    assert!(!r2.is_proved());

    // 3. Relational contradiction without single-variable interval collapse: x < y && y < x
    let y = SymInt::var("y");
    let p3 = SmtProof::new()
        .unbounded_var("x")
        .unbounded_var("y")
        .init(x.lt(&y).and(y.lt(&x)))
        .invariant("anything", x.eq(42));
    let r3 = p3.verify::<BuiltIn>();
    assert!(
        r3.is_vacuous(),
        "expected Vacuous for x < y && y < x, got {r3:?}"
    );
    assert!(!r3.is_proved());

    // 4. Valid proof still passes cleanly via `.assert_proved()` in <1ms.
    let valid = SmtProof::new()
        .var("x", 0, 10)
        .init(x.eq(0))
        .invariant("in_bounds", x.ge(0).and(x.le(10)))
        .transition("inc", x.lt(10), [("x", &x + 1)]);
    let ok = valid.verify::<BuiltIn>().assert_proved();
    assert!(ok.is_proved());
    assert!(ok.elapsed_ms < 100);
}

#[test]
#[should_panic(expected = "vacuous proof: initial constraints are contradictory / unsatisfiable")]
fn assert_proved_panics_loudly_on_vacuous_init() {
    let x = SymInt::var("x");
    SmtProof::new()
        .var("x", 0, 10)
        .init(x.gt(5).and(x.lt(3)))
        .invariant("vacuous", x.eq(999))
        .verify::<BuiltIn>()
        .assert_proved();
}

#[test]
fn satisfiable_large_domain_init_returns_unknown_not_vacuous() {
    // Unique solution is (a = 444444, b = 333333), which bounded heuristic probing
    // will not hit; without an external solver this MUST return `Unknown`, never `Vacuous`.
    let a = SymInt::var("a");
    let b = SymInt::var("b");
    let report = SmtProof::new()
        .var("a", 0, 1_000_000)
        .var("b", 0, 1_000_000)
        .init((&a + &b).eq(777_777).and((&a - &b).eq(111_111)))
        .invariant("sum_positive", (&a + &b).gt(0))
        .verify::<BuiltIn>();
    assert!(
        report.is_unknown(),
        "expected Unknown (not Vacuous) for satisfiable large-domain init without external solver, got {report:?}"
    );
    assert!(
        !report.is_vacuous(),
        "must not falsely report Vacuous on satisfiable init constraints"
    );
    assert!(!report.is_proved());
}

#[test]
fn inverted_var_bounds_return_vacuous() {
    let a = SymInt::var("a");
    let report = SmtProof::new()
        .var("a", 10, 0)
        .init(a.eq(5))
        .invariant("non_neg", a.ge(0))
        .verify::<BuiltIn>();
    assert!(
        report.is_vacuous(),
        "expected Vacuous for inverted bounds var(\"a\", 10, 0), got {report:?}"
    );
    assert!(!report.is_proved());

    // Also without explicit init constraints: empty domain must still be Vacuous.
    let report_no_init = SmtProof::new()
        .var("a", 10, 0)
        .invariant("non_neg", a.ge(0))
        .verify::<BuiltIn>();
    assert!(
        report_no_init.is_vacuous(),
        "expected Vacuous for inverted bounds without init, got {report_no_init:?}"
    );
}

#[test]
fn zero_invariant_proof_does_not_report_proved() {
    let x = SymInt::var("x");
    let report = SmtProof::new()
        .var("x", 0, 10)
        .init(x.eq(0))
        .verify::<BuiltIn>();
    assert!(
        !report.is_proved(),
        "0-invariant proof must NOT report Proved, got {report:?}"
    );
    assert!(
        report.is_vacuous(),
        "expected Vacuous for 0-invariant proof, got {report:?}"
    );
}

#[test]
fn deeply_nested_implies_respects_timeout_and_budget_without_hanging() {
    let x = SymInt::var("x");
    // Build 28 nested implications where each antecedent genuinely refines `x`
    // (`x >= i => ...`) and the innermost consequent `x - x == 0` is a tautology
    // (so Stage 1 cannot refute it) yet evaluates to `Unknown` under interval
    // arithmetic, which previously triggered O(2^28) recursion in Stage 2.
    let mut expr = (&x - &x).eq(0);
    for i in (1..=28_i128).rev() {
        expr = x.ge(i).implies(expr);
    }

    let proof = SmtProof::new()
        .var("x", 0, 100)
        .init(x.eq(0))
        .invariant("deep_implies", expr)
        .transition("inc", x.lt(100), [("x", &x + 1)]);

    let cfg = SmtConfig::default().with_timeout_ms(200);
    let start = std::time::Instant::now();
    let report = proof.verify_with(&BuiltIn, cfg);
    let elapsed = start.elapsed();

    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "deeply nested implies took too long: {elapsed:?}"
    );
    assert!(
        report.is_unknown(),
        "expected Unknown (not hang or false Proved), got {report:?}"
    );
}

#[test]
fn deeply_nested_min_and_max_produce_linear_size_smtlib() {
    let x = SymInt::var("x");
    let mut min_expr = x.clone();
    let mut max_expr = x.clone();
    for i in 1..=22_i128 {
        min_expr = SymInt::min(min_expr, i);
        max_expr = SymInt::max(max_expr, -i);
    }

    let proof = SmtProof::new()
        .var("x", -100, 100)
        .init(x.eq(0))
        .invariant("bounds_ok", min_expr.le(100).and(max_expr.ge(-100)))
        .transition("step", x.lt(100), [("x", SymInt::min(&x + 1, 100))]);

    let base_smt = proof.to_smtlib2_base();
    let step_smt = proof.to_smtlib2_step(0);

    assert!(
        base_smt.len() < 50_000,
        "base SMT-LIB blew up to {} bytes (expected < 50 KB)",
        base_smt.len()
    );
    assert!(
        step_smt.len() < 50_000,
        "step SMT-LIB blew up to {} bytes (expected < 50 KB)",
        step_smt.len()
    );
    assert!(
        base_smt.contains("(let ("),
        "expected let-bindings in nested min/max SMT-LIB:\n{base_smt}"
    );
}

#[test]
fn smtlib_min_max_temps_never_collide_with_declared_variable_names() {
    let x = SymInt::var("x");
    let t0 = SymInt::var("_t0");
    let spectre_tmp = SymInt::var("__spectre_tmp_0");

    let proof = SmtProof::new()
        .var("x", 0, 10)
        .var("_t0", 0, 10)
        .var("__spectre_tmp_0", 0, 10)
        .init(x.eq(0).and(t0.eq(5)).and(spectre_tmp.eq(3)))
        .invariant(
            "max_stays_bounded",
            SymInt::max(&x + 1, &t0)
                .ge(0)
                .and(SymInt::min(&spectre_tmp + 1, &t0).le(10)),
        )
        .transition("step", x.lt(10), [("x", SymInt::max(&x + 1, &t0))]);

    let base_smt = proof.to_smtlib2_base();
    let step_smt = proof.to_smtlib2_step(0);

    for (label, script) in [("base", &base_smt), ("step", &step_smt)] {
        assert!(
            script.contains("(let ("),
            "{label} SMT-LIB should contain let-bindings:\n{script}"
        );
        assert!(
            !script.contains("(let ((_t0 "),
            "{label} SMT-LIB let-binding collided with declared variable `_t0`:\n{script}"
        );
        assert!(
            !script.contains("(let ((__spectre_tmp_0 "),
            "{label} SMT-LIB let-binding collided with declared variable `__spectre_tmp_0`:\n{script}"
        );
        assert!(
            script.contains("(let ((__spectre_tmp__0 "),
            "{label} SMT-LIB should use collision-free temporary prefix `__spectre_tmp__`:\n{script}"
        );
    }
}

#[test]
fn smtlib_folds_constant_int_subexpressions_for_qf_lia() {
    let x = SymInt::var("x");
    let coeff = SymInt::constant(2) + SymInt::constant(1);
    let proof = SmtProof::new()
        .var("x", 0, 10)
        .init(x.eq(0))
        .invariant("linear_mul", (&coeff * &x).eq(&x + &x + &x))
        .transition("step", x.lt(10), [("x", &x + 1)]);

    let base_smt = proof.to_smtlib2_base();
    let step_smt = proof.to_smtlib2_step(0);

    for (label, script) in [("base", &base_smt), ("step", &step_smt)] {
        assert!(
            script.contains("(set-logic QF_LIA)"),
            "{label} SMT-LIB should stay QF_LIA:\n{script}"
        );
        assert!(
            script.contains("(* 3 |x|)"),
            "{label} SMT-LIB should constant-fold (2 + 1) * x to (* 3 |x|):\n{script}"
        );
        assert!(
            !script.contains("(+ 2 1)"),
            "{label} SMT-LIB should not leave unfolded (+ 2 1):\n{script}"
        );
    }
}

#[cfg(unix)]
#[test]
fn external_solver_error_line_is_reported_in_full() {
    let x = SymInt::var("x");
    let y = SymInt::var("y");
    // Relational tautology that Stage 2 interval refinement leaves Unknown so Stage 3 runs.
    let proof = SmtProof::new()
        .var("x", -100, 100)
        .var("y", -100, 100)
        .init(x.ge(-100).and(x.le(100)).and(x.eq(&y)))
        .invariant("eq_sum", (&x + &y).eq(&y + &x));

    let err_script = MockSolverScript::new(
        "err",
        r#"cat >/dev/null; printf '(error "line 7 column 12: synthetic solver error")\n'"#,
    );
    let report = proof.verify_with(
        &Z3::with_binary(err_script.path_str()),
        SmtConfig::default(),
    );
    match &report.outcome {
        SmtOutcome::Unknown { reason, .. } => {
            assert!(
                reason.contains("line 7 column 12: synthetic solver error"),
                "expected full solver error line, got: {reason}"
            );
        }
        other => panic!("expected Unknown with full solver error line, got: {other:?}"),
    }
}
