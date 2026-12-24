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
        "\n  = note: {} queries run (inductive step failed: pre-state may be unreachable unless constrained by an auxiliary invariant)",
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

    // 4. Valid proof still passes cleanly via `.assert_ok()` in <1ms.
    let valid = SmtProof::new()
        .var("x", 0, 10)
        .init(x.eq(0))
        .invariant("in_bounds", x.ge(0).and(x.le(10)))
        .transition("inc", x.lt(10), [("x", &x + 1)]);
    let ok = valid.verify::<BuiltIn>().assert_ok();
    assert!(ok.is_proved());
    assert!(ok.elapsed_ms < 100);
}

#[test]
#[should_panic(expected = "vacuous proof: initial constraints are contradictory / unsatisfiable")]
fn assert_ok_panics_loudly_on_vacuous_init() {
    let x = SymInt::var("x");
    SmtProof::new()
        .var("x", 0, 10)
        .init(x.gt(5).and(x.lt(3)))
        .invariant("vacuous", x.eq(999))
        .verify::<BuiltIn>()
        .assert_ok();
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

#[test]
fn div_and_mod_smtlib_interval_soundness_and_div_by_zero_safety() {
    let x = SymInt::var("x");
    let bucket = SymInt::var("bucket");

    // 1. Positive constant divisor: BuiltIn interval arithmetic soundly proves bounds.
    let bucket_proof = SmtProof::new()
        .var("bucket", 0, 7)
        .var("x", 0, 999)
        .init(bucket.eq(0).and(x.eq(0)))
        .invariant("bucket_in_range", bucket.ge(0).and(bucket.lt(8)))
        .invariant("quot_bounded", x.div(100).ge(0).and(x.div(100).le(9)))
        .transition(
            "advance",
            x.lt(999),
            [("bucket", (&bucket + 3).rem(8)), ("x", &x + 1)],
        );

    let base_smt = bucket_proof.to_smtlib2_base();
    let step_smt = bucket_proof.to_smtlib2_step(0);
    assert!(
        base_smt.contains("(div |x| 100)") && step_smt.contains("(mod (+ |bucket| 3) 8)"),
        "expected Euclidean (div ...) and (mod ...) in SMT-LIB2:\nbase:\n{base_smt}\nstep:\n{step_smt}"
    );
    assert!(
        base_smt.contains("(set-logic QF_LIA)") && step_smt.contains("(set-logic QF_LIA)"),
        "positive constant div/mod should stay QF_LIA:\nbase:\n{base_smt}\nstep:\n{step_smt}"
    );
    bucket_proof.verify::<BuiltIn>().assert_ok();

    // 2. Division by zero & variable divisor: must NEVER panic in Stage 1/2
    //    and must NEVER unsoundly prove under BuiltIn.
    let y = SymInt::var("y");
    let div_zero_proof = SmtProof::new()
        .var("x", -10, 10)
        .var("y", -5, 5)
        .init(x.eq(7).and(y.eq(0)))
        .invariant("div_by_zero_claim", x.div(&y).eq(0))
        .transition(
            "noop",
            spectre::smt::SymBool::constant(true),
            [("x", x.clone())],
        );

    let report = div_zero_proof.verify::<BuiltIn>();
    assert!(
        !report.is_proved(),
        "division by variable/zero must never be unsoundly proved: {report:?}"
    );

    // 3. Negative dividend Euclidean semantics in Stage 1 concrete evaluator:
    //    (-7).div_euclid(3) == -3, (-7).rem_euclid(3) == 2.
    let neg_euclid_bug = SmtProof::new()
        .var("x", -10, 10)
        .init(x.eq(-7))
        .invariant("wrong_trunc_div", x.div(3).eq(-2));
    let cex = neg_euclid_bug.verify::<BuiltIn>();
    assert!(
        cex.is_counterexample(),
        "Euclidean (-7) div 3 is -3, not -2; expected counterexample, got {cex:?}"
    );
    assert!(!cex.is_inductive_step());

    let neg_mod_bug = SmtProof::new()
        .var("x", -10, 10)
        .init(x.eq(-7))
        .invariant("wrong_trunc_mod", x.rem(3).eq(-1));
    let cex_mod = neg_mod_bug.verify::<BuiltIn>();
    assert!(
        cex_mod.is_counterexample(),
        "Euclidean (-7) mod 3 is 2, not -1; expected counterexample, got {cex_mod:?}"
    );
}

#[test]
fn div_mod_and_transition_params_proved_by_z3_and_cvc5() {
    use spectre::smt::backend::Cvc5;

    let sender = SymInt::var("sender");
    let recipient = SymInt::var("recipient");
    let treasury = SymInt::var("treasury");
    let amt = SymInt::var("amt");
    let fee = (&amt * 30).div(10_000);
    let net = &amt - &fee;

    // 30 bps fee transfer with `amt` as a per-transition event parameter (NOT a state var!).
    let fee_proof = SmtProof::new()
        .var("sender", 0, 1_000_000)
        .var("recipient", 0, 1_000_000)
        .var("treasury", 0, 1_000_000)
        .init(
            sender
                .eq(1_000_000)
                .and(recipient.eq(0))
                .and(treasury.eq(0)),
        )
        .invariant(
            "total_supply_conserved",
            (&sender + &recipient + &treasury).eq(1_000_000),
        )
        .invariant("fee_non_negative", treasury.ge(0))
        .transition_with_params(
            "pay_with_fee",
            [("amt", Some((1, 1_000_000)))],
            sender.ge(&amt),
            [
                ("sender", &sender - &amt),
                ("recipient", &recipient + &net),
                ("treasury", &treasury + &fee),
            ],
        )
        .transition_with_params(
            "refund_unbounded",
            [("delta", None)],
            SymInt::var("delta")
                .gt(0)
                .and(recipient.ge(SymInt::var("delta"))),
            [
                ("recipient", &recipient - SymInt::var("delta")),
                ("sender", &sender + SymInt::var("delta")),
            ],
        );

    // Base query must NOT declare `amt` or `delta`; step queries declare only their own param.
    let base_smt = fee_proof.to_smtlib2_base();
    assert!(
        !base_smt.contains("|amt|"),
        "base query leaked param amt:\n{base_smt}"
    );
    assert!(
        !base_smt.contains("|delta|"),
        "base query leaked param delta:\n{base_smt}"
    );

    let step0_smt = fee_proof.to_smtlib2_step(0);
    assert!(step0_smt.contains("(declare-const |amt| Int)"));
    assert!(!step0_smt.contains("|delta|"));

    let step1_smt = fee_proof.to_smtlib2_step(1);
    assert!(step1_smt.contains("(declare-const |delta| Int)"));
    assert!(!step1_smt.contains("|amt|"));

    let z3 = Z3::ensure_installed().expect("Z3 available");
    let z3_report = fee_proof.verify_with(&z3, SmtConfig::default()).assert_ok();
    assert_eq!(z3_report.outcome, SmtOutcome::Proved { method: "z3" });

    let cvc5 = Cvc5::ensure_installed().expect("cvc5 available");
    let cvc5_report = fee_proof
        .verify_with(&cvc5, SmtConfig::default())
        .assert_ok();
    assert_eq!(cvc5_report.outcome, SmtOutcome::Proved { method: "cvc5" });

    // Buggy transition with param: counterexample must include `amt` and flag `is_inductive_step()`.
    let buggy = SmtProof::new()
        .var("sender", 0, 1_000_000)
        .var("recipient", 0, 1_000_000)
        .init(sender.eq(1_000_000).and(recipient.eq(0)))
        .invariant("conserved", (&sender + &recipient).eq(1_000_000))
        .transition_with_params(
            "buggy_transfer",
            [("amt", Some((1, 100)))],
            sender.ge(&amt),
            [
                ("sender", &sender - &amt),
                ("recipient", &recipient + &amt + 1),
            ],
        );

    let cex = buggy.verify_with(&z3, SmtConfig::default());
    assert!(
        cex.is_counterexample(),
        "expected counterexample, got {cex:?}"
    );
    assert!(cex.is_inductive_step());
    assert!(cex.format_pretty().contains("inductive step failed"));
    assert!(cex.format_pretty().contains("auxiliary invariant"));
    if let SmtOutcome::Counterexample { values, .. } = &cex.outcome {
        assert!(
            values.contains_key("amt"),
            "counterexample should report transition param `amt`: {values:?}"
        );
    }
}

#[test]
fn transition_param_validation_rejects_collisions_duplicates_and_leaks() {
    let x = SymInt::var("x");
    let amt = SymInt::var("amt");

    // 1. Param collides with state variable
    let collision = SmtProof::new()
        .var("x", 0, 10)
        .init(x.eq(0))
        .invariant("ok", x.ge(0))
        .transition_with_params("t", [("x", Some((1, 5)))], x.ge(0), [("x", &x + 1)]);
    assert!(collision.verify::<BuiltIn>().is_unknown());

    // 2. Duplicate param in same transition
    let dup = SmtProof::new()
        .var("x", 0, 10)
        .init(x.eq(0))
        .invariant("ok", x.ge(0))
        .transition_with_params(
            "t",
            [("amt", Some((1, 5))), ("amt", Some((1, 5)))],
            amt.gt(0),
            [("x", &x + &amt)],
        );
    assert!(dup.verify::<BuiltIn>().is_unknown());

    // 3. Updating a transition param
    let upd_param = SmtProof::new()
        .var("x", 0, 10)
        .init(x.eq(0))
        .invariant("ok", x.ge(0))
        .transition_with_params("t", [("amt", Some((1, 5)))], amt.gt(0), [("amt", &amt + 1)]);
    assert!(upd_param.verify::<BuiltIn>().is_unknown());

    // 4. Referencing a transition param in init or invariant
    let init_leak = SmtProof::new()
        .var("x", 0, 10)
        .init(x.eq(&amt))
        .invariant("ok", x.ge(0))
        .transition_with_params("t", [("amt", Some((1, 5)))], amt.gt(0), [("x", &x + &amt)]);
    assert!(init_leak.verify::<BuiltIn>().is_unknown());
}

#[cfg(unix)]
#[test]
fn persistent_solver_session_spawns_single_process_for_multi_obligation_proof() {
    let a = SymInt::var("a");
    let b = SymInt::var("b");
    let c = SymInt::var("c");

    // 3 transitions × 2 relational invariants = 6 unresolved obligations.
    let multi_proof = SmtProof::new()
        .var("a", 0, 1000)
        .var("b", 0, 1000)
        .var("c", 0, 1000)
        .init(a.eq(1000).and(b.eq(0)).and(c.eq(0)))
        .invariant("sum_eq", (&a + &b + &c).eq(1000))
        .invariant("ab_le", (&a + &b).le(1000))
        .transition("a_to_b", a.gt(0), [("a", &a - 1), ("b", &b + 1)])
        .transition("b_to_c", b.gt(0), [("b", &b - 1), ("c", &c + 1)])
        .transition("c_to_a", c.gt(0), [("c", &c - 1), ("a", &a + 1)]);

    let log_path = std::env::temp_dir().join(format!(
        "spectre_persistent_spawns_{}.log",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&log_path);

    let mock_interactive = MockSolverScript::new(
        "interactive_count",
        &format!(
            r#"echo $$ >> "{}"
while IFS= read -r line; do
  case "$line" in
    *"(check-sat)"*) echo "unsat" ;;
    *"(exit)"*) exit 0 ;;
  esac
done"#,
            log_path.display()
        ),
    );

    let report = multi_proof
        .verify_with(
            &Z3::with_binary(mock_interactive.path_str()),
            SmtConfig::default(),
        )
        .assert_ok();
    assert_eq!(report.outcome, SmtOutcome::Proved { method: "z3" });

    let spawns = std::fs::read_to_string(&log_path).expect("read spawn log");
    let _ = std::fs::remove_file(&log_path);
    let spawn_count = spawns.lines().filter(|l| !l.trim().is_empty()).count();
    assert_eq!(
        spawn_count, 1,
        "expected persistent solver session to spawn exactly 1 process for multi-obligation proof, got {spawn_count}"
    );

    // Also verify real Z3 and cvc5 discharge all 6 obligations via persistent sessions.
    use spectre::smt::backend::Cvc5;
    let z3 = Z3::ensure_installed().expect("Z3 available");
    multi_proof
        .verify_with(&z3, SmtConfig::default())
        .assert_ok();

    let cvc5 = Cvc5::ensure_installed().expect("cvc5 available");
    multi_proof
        .verify_with(&cvc5, SmtConfig::default())
        .assert_ok();
}

#[test]
fn div_by_zero_in_init_is_not_falsely_vacuous() {
    let x = SymInt::var("x");

    // 1. Short-circuiting Or over div-by-zero in a finite init domain must
    //    evaluate to Some(true), passing init-sat and proving cleanly.
    let or_init = SmtProof::new()
        .var("x", 0, 1)
        .init(x.ge(0).and(x.le(1)))
        .init(x.eq(0).or(x.div(0).eq(0)))
        .invariant("non_neg", x.ge(0));
    let report = or_init.verify::<BuiltIn>();
    assert!(
        !report.is_vacuous(),
        "satisfiable Or with div-by-zero arm must not be Vacuous: {report:?}"
    );
    report.assert_ok();

    // 2. Pure div-by-zero init over a small finite domain must NOT be falsely
    //    declared Vacuous by exhaustive enumeration (must preserve None as Unknown).
    let div_zero_init = SmtProof::new()
        .var("x", 0, 1)
        .init(x.ge(0).and(x.le(1)))
        .init(x.div(0).eq(0))
        .invariant("non_neg", x.ge(0));
    let builtin_rep = div_zero_init.verify::<BuiltIn>();
    assert!(
        !builtin_rep.is_vacuous(),
        "div-by-zero init must not be falsely declared Vacuous: {builtin_rep:?}"
    );
    assert!(
        builtin_rep.is_unknown(),
        "expected Unknown under BuiltIn for uninterpreted div-by-zero init, got {builtin_rep:?}"
    );
}

#[cfg(unix)]
#[test]
fn persistent_solver_drains_stderr_on_early_exit_and_enforces_timeout() {
    let a = SymInt::var("a");
    let b = SymInt::var("b");
    // 2 transitions × 1 relational invariant = 2 unresolved obligations -> persistent session.
    let multi_proof = SmtProof::new()
        .var("a", 0, 100)
        .var("b", 0, 100)
        .init(a.eq(100).and(b.eq(0)))
        .invariant("conserved", (&a + &b).eq(100))
        .transition("ab", a.gt(0), [("a", &a - 1), ("b", &b + 1)])
        .transition("ba", b.gt(0), [("b", &b - 1), ("a", &a + 1)]);

    // 1. Solver exits immediately with stderr diagnostic -> must surface stderr.
    let early_exit = MockSolverScript::new(
        "early_exit_stderr",
        r#"echo "synthetic persistent stderr failure" >&2; exit 1"#,
    );
    let rep = multi_proof.verify_with(
        &Z3::with_binary(early_exit.path_str()),
        SmtConfig::default().with_timeout_ms(2_000),
    );
    match &rep.outcome {
        SmtOutcome::Unknown { reason, .. } => {
            assert!(
                reason.contains("synthetic persistent stderr failure"),
                "expected drained stderr in diagnostic, got: {reason}"
            );
        }
        other => panic!("expected Unknown with stderr diagnostic, got {other:?}"),
    }

    // 2. Non-reading stalled solver -> must time out promptly and never hang in Drop.
    let stalled = MockSolverScript::new("stalled_solver", "sleep 30");
    let start = std::time::Instant::now();
    let timeout_rep = multi_proof.verify_with(
        &Z3::with_binary(stalled.path_str()),
        SmtConfig::default().with_timeout_ms(150),
    );
    let elapsed = start.elapsed();
    assert!(
        timeout_rep.is_unknown(),
        "expected Unknown timeout on stalled persistent solver, got {timeout_rep:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "stalled persistent solver exceeded deadline / blocked in Drop: {elapsed:?}"
    );
}

#[test]
fn smt_assume_constrains_init_and_steps_detects_vacuous_and_validates_vars() {
    let x = SymInt::var("x");
    let step = SymInt::var("step");

    // Without `.assume("step_bounded", ...)`, `step` could be up to 100 and break `x <= 10`.
    let without_assume = SmtProof::new()
        .var("x", 0, 10)
        .var("step", 0, 100)
        .init(x.eq(0))
        .invariant("x_in_range", x.ge(0).and(x.le(10)))
        .transition("bump", x.le(8), [("x", &x + &step)]);
    assert!(
        without_assume.verify::<BuiltIn>().is_counterexample(),
        "without assumption, step > 2 should refute x <= 10"
    );

    // With `.assume(...)`, `step <= 2` is conjoined into init and every transition step
    // without repeating it in every transition guard!
    let with_assume = SmtProof::new()
        .var("x", 0, 10)
        .var("step", 0, 100)
        .init(x.eq(0))
        .assume("step_small", step.ge(0).and(step.le(2)))
        .invariant("x_in_range", x.ge(0).and(x.le(10)))
        .transition("bump", x.le(8), [("x", &x + &step)])
        .transition("reset", x.gt(0), [("x", SymInt::constant(0))]);

    let rep = with_assume.verify::<BuiltIn>().assert_ok();
    assert_eq!(rep.assumptions(), &["step_small".to_string()]);
    assert!(
        rep.format_pretty().contains("Assumptions: step_small"),
        "expected Assumptions line in SMT pretty report:\n{}",
        rep.format_pretty()
    );
    assert!(
        rep.format_json()
            .contains("\"assumptions\":[\"step_small\"]")
    );
    assert!(with_assume.to_smtlib2_base().contains("(<= |step| 2)"));
    assert!(with_assume.to_smtlib2_step(0).contains("(<= |step| 2)"));

    // If `init ∧ assumptions` is unsatisfiable, SMT must report `Vacuous`.
    let vacuous_rep = SmtProof::new()
        .var("x", 0, 10)
        .init(x.eq(5))
        .assume("contradicts_init", x.gt(7))
        .invariant("non_neg", x.ge(0))
        .verify::<BuiltIn>();
    assert!(
        vacuous_rep.is_vacuous(),
        "expected Vacuous when init ∧ assumptions is unsat, got: {vacuous_rep:?}"
    );
    assert_eq!(vacuous_rep.assumptions(), &["contradicts_init".to_string()]);
    assert!(
        vacuous_rep
            .format_pretty()
            .contains("Assumptions: contradicts_init")
    );

    // Undeclared variable inside `.assume(...)` must be rejected by validation.
    let ghost = SymInt::var("ghost");
    let invalid_rep = SmtProof::new()
        .var("x", 0, 10)
        .init(x.eq(0))
        .assume("bad_var", ghost.ge(0))
        .invariant("non_neg", x.ge(0))
        .verify::<BuiltIn>();
    assert!(invalid_rep.is_unknown());
    assert_eq!(invalid_rep.assumptions(), &["bad_var".to_string()]);

    // Relational proof with Z3/cvc5 (when locally available) using `.assume(...)`.
    use spectre::smt::backend::Cvc5;
    let a = SymInt::var("a");
    let b = SymInt::var("b");
    let delta = SymInt::var("delta");
    let rel_proof = SmtProof::new()
        .var("a", 0, 1_000)
        .var("b", 0, 1_000)
        .var("delta", 0, 1_000)
        .init(a.eq(500).and(b.eq(500)))
        .assume("bounded_delta", delta.ge(1).and(delta.le(10)))
        .invariant("conserved", (&a + &b).eq(1_000))
        .transition("ab", a.ge(&delta), [("a", &a - &delta), ("b", &b + &delta)])
        .transition("ba", b.ge(&delta), [("b", &b - &delta), ("a", &a + &delta)]);

    assert!(rel_proof.to_smtlib2_step(0).contains("(<= |delta| 10)"));
    assert!(rel_proof.to_smtlib2_step(1).contains("(<= |delta| 10)"));

    if std::process::Command::new(Z3::default().binary())
        .arg("--version")
        .output()
        .is_ok()
    {
        let z3_rep = rel_proof.verify::<Z3>().assert_ok();
        assert_eq!(z3_rep.assumptions(), &["bounded_delta".to_string()]);
    }
    if std::process::Command::new(Cvc5::default().binary())
        .arg("--version")
        .output()
        .is_ok()
    {
        let cvc5_rep = rel_proof.verify::<Cvc5>().assert_ok();
        assert_eq!(cvc5_rep.assumptions(), &["bounded_delta".to_string()]);
    }
}

#[test]
fn bool_var_and_symbool_var_across_builtin_and_smtlib2() {
    use spectre::smt::{SymBool, backend::Cvc5};

    let active = SymBool::var("active");
    let count = SymInt::var("count");

    // 1. Sound proof using `bool_var` + `SymBool::var` proved by BuiltIn interval stage.
    let sound = SmtProof::new()
        .bool_var("active")
        .var("count", 0, 10)
        .init(active.not().and(count.eq(0)))
        .invariant("active_implies_pos", active.implies(count.ge(1)))
        .transition(
            "activate",
            active.not().and(count.lt(10)),
            [("active", SymInt::constant(1)), ("count", &count + 1)],
        )
        .transition(
            "deactivate",
            active.clone(),
            [
                ("active", SymInt::constant(0)),
                ("count", SymInt::constant(0)),
            ],
        );

    let report = sound.verify::<BuiltIn>().assert_ok();
    assert!(report.is_proved());

    // 2. SMT-LIB2 emission includes bool_var declaration, 0..=1 bounds, and (= |active| 1).
    let base_smt = sound.to_smtlib2_base();
    let step_smt = sound.to_smtlib2_step(0);
    assert!(base_smt.contains("(declare-const |active| Int)"));
    assert!(base_smt.contains("(>= |active| 0)"));
    assert!(base_smt.contains("(<= |active| 1)"));
    assert!(step_smt.contains("(= |active| 1)"));

    if std::process::Command::new(Z3::default().binary())
        .arg("--version")
        .output()
        .is_ok()
    {
        sound.verify::<Z3>().assert_ok();
    }
    if std::process::Command::new(Cvc5::default().binary())
        .arg("--version")
        .output()
        .is_ok()
    {
        sound.verify::<Cvc5>().assert_ok();
    }

    // 3. Buggy transition setting active=1 without incrementing count is refuted by BuiltIn probe.
    let buggy = SmtProof::new()
        .bool_var("active")
        .var("count", 0, 10)
        .init(active.not().and(count.eq(0)))
        .invariant("active_implies_pos", active.implies(count.ge(1)))
        .transition(
            "buggy_activate",
            active.not(),
            [("active", SymInt::constant(1))],
        );

    let refuted = buggy.verify::<BuiltIn>();
    assert!(
        refuted.is_counterexample(),
        "expected BuiltIn probe to refute buggy bool_var transition, got {refuted:?}"
    );
}

#[test]
fn smt_machine_types_work_in_actor_bfs_fuzz_system_and_smt_proof() {
    use spectre::smt::{self, SmtEnum, SmtEvent, SmtState, Symbolic};
    use spectre::verify::{Proof, RuleSet, VerifyConfig};
    use spectre::{Actor, HasPhase, Machine, Network, System, SystemContext, VerifyResultExt};

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, SmtEnum)]
    enum OrderPhase {
        Draft,
        Open,
        Closed,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
    struct OrderState {
        phase: smt::Enum<OrderPhase>,
        balance: smt::U64,
        reserved: smt::U64,
        frozen: smt::Bool,
    }

    impl HasPhase for OrderState {
        type Phase = OrderPhase;

        fn phase(&self) -> OrderPhase {
            self.phase.get()
        }

        fn is_terminal(&self) -> bool {
            self.phase.get() == OrderPhase::Closed
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Hash, SmtEvent)]
    enum OrderEvent {
        Open,
        Deposit { amount: smt::U64 },
        Reserve { amount: smt::U64 },
        Freeze,
        Close,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum OrderEffect {
        Opened,
        Deposited,
        Closed,
    }

    const MAX_BALANCE: u64 = 1_000_000;

    struct OrderMachine;

    impl smt::Symbolic for OrderMachine {
        fn step(s: &Self::State, e: &Self::Event) -> smt::Step<Self::State, Self::Effect> {
            match e {
                OrderEvent::Open => smt::when_with(
                    s.phase.is(OrderPhase::Draft),
                    OrderState {
                        phase: smt::Enum::new(OrderPhase::Open),
                        ..s.clone()
                    },
                    vec![OrderEffect::Opened],
                ),
                OrderEvent::Deposit { amount } => smt::when_with(
                    s.phase.is(OrderPhase::Open)
                        & !&s.frozen
                        & amount.gt(0)
                        & amount.le(MAX_BALANCE / 2)
                        & s.balance.le(MAX_BALANCE / 2),
                    OrderState {
                        balance: &s.balance + amount,
                        ..s.clone()
                    },
                    vec![OrderEffect::Deposited],
                ),
                OrderEvent::Reserve { amount } => smt::when(
                    s.phase.is(OrderPhase::Open)
                        & !&s.frozen
                        & amount.gt(0)
                        & amount.le(10)
                        & s.balance.ge(10)
                        & s.reserved.le(MAX_BALANCE / 2),
                    OrderState {
                        balance: &s.balance - amount,
                        reserved: &s.reserved + amount,
                        ..s.clone()
                    },
                ),
                OrderEvent::Freeze => smt::when(
                    s.phase.is(OrderPhase::Open) & !&s.frozen,
                    OrderState {
                        frozen: smt::Bool::new(true),
                        ..s.clone()
                    },
                ),
                OrderEvent::Close => smt::when_with(
                    s.phase.is(OrderPhase::Open) & s.balance.eq(0) & s.reserved.eq(0),
                    OrderState {
                        phase: smt::Enum::new(OrderPhase::Closed),
                        ..s.clone()
                    },
                    vec![OrderEffect::Closed],
                ),
            }
        }
    }

    impl Machine for OrderMachine {
        type State = OrderState;
        type Event = OrderEvent;
        type Effect = OrderEffect;
        type Ctx = ();

        fn transition(
            state: &Self::State,
            event: &Self::Event,
            _ctx: &(),
        ) -> Option<(Self::State, Vec<Self::Effect>)> {
            smt::run(Self::step(state, event))
        }
    }

    let init = OrderState {
        phase: smt::Enum::new(OrderPhase::Draft),
        balance: smt::U64::new(0),
        reserved: smt::U64::new(0),
        frozen: smt::Bool::new(false),
    };

    // 1. Production Actor execution (including rejected branch with potential underflow:
    //    balance=0, Reserve{amount: 50} must NOT panic on eager `s.balance - amount`).
    let mut actor = Actor::<OrderMachine>::standalone(init.clone(), ());
    let r1 = actor.step(&OrderEvent::Open);
    assert!(r1.accepted);
    assert_eq!(r1.effects, vec![OrderEffect::Opened]);
    let r_underflow_rejected = actor.step(&OrderEvent::Reserve {
        amount: smt::U64::new(50),
    });
    assert!(!r_underflow_rejected.accepted);
    assert_eq!(actor.state().balance.get(), 0);
    let r2 = actor.step(&OrderEvent::Deposit {
        amount: smt::U64::new(100),
    });
    assert!(r2.accepted);
    assert_eq!(actor.state().balance.get(), 100);
    let r3 = actor.step(&OrderEvent::Reserve {
        amount: smt::U64::new(10),
    });
    assert!(r3.accepted);
    assert_eq!(actor.state().balance.get(), 90);
    assert_eq!(actor.state().reserved.get(), 10);

    // 2. Concrete BFS Proof works identically on the same Machine.
    let bfs_events = |_s: &OrderState| {
        vec![
            OrderEvent::Open,
            OrderEvent::Deposit {
                amount: smt::U64::new(10),
            },
            OrderEvent::Reserve {
                amount: smt::U64::new(10),
            },
            OrderEvent::Freeze,
            OrderEvent::Close,
        ]
    };
    let bfs_rules = RuleSet::<OrderMachine>::new().invariant("total_bounded", |s| {
        s.balance.get() + s.reserved.get() <= MAX_BALANCE
    });
    let bfs_report = Proof::<OrderMachine, _>::new(init.clone(), bfs_events, bfs_rules)
        .verify(VerifyConfig::exhaustive(50))
        .assert_ok_bounded();
    assert!(bfs_report.states_explored > 1);

    // 3. Fuzz mode works identically.
    let fuzz_rules = RuleSet::<OrderMachine>::new()
        .invariant("balance_bounded", |s| s.balance.get() <= MAX_BALANCE);
    let fuzz_report = Proof::<OrderMachine, _>::new(init.clone(), bfs_events, fuzz_rules)
        .verify(VerifyConfig::fuzz(10, 20, 42))
        .assert_ok_bounded();
    assert!(fuzz_report.states_explored >= 1);

    // 4. System composer works with OrderMachine.
    let sys_init = System::<OrderMachine>::init_state([("a", init.clone()), ("b", init.clone())]);
    let sys_ctx = SystemContext::<OrderMachine>::new((), Network::fifo(2), |_from, _fx| vec![]);
    let sys_rules = RuleSet::<System<OrderMachine>>::new().invariant("nodes_bounded", |st| {
        st.nodes
            .values()
            .all(|n| n.state.balance.get() <= MAX_BALANCE)
    });
    let sys_report = Proof::<System<OrderMachine>, _>::with_ctx(
        sys_init,
        sys_ctx.clone(),
        |st| {
            System::<OrderMachine>::events_for(
                st,
                &sys_ctx,
                &[
                    ("a".to_string(), OrderEvent::Open),
                    (
                        "a".to_string(),
                        OrderEvent::Deposit {
                            amount: smt::U64::new(5),
                        },
                    ),
                ],
            )
        },
        sys_rules,
    )
    .verify(VerifyConfig::exhaustive(20))
    .assert_ok_bounded();
    assert!(sys_report.states_explored >= 1);

    // 5. Symbolic inductive proof via SmtProof::for_machine::<OrderMachine>(&init).
    let smt_report = SmtProof::for_machine::<OrderMachine>(&init)
        .invariant("balance_bounded", |s| s.balance.le(MAX_BALANCE))
        .invariant("reserved_bounded", |s| s.reserved.le(MAX_BALANCE))
        .invariant("closed_empty", |s| {
            s.phase
                .is(OrderPhase::Closed)
                .implies(s.balance.eq(0) & s.reserved.eq(0))
        })
        .verify::<BuiltIn>()
        .assert_ok();
    assert!(smt_report.is_proved());
}

#[test]
fn smt_machine_types_automatically_catch_u64_overflow() {
    use spectre::smt::{self, SmtEvent, SmtState, Symbolic};
    use spectre::{HasPhase, Machine};

    #[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
    struct CounterState {
        count: smt::U64,
    }

    impl HasPhase for CounterState {
        type Phase = ();
        fn phase(&self) {}
    }

    #[derive(Clone, Debug, SmtEvent)]
    enum CounterEvent {
        // Missing overflow guard on `count + delta`!
        Add { delta: smt::U64 },
    }

    struct LeakyCounter;

    impl smt::Symbolic for LeakyCounter {
        fn step(s: &Self::State, e: &Self::Event) -> smt::Step<Self::State> {
            match e {
                CounterEvent::Add { delta } => smt::when(
                    delta.gt(0),
                    CounterState {
                        count: &s.count + delta,
                    },
                ),
            }
        }
    }

    impl Machine for LeakyCounter {
        type State = CounterState;
        type Event = CounterEvent;
        type Effect = ();
        type Ctx = ();

        fn transition(
            s: &Self::State,
            e: &Self::Event,
            _ctx: &(),
        ) -> Option<(Self::State, Vec<()>)> {
            smt::run(Self::step(s, e))
        }
    }

    let init = CounterState {
        count: smt::U64::new(0),
    };
    let report = SmtProof::for_machine::<LeakyCounter>(&init)
        .invariant("non_neg", |s| s.count.ge(0))
        .verify::<BuiltIn>();
    assert!(
        report.is_counterexample(),
        "expected automatic U64 upper-bound overflow counterexample, got: {}",
        report.format_pretty()
    );
}

#[test]
fn smt_machine_types_all_integer_widths_and_step_or() {
    use spectre::smt::{self, SmtEvent, SmtState, Symbolic};
    use spectre::{HasPhase, Machine};

    #[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
    struct WideState {
        a: smt::I32,
        b: smt::U32,
        c: smt::I64,
        d: smt::Int,
    }

    impl HasPhase for WideState {
        type Phase = ();
        fn phase(&self) {}
    }

    #[derive(Clone, Debug, SmtEvent)]
    enum WideEvent {
        Bump,
        Reset,
    }

    struct WideMachine;

    impl smt::Symbolic for WideMachine {
        fn step(s: &Self::State, e: &Self::Event) -> smt::Step<Self::State> {
            match e {
                WideEvent::Bump => smt::when(
                    s.a.lt(100) & s.b.lt(100) & s.c.lt(100),
                    WideState {
                        a: &s.a + 1,
                        b: &s.b + 1,
                        c: &s.c + 1,
                        d: &s.d + 1,
                    },
                )
                .or(smt::when(
                    s.a.ge(100),
                    WideState {
                        a: smt::I32::new(0),
                        b: smt::U32::new(0),
                        c: smt::I64::new(0),
                        d: &s.d + 1,
                    },
                )),
                WideEvent::Reset => smt::Step::reject(),
            }
        }
    }

    impl Machine for WideMachine {
        type State = WideState;
        type Event = WideEvent;
        type Effect = ();
        type Ctx = ();

        fn transition(
            s: &Self::State,
            e: &Self::Event,
            _ctx: &(),
        ) -> Option<(Self::State, Vec<()>)> {
            smt::run(Self::step(s, e))
        }
    }

    let init = WideState {
        a: smt::I32::new(0),
        b: smt::U32::new(0),
        c: smt::I64::new(0),
        d: smt::Int::new(0),
    };

    let report = SmtProof::for_machine::<WideMachine>(&init)
        .invariant("a_range", |s| s.a.ge(0) & s.a.le(100))
        .invariant("b_range", |s| s.b.le(100))
        .invariant("c_range", |s| s.c.ge(0) & s.c.le(100))
        .invariant("d_non_neg", |s| s.d.ge(0))
        .verify::<BuiltIn>()
        .assert_ok();
    assert!(report.is_proved());
}
