use std::time::{Duration, Instant};

use spectre::smt::{SmtBackend, SmtConfig, SmtOutcome, SmtProof, SymInt};

const ORDER_CAP: i128 = 1_000_000_000;

pub(crate) fn smt_order_cap_valid() -> SmtProof {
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

pub(crate) fn smt_order_cap_off_by_one() -> SmtProof {
    let orders = SymInt::var("orders");
    SmtProof::new()
        .var("orders", 0, ORDER_CAP)
        .init(orders.eq(0))
        .invariant("order_cap", orders.ge(0).and(orders.le(ORDER_CAP)))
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

pub(crate) fn bench_smt(markdown: bool) {
    const BATCH: usize = 2_000;

    let valid_proof = smt_order_cap_valid();
    let buggy_proof = smt_order_cap_off_by_one();
    let cfg = SmtConfig {
        backend: SmtBackend::HeuristicOnly,
        ..SmtConfig::default()
    };

    println!();
    println!(
        "| SMT Workload               | Stage               | Outcome        |    us/proof |   Proofs/sec |"
    );
    if markdown {
        println!(
            "|:---------------------------|:--------------------|:---------------|------------:|-------------:|"
        );
    } else {
        println!(
            "+----------------------------+---------------------+----------------+-------------+--------------+"
        );
    }

    let measure_smt = |name: &str,
                       expected_stage: &str,
                       expected_outcome: &str,
                       proof: &SmtProof| {
        let sample = || {
            let start = Instant::now();
            for _ in 0..BATCH {
                let report = std::hint::black_box(proof.verify(&cfg));
                match &report.outcome {
                    SmtOutcome::Proved { method } => {
                        assert_eq!(expected_outcome, "Proved", "{name}");
                        assert_eq!(*method, expected_stage, "{name}");
                    }
                    SmtOutcome::Counterexample { method, .. } => {
                        assert_eq!(expected_outcome, "Counterexample", "{name}");
                        assert_eq!(*method, expected_stage, "{name}");
                    }
                    other => panic!("unexpected SMT outcome for {name}: {other:?}"),
                }
            }
            start.elapsed()
        };
        sample();
        let mut samples: [Duration; 5] = std::array::from_fn(|_| sample());
        samples.sort_unstable();
        let seconds = samples[2].as_secs_f64() / BATCH as f64;
        println!(
            "| {name:<26} | {expected_stage:<19} | {expected_outcome:<14} | {:>11.2} | {:>12.0} |",
            seconds * 1_000_000.0,
            1.0 / seconds
        );
    };

    measure_smt(
        "order_cap_1e9 (valid)",
        "interval-refinement",
        "Proved",
        &valid_proof,
    );
    measure_smt(
        "order_cap_1e9 (off-by-1)",
        "heuristic-boundary",
        "Counterexample",
        &buggy_proof,
    );
}
