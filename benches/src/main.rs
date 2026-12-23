//! Spectre throughput benchmark suite.
//!
//! Run with:
//! `cargo run --release -p spectre-bench --bin bench --features smt -- [--markdown]`
//!
//! Verify the benchmark machines themselves with Spectre:
//! `cargo test -p spectre-bench --features smt`

mod bfs;
mod locks;
#[cfg(feature = "smt")]
mod smt;

use std::time::{Duration, Instant};

use spectre::Machine;
use spectre::verify::{VerifyConfig, VerifyReport};

use crate::bfs::{
    fuzz_stress, fuzz_stress_parallel, grid, grid_parallel, liveness_cycle_free, small_saga,
};
use crate::locks::{LOCK_STATES, LOCK_TRANSITIONS, lock_order};

// ============================================================================
// Harness & CLI
// ============================================================================

fn measure_verify<M: Machine>(
    name: &str,
    mode: &str,
    states: usize,
    transitions: usize,
    exhaustive: bool,
    run: impl Fn() -> VerifyReport<M>,
) {
    // Batch short searches to amortize clock noise; report a single search.
    let batch = (10_000 / states).max(1);
    let sample = || {
        let start = Instant::now();
        for _ in 0..batch {
            let report = std::hint::black_box(run());
            assert_eq!(report.exhaustive, exhaustive, "{name}");
            assert_eq!(report.states_explored, states, "{name}");
            assert_eq!(report.transitions_checked, transitions, "{name}");
        }
        start.elapsed()
    };
    sample();
    let mut samples: [Duration; 5] = std::array::from_fn(|_| sample());
    samples.sort_unstable();
    let seconds = samples[2].as_secs_f64() / batch as f64;
    row(name, mode, states, transitions, seconds);
}

fn measure_lock_order(name: &str, states: usize, transitions: usize) {
    let batch = (10_000 / states).max(1);
    let sample = || {
        let start = Instant::now();
        for _ in 0..batch {
            let report = std::hint::black_box(lock_order());
            assert!(report.is_ok(), "{name}");
            assert!(report.is_exhaustive(), "{name}");
            assert_eq!(report.states_explored(), states, "{name}");
        }
        start.elapsed()
    };
    sample();
    let mut samples: [Duration; 5] = std::array::from_fn(|_| sample());
    samples.sort_unstable();
    let seconds = samples[2].as_secs_f64() / batch as f64;
    row(name, "Lock", states, transitions, seconds);
}

fn row(name: &str, mode: &str, states: usize, transitions: usize, seconds: f64) {
    println!(
        "| {name:<20} | {mode:<4} | {states:>6} | {transitions:>11} | {:>12.3} | {:>10.0} | {:>10.0} |",
        seconds * 1000.0,
        states as f64 / seconds,
        transitions as f64 / seconds
    );
}

fn main() {
    let mut args = std::env::args().skip(1).peekable();
    let markdown = args.next_if(|arg| arg == "--markdown").is_some();
    // scripts/bench.sh supplies median seconds from the same 64 x 64 grid.
    let bindings = args.next_if(|arg| arg == "--bindings").map(|_| {
        std::array::from_fn::<_, 2, _>(|_| {
            let seconds: f64 = args
                .next()
                .expect("missing binding time")
                .parse()
                .expect("invalid binding time");
            assert!(seconds.is_finite() && seconds > 0.0);
            seconds
        })
    });
    if args.next().is_some() {
        eprintln!("usage: bench [--markdown] [--bindings PYTHON_SECONDS BUN_SECONDS]");
        std::process::exit(2);
    }

    println!(
        "| Workload             | Mode | States | Transitions | Elapsed (ms) | States/sec |  Trans/sec |"
    );
    if markdown {
        println!(
            "|:---------------------|:-----|-------:|------------:|-------------:|-----------:|-----------:|"
        );
    } else {
        println!(
            "+----------------------+------+--------+-------------+--------------+------------+------------+"
        );
    }

    // 1. Exhaustive BFS
    measure_verify("small_saga", "BFS", 23, 184, true, small_saga);
    measure_verify("medium_10k", "BFS", 10_000, 20_000, true, || {
        grid::<2>(100, VerifyConfig::exhaustive(10_000))
    });
    measure_verify("large_100k", "BFS", 104_976, 419_904, true, || {
        grid::<4>(18, VerifyConfig::exhaustive(104_976))
    });
    measure_verify(
        "liveness_cycle_free",
        "BFS",
        10_000,
        20_000,
        true,
        liveness_cycle_free,
    );

    // 2. Parallel BFS
    measure_verify("large_100k_parallel", "Par", 104_976, 419_904, true, || {
        grid_parallel::<4>(18, VerifyConfig::exhaustive(104_976))
    });

    // 3. Deterministic Fuzzing (counts visits including the seed, not distinct coordinates)
    measure_verify("fuzz_stress", "Fuzz", 64_001, 64_000, false, fuzz_stress);
    measure_verify(
        "fuzz_stress_parallel",
        "Fuzz",
        64_001,
        64_000,
        false,
        fuzz_stress_parallel,
    );

    // 4. Concurrency & SMT
    measure_lock_order("lock_order", LOCK_STATES, LOCK_TRANSITIONS);

    if let Some([python, bun]) = bindings {
        row("medium_grid (Python)", "BFS", 4096, 8192, python);
        row("medium_grid (TS/Bun)", "BFS", 4096, 8192, bun);
    }

    #[cfg(feature = "smt")]
    smt::bench_smt(markdown);
}

// ============================================================================
// Dogfood Verification Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use crate::bfs::{GridState, PipelineState};
    use spectre::assert_verified;
    #[cfg(feature = "smt")]
    use spectre::smt::{SmtBackend, SmtConfig, SmtOutcome};
    use spectre::verify::{RuleSet, VerifyConfig, verify, verify_parallel};

    use crate::bfs::{
        AcyclicPipeline, Grid, LIVENESS_SIDE, Payment, PipelinePhase, fuzz_stress,
        fuzz_stress_parallel, payment_events, payment_rules,
    };
    use crate::locks::{LOCK_COUNT, LOCK_STATES, lock_order};
    #[cfg(feature = "smt")]
    use crate::smt::{smt_order_cap_off_by_one, smt_order_cap_valid};

    #[test]
    fn dogfood_payment_saga_safety_and_liveness() {
        let rules = payment_rules();
        let report = assert_verified!(
            verify::<Payment, _>(
                &Payment::Pending,
                &(),
                &rules,
                payment_events,
                VerifyConfig::exhaustive(50),
            ),
            &Payment::Pending,
            &(),
            exhaustive
        );
        assert_eq!(report.states_explored, 23);
        assert_eq!(report.transitions_checked, 184);
    }

    #[test]
    fn dogfood_acyclic_pipeline_liveness_and_phase_invariants() {
        let rules = RuleSet::<AcyclicPipeline>::new()
            .in_phase(
                PipelinePhase::Done,
                "done_at_corner",
                |&PipelineState(x, y)| {
                    if (x, y) == (LIVENESS_SIDE - 1, LIVENESS_SIDE - 1) {
                        Ok(())
                    } else {
                        Err(format!("unexpected Done state ({x}, {y})"))
                    }
                },
            )
            .in_phase(
                PipelinePhase::Running,
                "running_in_bounds",
                |&PipelineState(x, y)| {
                    if x < LIVENESS_SIDE && y < LIVENESS_SIDE {
                        Ok(())
                    } else {
                        Err(format!("out-of-bounds coordinate ({x}, {y})"))
                    }
                },
            )
            .terminal_immutable()
            .can_always_reach_terminal();

        let report = assert_verified!(
            verify::<AcyclicPipeline, _>(
                &PipelineState(0, 0),
                &LIVENESS_SIDE,
                &rules,
                |_| vec![0, 1],
                VerifyConfig::exhaustive(10_000),
            ),
            &PipelineState(0, 0),
            &LIVENESS_SIDE,
            exhaustive
        );
        assert_eq!(report.states_explored, 10_000);
        assert_eq!(report.transitions_checked, 20_000);
    }

    #[test]
    fn dogfood_grid_bounds_and_parallel_equivalence() {
        let side = 20u8;
        let rules =
            RuleSet::<Grid<2>>::new().invariant("coords_in_bounds", move |&GridState([x, y])| {
                if x < side && y < side {
                    Ok(())
                } else {
                    Err(format!("out of bounds: [{x}, {y}] >= {side}"))
                }
            });
        let seq = assert_verified!(
            verify::<Grid<2>, _>(
                &GridState([0, 0]),
                &side,
                &rules,
                |_| vec![0, 1],
                VerifyConfig::exhaustive(400),
            ),
            exhaustive
        );
        let par = assert_verified!(
            verify_parallel::<Grid<2>, _>(
                &GridState([0, 0]),
                &side,
                &rules,
                |_| vec![0, 1],
                VerifyConfig::exhaustive(400),
            ),
            exhaustive
        );
        assert_eq!(seq.states_explored, 400);
        assert_eq!(par.states_explored, seq.states_explored);
        assert_eq!(par.transitions_checked, seq.transitions_checked);
    }

    #[test]
    fn dogfood_fuzz_stress_determinism() {
        let seq = fuzz_stress();
        let par = fuzz_stress_parallel();
        assert!(!seq.exhaustive);
        assert!(!par.exhaustive);
        assert_eq!(seq.states_explored, 64_001);
        assert_eq!(par.states_explored, 64_001);
    }

    #[test]
    fn dogfood_lock_order_acyclic() {
        let report = lock_order();
        assert!(report.is_ok(), "{}", report.format_pretty());
        assert!(report.is_exhaustive());
        assert_eq!(report.states_explored(), LOCK_STATES);
        let expected_edges = (LOCK_COUNT as usize) * ((LOCK_COUNT as usize) - 1) / 2;
        assert_eq!(
            report.graph.as_ref().map(|g| g.edge_count()),
            Some(expected_edges)
        );
    }

    #[cfg(feature = "smt")]
    #[test]
    fn dogfood_smt_order_cap_proofs() {
        let cfg = SmtConfig {
            backend: SmtBackend::HeuristicOnly,
            ..SmtConfig::default()
        };

        let valid_report = smt_order_cap_valid().verify(&cfg);
        assert!(
            valid_report.is_proved(),
            "expected valid order_cap proof to succeed: {}",
            valid_report.format_pretty()
        );

        let buggy_report = smt_order_cap_off_by_one().verify(&cfg);
        assert!(
            !buggy_report.is_proved(),
            "expected off-by-1 order_cap proof to fail"
        );
        assert!(
            matches!(buggy_report.outcome, SmtOutcome::Counterexample { .. }),
            "expected Counterexample, got {:?}",
            buggy_report.outcome
        );
    }
}
