//! Spectre throughput benchmark suite.
//!
//! Run with:
//! `cargo run --release -p spectre-bench --bin bench --features smt -- [--markdown]`
//!
//! Verify the benchmark machines themselves with Spectre:
//! `cargo test -p spectre-bench --features smt`

use std::time::{Duration, Instant};

use spectre::Machine;
use spectre::concurrency::{LockOrderReport, check_lock_order_report};
#[cfg(feature = "smt")]
use spectre::smt::{SmtBackend, SmtConfig, SmtOutcome, SmtProof, SymInt};
use spectre::verify::{RuleSet, VerifyConfig, VerifyReport, verify, verify_parallel};

// ============================================================================
// 1. Exhaustive BFS
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Payment {
    Pending,
    Authorized,
    Voided,
    Captured { amount: u8, refunded: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum PaymentPhase {
    Pending,
    Authorized,
    Voided,
    Captured,
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Authorize,
    Void,
    Capture(u8),
    Refund,
}

impl Machine for Payment {
    type State = Self;
    type Event = Action;
    type Effect = ();
    type Ctx = ();
    type Phase = PaymentPhase;

    fn transition(state: &Self, event: &Action, _: &()) -> (Self, Vec<()>) {
        let next = match (*state, *event) {
            (Self::Pending, Action::Authorize) => Self::Authorized,
            (Self::Pending | Self::Authorized, Action::Void) => Self::Voided,
            (Self::Authorized, Action::Capture(amount)) => Self::Captured {
                amount,
                refunded: 0,
            },
            (Self::Captured { amount, refunded }, Action::Refund) if refunded < amount => {
                Self::Captured {
                    amount,
                    refunded: refunded + 1,
                }
            }
            _ => *state,
        };
        (next, vec![])
    }

    fn phase(state: &Self) -> PaymentPhase {
        match state {
            Self::Pending => PaymentPhase::Pending,
            Self::Authorized => PaymentPhase::Authorized,
            Self::Voided => PaymentPhase::Voided,
            Self::Captured { .. } => PaymentPhase::Captured,
        }
    }

    fn is_terminal(state: &Self) -> bool {
        match state {
            Self::Voided => true,
            Self::Captured { amount, refunded } => refunded == amount,
            _ => false,
        }
    }
}

fn payment_events(_: &Payment) -> Vec<Action> {
    vec![
        Action::Authorize,
        Action::Void,
        Action::Capture(1),
        Action::Capture(2),
        Action::Capture(3),
        Action::Capture(4),
        Action::Capture(5),
        Action::Refund,
    ]
}

#[cfg(test)]
fn payment_rules() -> RuleSet<Payment> {
    RuleSet::new()
        .in_phase(PaymentPhase::Captured, "refund_bounded", |state| {
            if let Payment::Captured { amount, refunded } = *state
                && refunded > amount
            {
                return Err(format!("refunded ({refunded}) exceeded amount ({amount})"));
            }
            Ok(())
        })
        .terminal_immutable()
        .can_always_reach_terminal()
}

fn small_saga() -> VerifyReport<Payment> {
    verify::<Payment, _>(
        &Payment::Pending,
        &(),
        &RuleSet::new(),
        payment_events,
        VerifyConfig::exhaustive(50),
    )
    .unwrap_or_else(|_| panic!("payment verification failed"))
}

// Independent cyclic counters. Different interleavings converge on the same
// coordinates; higher dimensions widen the frontier without making traces unbounded.
struct Grid<const N: usize>;

impl<const N: usize> Machine for Grid<N> {
    type State = [u8; N];
    type Event = usize;
    type Effect = ();
    type Ctx = u8;
    type Phase = Self::State;

    fn transition(state: &Self::State, axis: &usize, side: &u8) -> (Self::State, Vec<()>) {
        let mut next = *state;
        next[*axis] = (next[*axis] + 1) % side;
        (next, vec![])
    }

    fn phase(state: &Self::State) -> Self::Phase {
        *state
    }
}

fn grid<const N: usize>(side: u8, config: VerifyConfig) -> VerifyReport<Grid<N>> {
    verify::<Grid<N>, _>(
        &[0; N],
        &side,
        &RuleSet::new(),
        |_| (0..N).collect(),
        config,
    )
    .unwrap_or_else(|_| panic!("grid verification failed"))
}

// Acyclic 2D workflow converging on a single absorbing terminal state (side-1, side-1).
// Benchmarks forward exhaustive BFS combined with reverse-BFS liveness checking.
const LIVENESS_SIDE: u8 = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum PipelinePhase {
    Running,
    Done,
}

struct AcyclicPipeline;

impl Machine for AcyclicPipeline {
    type State = (u8, u8);
    type Event = u8;
    type Effect = ();
    type Ctx = u8;
    type Phase = PipelinePhase;

    fn transition(state: &Self::State, axis: &u8, side: &u8) -> (Self::State, Vec<()>) {
        let (x, y) = *state;
        let max = side - 1;
        let next = match axis {
            0 if x < max => (x + 1, y),
            1 if y < max => (x, y + 1),
            _ => (x, y),
        };
        (next, vec![])
    }

    fn phase(state: &Self::State) -> PipelinePhase {
        if Self::is_terminal(state) {
            PipelinePhase::Done
        } else {
            PipelinePhase::Running
        }
    }

    fn is_terminal(state: &Self::State) -> bool {
        *state == (LIVENESS_SIDE - 1, LIVENESS_SIDE - 1)
    }
}

fn liveness_cycle_free() -> VerifyReport<AcyclicPipeline> {
    let rules = RuleSet::<AcyclicPipeline>::new().can_always_reach_terminal();
    verify::<AcyclicPipeline, _>(
        &(0, 0),
        &LIVENESS_SIDE,
        &rules,
        |_| vec![0, 1],
        VerifyConfig::exhaustive(10_000),
    )
    .unwrap_or_else(|_| panic!("liveness_cycle_free verification failed"))
}

// ============================================================================
// 2. Parallel BFS
// ============================================================================

fn grid_parallel<const N: usize>(side: u8, config: VerifyConfig) -> VerifyReport<Grid<N>> {
    verify_parallel::<Grid<N>, _>(
        &[0; N],
        &side,
        &RuleSet::new(),
        |_| (0..N).collect(),
        config,
    )
    .unwrap_or_else(|_| panic!("parallel grid verification failed"))
}

// ============================================================================
// 3. Deterministic Fuzzing
// ============================================================================

fn fuzz_stress() -> VerifyReport<Grid<2>> {
    grid::<2>(64, VerifyConfig::fuzz(1000, 64, 0x5EED))
}

fn fuzz_stress_parallel() -> VerifyReport<Grid<2>> {
    grid_parallel::<2>(64, VerifyConfig::fuzz(1000, 64, 0x5EED))
}

// ============================================================================
// 4. Concurrency & SMT
// ============================================================================

// Ordered lock pool with LOCK_COUNT locks stored as a bitmask.
// Acquiring lock `id` is permitted only when no lock >= `id` is currently held,
// guaranteeing a strict DAG over lock acquisitions (0 < 1 < ... < LOCK_COUNT - 1).
const LOCK_COUNT: u8 = 12;
const LOCK_STATES: usize = 1usize << LOCK_COUNT;
const LOCK_TRANSITIONS: usize = LOCK_STATES * (LOCK_COUNT as usize);

struct OrderedLocks;

impl Machine for OrderedLocks {
    type State = u16;
    type Event = u8;
    type Effect = ();
    type Ctx = ();
    type Phase = u16;

    fn transition(state: &u16, lock_id: &u8, _: &()) -> (u16, Vec<()>) {
        let bit = 1u16 << lock_id;
        let next = if (state & bit) != 0 {
            state & !bit
        } else if (state >> lock_id) == 0 {
            state | bit
        } else {
            *state
        };
        (next, vec![])
    }

    fn phase(state: &u16) -> u16 {
        *state
    }
}

fn held_locks(mask: u16) -> Vec<u8> {
    (0..LOCK_COUNT)
        .filter(|id| (mask & (1u16 << id)) != 0)
        .collect()
}

fn lock_order() -> LockOrderReport<u8> {
    check_lock_order_report::<OrderedLocks, u8, _, _, _>(
        &0,
        &(),
        |_| (0..LOCK_COUNT).collect(),
        |state, _| held_locks(*state),
        |state, lock_id| {
            let bit = 1u16 << lock_id;
            if (state & bit) == 0 && (state >> lock_id) == 0 {
                vec![*lock_id]
            } else {
                vec![]
            }
        },
        LOCK_STATES,
    )
}

#[cfg(feature = "smt")]
const ORDER_CAP: i128 = 1_000_000_000;

#[cfg(feature = "smt")]
fn smt_order_cap_valid() -> SmtProof {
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

#[cfg(feature = "smt")]
fn smt_order_cap_off_by_one() -> SmtProof {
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

#[cfg(feature = "smt")]
fn bench_smt(markdown: bool) {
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
    bench_smt(markdown);
}

// ============================================================================
// Dogfood Verification Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use spectre::assert_verified;

    use super::*;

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
            .in_phase(PipelinePhase::Done, "done_at_corner", |&(x, y)| {
                if (x, y) == (LIVENESS_SIDE - 1, LIVENESS_SIDE - 1) {
                    Ok(())
                } else {
                    Err(format!("unexpected Done state ({x}, {y})"))
                }
            })
            .in_phase(PipelinePhase::Running, "running_in_bounds", |&(x, y)| {
                if x < LIVENESS_SIDE && y < LIVENESS_SIDE {
                    Ok(())
                } else {
                    Err(format!("out-of-bounds coordinate ({x}, {y})"))
                }
            })
            .terminal_immutable()
            .can_always_reach_terminal();

        let report = assert_verified!(
            verify::<AcyclicPipeline, _>(
                &(0, 0),
                &LIVENESS_SIDE,
                &rules,
                |_| vec![0, 1],
                VerifyConfig::exhaustive(10_000),
            ),
            &(0, 0),
            &LIVENESS_SIDE,
            exhaustive
        );
        assert_eq!(report.states_explored, 10_000);
        assert_eq!(report.transitions_checked, 20_000);
    }

    #[test]
    fn dogfood_grid_bounds_and_parallel_equivalence() {
        let side = 20u8;
        let rules = RuleSet::<Grid<2>>::new().invariant("coords_in_bounds", move |&[x, y]| {
            if x < side && y < side {
                Ok(())
            } else {
                Err(format!("out of bounds: [{x}, {y}] >= {side}"))
            }
        });
        let seq = assert_verified!(
            verify::<Grid<2>, _>(
                &[0, 0],
                &side,
                &rules,
                |_| vec![0, 1],
                VerifyConfig::exhaustive(400),
            ),
            exhaustive
        );
        let par = assert_verified!(
            verify_parallel::<Grid<2>, _>(
                &[0, 0],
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
