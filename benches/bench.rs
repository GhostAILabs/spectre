//! Run with `cargo run --release -p spectre-bench --bin bench -- [--markdown]`.
use std::time::{Duration, Instant};

use spectre::Machine;
#[cfg(feature = "smt")]
use spectre::smt::{SmtBackend, SmtConfig, SmtOutcome, SmtProof, SymInt};
use spectre::verify::{RuleSet, VerifyConfig, VerifyReport, verify, verify_parallel};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Payment {
    Pending,
    Authorized,
    Voided,
    Captured { amount: u8, refunded: u8 },
}

#[derive(Clone, Copy)]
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
    type Phase = Self;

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

    fn phase(state: &Self) -> Self {
        *state
    }
}

fn small_saga() -> VerifyReport<Payment> {
    verify::<Payment, _>(
        &Payment::Pending,
        &(),
        &RuleSet::new(),
        |_| {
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
        },
        VerifyConfig::exhaustive(50),
    )
    .unwrap_or_else(|_| panic!("payment verification failed"))
}

// Independent cyclic counters. Different interleavings converge on the same
// coordinates; a third axis widens the frontier without making traces unbounded.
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

fn measure<M: Machine>(
    name: &str,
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
            let report = run();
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
    row(
        name,
        if exhaustive { "BFS" } else { "Fuzz" },
        states,
        transitions,
        seconds,
    );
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
    measure("small_saga", 23, 184, true, small_saga);
    measure("medium_grid", 4096, 8192, true, || {
        grid::<2>(64, VerifyConfig::exhaustive(4096))
    });
    measure("large_bounded", 27000, 81000, true, || {
        grid::<3>(30, VerifyConfig::exhaustive(27000))
    });
    measure("large_100k", 104976, 419904, true, || {
        grid::<4>(18, VerifyConfig::exhaustive(104976))
    });
    measure("large_100k_parallel", 104976, 419904, true, || {
        grid_parallel::<4>(18, VerifyConfig::exhaustive(104976))
    });
    // Fuzz counts visits (including the seed), not distinct coordinates.
    measure("fuzz_stress", 64001, 64000, false, || {
        grid::<2>(64, VerifyConfig::fuzz(1000, 64, 0x5EED))
    });
    measure("fuzz_stress_parallel", 64001, 64000, false, || {
        grid_parallel::<2>(64, VerifyConfig::fuzz(1000, 64, 0x5EED))
    });
    if let Some([python, bun]) = bindings {
        row("medium_grid (Python)", "BFS", 4096, 8192, python);
        row("medium_grid (TS/Bun)", "BFS", 4096, 8192, bun);
    }

    #[cfg(feature = "smt")]
    bench_smt(markdown);
}

#[cfg(feature = "smt")]
fn bench_smt(markdown: bool) {
    const ORDER_CAP: i128 = 1_000_000_000;
    const BATCH: usize = 2_000;

    let orders = SymInt::var("orders");
    let valid_proof = SmtProof::new()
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
        .transition_always("reset_day", [("orders", SymInt::constant(0))]);

    let buggy_proof = SmtProof::new()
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
        .transition_always("reset_day", [("orders", SymInt::constant(0))]);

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
