use std::time::{Duration, Instant};

use spectre::smt::backend::BuiltIn;
use spectre::smt::{
    self, SmtEvent, SmtOutcome, SmtProof, SmtProofBuilder, SmtState, Step, Symbolic, U64,
};
use spectre::{HasPhase, Machine};

const ORDER_CAP: u64 = 1_000_000_000;

#[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
pub(crate) struct OrderCapState {
    orders: U64,
}

impl HasPhase for OrderCapState {
    type Phase = ();
    fn phase(&self) {}
}

#[derive(Clone, Debug, SmtEvent)]
pub(crate) enum OrderCapEvent {
    PlaceOrder,
    CancelOrder,
    ResetDay,
}

pub(crate) struct OrderCapValidMachine;

impl Symbolic for OrderCapValidMachine {
    fn step(s: &OrderCapState, e: &OrderCapEvent) -> Step<OrderCapState> {
        match e {
            OrderCapEvent::PlaceOrder => smt::when(
                s.orders.lt(ORDER_CAP),
                OrderCapState {
                    orders: &s.orders + 1,
                },
            ),
            OrderCapEvent::CancelOrder => smt::when(
                s.orders.gt(0),
                OrderCapState {
                    orders: &s.orders - 1,
                },
            ),
            OrderCapEvent::ResetDay => smt::when(
                true,
                OrderCapState {
                    orders: U64::new(0),
                },
            ),
        }
    }
}

impl Machine for OrderCapValidMachine {
    type State = OrderCapState;
    type Event = OrderCapEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(
        s: &OrderCapState,
        e: &OrderCapEvent,
        _: &(),
    ) -> Option<(OrderCapState, Vec<()>)> {
        smt::run(Self::step(s, e))
    }
}

pub(crate) struct OrderCapBuggyMachine;

impl Symbolic for OrderCapBuggyMachine {
    fn step(s: &OrderCapState, e: &OrderCapEvent) -> Step<OrderCapState> {
        match e {
            OrderCapEvent::PlaceOrder => smt::when(
                s.orders.le(ORDER_CAP),
                OrderCapState {
                    orders: &s.orders + 1,
                },
            ),
            OrderCapEvent::CancelOrder => smt::when(
                s.orders.gt(0),
                OrderCapState {
                    orders: &s.orders - 1,
                },
            ),
            OrderCapEvent::ResetDay => smt::when(
                true,
                OrderCapState {
                    orders: U64::new(0),
                },
            ),
        }
    }
}

impl Machine for OrderCapBuggyMachine {
    type State = OrderCapState;
    type Event = OrderCapEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(
        s: &OrderCapState,
        e: &OrderCapEvent,
        _: &(),
    ) -> Option<(OrderCapState, Vec<()>)> {
        smt::run(Self::step(s, e))
    }
}

pub(crate) fn smt_order_cap_valid() -> SmtProofBuilder<OrderCapValidMachine> {
    SmtProof::for_machine::<OrderCapValidMachine>(&OrderCapState {
        orders: U64::new(0),
    })
    .invariant("order_cap", |s| s.orders.ge(0) & s.orders.le(ORDER_CAP))
}

pub(crate) fn smt_order_cap_off_by_one() -> SmtProofBuilder<OrderCapBuggyMachine> {
    SmtProof::for_machine::<OrderCapBuggyMachine>(&OrderCapState {
        orders: U64::new(0),
    })
    .invariant("order_cap", |s| s.orders.ge(0) & s.orders.le(ORDER_CAP))
}

pub(crate) fn bench_smt(markdown: bool) {
    const BATCH: usize = 2_000;

    let valid_proof = smt_order_cap_valid();
    let buggy_proof = smt_order_cap_off_by_one();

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

    fn measure_smt<M: Symbolic>(
        name: &str,
        expected_stage: &str,
        expected_outcome: &str,
        proof: &SmtProofBuilder<M>,
    ) where
        M::State: SmtState,
        M::Event: SmtEvent,
    {
        let sample = || {
            let start = Instant::now();
            for _ in 0..BATCH {
                let report = std::hint::black_box(proof.verify::<BuiltIn>());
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
    }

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
