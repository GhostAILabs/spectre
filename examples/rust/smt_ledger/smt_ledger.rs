//! Single-source-of-truth order ledger using Spectre's dual-mode `smt::*` types.
//!
//! One `Machine` definition runs concretely in `Actor`, verifies exhaustively via
//! explicit-state BFS (`Proof`), and extracts an inductive `SmtProof` via
//! `SmtProof::for_machine` — eliminating model-vs-code drift by construction.

use spectre::smt::{self, SmtEnum, SmtEvent, SmtProof, SmtState, Symbolic};
use spectre::verify::{Proof, RuleSet, VerifyResultExt};
use spectre::{Actor, HasPhase, Machine};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, SmtEnum)]
enum OrderPhase {
    Open,
    Filled,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
struct OrderState {
    phase: smt::Enum<OrderPhase>,
    target: smt::U64,
    filled: smt::U64,
}

impl HasPhase for OrderState {
    type Phase = OrderPhase;

    fn phase(&self) -> Self::Phase {
        self.phase.get()
    }

    fn is_terminal(&self) -> bool {
        self.phase.get() != OrderPhase::Open
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, SmtEvent)]
enum OrderEvent {
    Fill { qty: smt::U64 },
    Cancel,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum OrderEffect {
    PartialFill,
    OrderFilled,
    OrderCancelled,
}

struct OrderMachine;

impl Symbolic for OrderMachine {
    fn step(state: &Self::State, event: &Self::Event) -> smt::Step<Self::State, Self::Effect> {
        match event {
            OrderEvent::Fill { qty } => {
                let can_fill = state.phase.is(OrderPhase::Open)
                    & qty.gt(0u64)
                    & (&state.filled + qty).le(&state.target);
                let completes = (&state.filled + qty).eq(&state.target);

                smt::when_with(
                    &can_fill & &completes,
                    OrderState {
                        phase: smt::Enum::new(OrderPhase::Filled),
                        target: state.target.clone(),
                        filled: &state.filled + qty,
                    },
                    vec![OrderEffect::OrderFilled],
                )
                .or(smt::when_with(
                    &can_fill & !&completes,
                    OrderState {
                        phase: state.phase.clone(),
                        target: state.target.clone(),
                        filled: &state.filled + qty,
                    },
                    vec![OrderEffect::PartialFill],
                ))
            }
            OrderEvent::Cancel => smt::when_with(
                state.phase.is(OrderPhase::Open),
                OrderState {
                    phase: smt::Enum::new(OrderPhase::Cancelled),
                    target: state.target.clone(),
                    filled: state.filled.clone(),
                },
                vec![OrderEffect::OrderCancelled],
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
        _ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        smt::run(Self::step(state, event))
    }
}

fn initial_order(target: u64) -> OrderState {
    OrderState {
        phase: smt::Enum::new(OrderPhase::Open),
        target: smt::U64::new(target),
        filled: smt::U64::new(0),
    }
}

fn main() {
    // 1. Run concretely via Actor
    let mut actor = Actor::<OrderMachine>::standalone(initial_order(10), ());
    let out1 = actor.step(&OrderEvent::Fill {
        qty: smt::U64::new(4),
    });
    assert!(out1.accepted);
    assert_eq!(out1.effects, vec![OrderEffect::PartialFill]);
    assert_eq!(actor.state().filled.get(), 4);

    let out2 = actor.step(&OrderEvent::Fill {
        qty: smt::U64::new(6),
    });
    assert!(out2.accepted);
    assert_eq!(out2.effects, vec![OrderEffect::OrderFilled]);
    assert_eq!(actor.state().phase.get(), OrderPhase::Filled);

    // 2. Verify finite concrete traces via BFS Proof
    let rules = RuleSet::<OrderMachine>::new()
        .invariant("filled_le_target", |s| s.filled.le(&s.target).get());
    let bfs_report = Proof::new(
        initial_order(10),
        |_: &OrderState| {
            vec![
                OrderEvent::Fill {
                    qty: smt::U64::new(4),
                },
                OrderEvent::Fill {
                    qty: smt::U64::new(6),
                },
                OrderEvent::Cancel,
            ]
        },
        rules,
    )
    .verify(1_000)
    .assert_ok();
    println!("BFS verified {} states.", bfs_report.states_explored);

    // 3. Emit inductive SMT-LIB2 obligations directly from OrderMachine
    let smt_proof = SmtProof::for_machine::<OrderMachine>(&initial_order(1_000_000))
        .invariant("filled_le_target", |s| s.filled.le(&s.target))
        .invariant("filled_phase_complete", |s| {
            s.phase
                .is(OrderPhase::Filled)
                .implies(s.filled.eq(&s.target))
        });

    assert!(smt_proof.to_smtlib2_base().contains("(check-sat)"));
    assert!(smt_proof.to_smtlib2_step(0).contains("(check-sat)"));
    println!("SMT-LIB2 base & step queries derived directly from OrderMachine.");
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectre::smt::backend::{BuiltIn, Z3};

    #[test]
    fn order_machine_runs_in_actor_bfs_and_smt() {
        main();

        // Prove the relational invariants with Z3 when installed locally.
        if Z3::cached_binary_path().is_some_and(|p| p.is_file())
            || std::process::Command::new("z3")
                .arg("--version")
                .output()
                .is_ok()
        {
            let report = SmtProof::for_machine::<OrderMachine>(&initial_order(1_000_000))
                .invariant("filled_le_target", |s| s.filled.le(&s.target))
                .invariant("filled_phase_complete", |s| {
                    s.phase
                        .is(OrderPhase::Filled)
                        .implies(s.filled.eq(&s.target))
                })
                .verify::<Z3>()
                .assert_ok();
            assert!(report.is_proved());
        }

        // Non-relational bounded U64 counter proves under the zero-dependency BuiltIn backend.
        #[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
        struct CapState {
            count: smt::U64,
        }
        impl HasPhase for CapState {
            type Phase = ();
            fn phase(&self) {}
        }
        #[derive(Clone, Debug, SmtEvent)]
        enum CapEvent {
            Inc,
            Dec,
        }
        struct CapMachine;
        impl Symbolic for CapMachine {
            fn step(s: &Self::State, e: &Self::Event) -> smt::Step<Self::State> {
                match e {
                    CapEvent::Inc => smt::when(
                        s.count.lt(1_000_000u64),
                        CapState {
                            count: &s.count + 1u64,
                        },
                    ),
                    CapEvent::Dec => smt::when(
                        s.count.gt(0u64),
                        CapState {
                            count: &s.count - 1u64,
                        },
                    ),
                }
            }
        }
        impl Machine for CapMachine {
            type State = CapState;
            type Event = CapEvent;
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
        let report = SmtProof::for_machine::<CapMachine>(&CapState {
            count: smt::U64::new(0),
        })
        .invariant("within_cap", |s| s.count.le(1_000_000u64))
        .verify::<BuiltIn>()
        .assert_ok();
        assert!(report.is_proved());
    }
}
