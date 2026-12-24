//! Single-source-of-truth order ledger using dual-mode `smt::*` types.
//! One `Machine` runs concretely in `Actor`, checks finite traces via BFS `Proof`,
//! and derives an inductive `SmtProof` via `SmtProof::for_machine`.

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
    fn step(s: &Self::State, e: &Self::Event) -> smt::Step<Self::State, Self::Effect> {
        match e {
            OrderEvent::Fill { qty } => {
                let next_filled = &s.filled + qty;
                let ok = s.phase.is(OrderPhase::Open) & qty.gt(0u64) & next_filled.le(&s.target);
                let done = next_filled.eq(&s.target);
                let next = |phase| OrderState {
                    phase: smt::Enum::new(phase),
                    target: s.target.clone(),
                    filled: next_filled.clone(),
                };
                smt::when_with(
                    &ok & &done,
                    next(OrderPhase::Filled),
                    vec![OrderEffect::OrderFilled],
                )
                .or(smt::when_with(
                    &ok & !&done,
                    next(OrderPhase::Open),
                    vec![OrderEffect::PartialFill],
                ))
            }
            OrderEvent::Cancel => smt::when_with(
                s.phase.is(OrderPhase::Open),
                OrderState {
                    phase: smt::Enum::new(OrderPhase::Cancelled),
                    target: s.target.clone(),
                    filled: s.filled.clone(),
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
        s: &Self::State,
        e: &Self::Event,
        _ctx: &(),
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        smt::run(Self::step(s, e))
    }
}

fn init_order(target: u64) -> OrderState {
    OrderState {
        phase: smt::Enum::new(OrderPhase::Open),
        target: smt::U64::new(target),
        filled: smt::U64::new(0),
    }
}

fn main() {
    // 1. Concrete execution via Actor
    let mut actor = Actor::<OrderMachine>::standalone(init_order(10), ());
    assert_eq!(
        actor
            .step(&OrderEvent::Fill {
                qty: smt::U64::new(4)
            })
            .effects,
        vec![OrderEffect::PartialFill]
    );
    assert_eq!(
        actor
            .step(&OrderEvent::Fill {
                qty: smt::U64::new(6)
            })
            .effects,
        vec![OrderEffect::OrderFilled]
    );
    assert_eq!(actor.state().phase.get(), OrderPhase::Filled);

    // 2. Finite explicit-state BFS verification
    let rules = RuleSet::<OrderMachine>::new()
        .invariant("filled_le_target", |s| s.filled.le(&s.target).get());
    let bfs = Proof::new(
        init_order(10),
        |_| {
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
    println!("BFS verified {} states.", bfs.states_explored);

    // 3. Machine-derived inductive SMT proof obligations
    let smt = SmtProof::for_machine::<OrderMachine>(&init_order(1_000_000))
        .invariant("filled_le_target", |s| s.filled.le(&s.target))
        .invariant("filled_phase_complete", |s| {
            s.phase
                .is(OrderPhase::Filled)
                .implies(s.filled.eq(&s.target))
        });
    assert!(smt.to_smtlib2_base().contains("(check-sat)"));
    assert!(smt.to_smtlib2_step(0).contains("(check-sat)"));
    println!("SMT-LIB2 base & step queries derived from OrderMachine.");
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectre::smt::backend::Z3;

    #[test]
    fn order_machine_runs_in_actor_bfs_and_smt() {
        main();
        if Z3::cached_binary_path().is_some_and(|p| p.is_file())
            || std::process::Command::new("z3")
                .arg("--version")
                .output()
                .is_ok()
        {
            let report = SmtProof::for_machine::<OrderMachine>(&init_order(1_000_000))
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
    }
}
