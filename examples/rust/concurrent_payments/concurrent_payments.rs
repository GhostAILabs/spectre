//! Concurrent payment and refund state machine built with `Machine` + `Actor`.
//! Verifies:
//! - Refunded amount never exceeds captured amount.
//! - Authorization attempts never exceed `MAX_ATTEMPTS`.
//! - At most one `Charge` effect per transition, emitted only on `Submit` or `AuthFail` retry.
//! - Cancelling an in-flight authorization emits a compensating `Void` effect.
//! - Every reachable state can reach `Refunded` or `Cancelled`, and terminals are immutable.
//! - Lock acquisitions follow `Account < Ledger < Audit`.

use spectre::{Actor, HasPhase, Machine, Phase};
const MAX_ATTEMPTS: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PaymentLock {
    Account,
    Ledger,
    Audit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Phase)]
#[phase(name = PaymentPhase)]
enum PaymentState {
    Draft(u64),           // amount
    Authorizing(u64, u8), // amount, attempts
    Cancelling(u64),      // amount awaiting void confirmation
    Captured(u64, u64),   // captured, refunded
    #[terminal]
    Refunded(u64),
    #[terminal]
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum PaymentEvent {
    Submit,
    AuthOk,
    AuthFail,
    VoidSucceeded,
    VoidFailed,
    Refund(u64),
    Cancel,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PaymentEffect {
    Lock(PaymentLock),
    Charge(u64),
    Void(u64),
    Refund(u64),
}
use {PaymentEffect as Fx, PaymentEvent as Ev, PaymentLock as L, PaymentState as S};
type Step = Option<(S, Vec<Fx>)>;
struct PaymentMachine;

fn on_draft(s: &S, ev: &Ev, _: &()) -> Step {
    match (*s, *ev) {
        (S::Draft(a), Ev::Submit) if a > 0 => Some((
            S::Authorizing(a, 1),
            vec![Fx::Lock(L::Account), Fx::Charge(a)],
        )),
        (_, Ev::Cancel) => Some((S::Cancelled, vec![])),
        _ => None,
    }
}
fn on_authorizing(s: &S, ev: &Ev, _: &()) -> Step {
    match (*s, *ev) {
        (S::Authorizing(a, _), Ev::AuthOk) => Some((S::Captured(a, 0), vec![Fx::Lock(L::Ledger)])),
        (S::Authorizing(a, n), Ev::AuthFail) if n < MAX_ATTEMPTS => {
            Some((S::Authorizing(a, n + 1), vec![Fx::Charge(a)]))
        }
        (S::Authorizing(_, _), Ev::AuthFail) => Some((S::Cancelled, vec![])),
        (S::Authorizing(a, _), Ev::Cancel) => Some((S::Cancelling(a), vec![Fx::Void(a)])),
        _ => None,
    }
}
fn on_cancelling(s: &S, ev: &Ev, _: &()) -> Step {
    match (*s, *ev) {
        (S::Cancelling(_), Ev::VoidSucceeded) => Some((S::Cancelled, vec![])),
        (S::Cancelling(a), Ev::VoidFailed) => Some((S::Cancelling(a), vec![Fx::Void(a)])),
        // Late-capture race: authorization succeeded before the void landed.
        (S::Cancelling(a), Ev::AuthOk) => Some((S::Captured(a, 0), vec![Fx::Lock(L::Ledger)])),
        _ => None,
    }
}
fn on_captured(s: &S, ev: &Ev, _: &()) -> Step {
    match (*s, *ev) {
        (S::Captured(c, r), Ev::Refund(x)) if x > 0 => match r.checked_add(x) {
            Some(total) if total == c => {
                Some((S::Refunded(c), vec![Fx::Lock(L::Audit), Fx::Refund(x)]))
            }
            Some(total) if total < c => Some((
                S::Captured(c, total),
                vec![Fx::Lock(L::Audit), Fx::Refund(x)],
            )),
            _ => None,
        },
        _ => None,
    }
}

impl Machine for PaymentMachine {
    type State = PaymentState;
    type Event = PaymentEvent;
    type Effect = PaymentEffect;
    type Ctx = ();

    fn transition(s: &S, ev: &Ev, ctx: &()) -> Step {
        spectre::phase_transitions!(s.phase(), s, ev, ctx; {
            PaymentPhase::Draft       => on_draft,
            PaymentPhase::Authorizing => on_authorizing,
            PaymentPhase::Cancelling  => on_cancelling,
            PaymentPhase::Captured    => on_captured,
            terminal: PaymentPhase::Refunded | PaymentPhase::Cancelled,
        })
    }
}

fn main() {
    use Ev::*;
    let mut actor = Actor::<PaymentMachine>::standalone(S::Draft(100), ());
    for ev in [Submit, Submit, Refund(40), Refund(80), Refund(60)] {
        actor
            .drive(ev, |fx| matches!(fx, Fx::Charge(_)).then_some(AuthOk))
            .expect("payment effect loop should be bounded");
        println!("{ev:?} -> {:?}", actor.state());
    }
}

#[cfg(test)]
mod tests {
    use super::{PaymentMachine as M, *};
    use spectre::verify::{Model, RuleSet, VerifyResultExt};
    const INIT: S = S::Draft(100);

    fn events(_: &S) -> Vec<Ev> {
        let mut v = vec![
            Ev::Submit,
            Ev::AuthOk,
            Ev::AuthFail,
            Ev::VoidSucceeded,
            Ev::VoidFailed,
            Ev::Cancel,
        ];
        v.extend([20, 60, 150].map(Ev::Refund));
        v
    }

    fn held_lock(s: &S) -> Option<L> {
        match s {
            S::Authorizing(..) | S::Cancelling(..) => Some(L::Account),
            S::Captured(..) => Some(L::Ledger),
            _ => None,
        }
    }

    fn payment_rules<PM: Machine<State = S, Event = Ev, Effect = Fx, Ctx = ()>>() -> RuleSet<PM> {
        RuleSet::<PM>::new()
            .never(
                "refunded amount never exceeds captured amount",
                |s| matches!(*s, S::Captured(c, r) if r > c),
            )
            .never(
                "authorization attempts never exceed MAX_ATTEMPTS",
                |s| matches!(*s, S::Authorizing(_, n) if n > MAX_ATTEMPTS),
            )
            .post("at most one Charge per transition", |_, _, _, fx| {
                fx.iter().filter(|e| matches!(e, Fx::Charge(_))).count() <= 1
            })
            .effect_requires(
                "charge only on submit or retry",
                |fx| matches!(fx, Fx::Charge(_)),
                |prev, ev, _| {
                    matches!(prev, S::Draft(_)) && *ev == Ev::Submit
                        || matches!(prev, S::Authorizing(..)) && *ev == Ev::AuthFail
                },
            )
            .on_transition(
                PaymentPhase::Authorizing,
                PaymentPhase::Cancelling,
                "cancelling in-flight authorization emits compensating Void",
                |prev, ev, _, fx| match (prev, ev) {
                    (S::Authorizing(a, _), Ev::Cancel) => fx == [Fx::Void(*a)],
                    _ => true,
                },
            )
            .post("locks follow Account < Ledger < Audit", |prev, _, _, fx| {
                let mut cur = held_lock(prev);
                fx.iter().all(|e| match *e {
                    Fx::Lock(next) => cur.replace(next).is_none_or(|h| h < next),
                    _ => true,
                })
            })
            // Every reachable state can reach Refunded/Cancelled, and terminals never change.
            .can_always_reach_terminal()
            .terminal_immutable()
            .require_phases(PaymentPhase::ALL)
    }

    #[test]
    fn verify_concurrent_payments() {
        let report = Model::new(INIT, events, payment_rules::<M>())
            .verify(10_000)
            .assert_ok();
        assert_eq!(report.phases_covered, PaymentPhase::ALL.len());
    }

    #[test]
    fn catches_double_charge_bug() {
        // Deliberately buggy machine that emits two Charge effects on Submit.
        struct DoubleChargeMachine;

        impl Machine for DoubleChargeMachine {
            type State = S;
            type Event = Ev;
            type Effect = Fx;
            type Ctx = ();

            fn transition(s: &S, ev: &Ev, ctx: &()) -> Step {
                if let (S::Draft(a), Ev::Submit) = (*s, *ev) {
                    if a > 0 {
                        return Some((
                            S::Authorizing(a, 1),
                            vec![Fx::Lock(L::Account), Fx::Charge(a), Fx::Charge(a)],
                        ));
                    }
                }
                M::transition(s, ev, ctx)
            }
        }

        let violation = Model::new(INIT, events, payment_rules::<DoubleChargeMachine>())
            .verify(10_000)
            .expect_err("must catch duplicate Charge effect on Submit");
        assert_eq!(violation.rule, "at most one Charge per transition");
        assert_eq!(violation.trace, vec![Ev::Submit]);

        // Deliberately buggy machine that cancels an in-flight authorization without Void.
        struct UnvoidedCancelMachine;

        impl Machine for UnvoidedCancelMachine {
            type State = S;
            type Event = Ev;
            type Effect = Fx;
            type Ctx = ();

            fn transition(s: &S, ev: &Ev, ctx: &()) -> Step {
                if let (S::Authorizing(a, _), Ev::Cancel) = (*s, *ev) {
                    return Some((S::Cancelling(a), vec![]));
                }
                M::transition(s, ev, ctx)
            }
        }

        let cancel_violation = Model::new(INIT, events, payment_rules::<UnvoidedCancelMachine>())
            .verify(10_000)
            .expect_err("must catch cancel-during-authorization without compensating Void");
        assert_eq!(
            cancel_violation.rule,
            "cancelling in-flight authorization emits compensating Void"
        );
        assert_eq!(cancel_violation.trace, vec![Ev::Submit, Ev::Cancel]);
    }

    #[test]
    fn readme_mermaid_matches_phase_graph() {
        let mermaid = Model::new(INIT, events, RuleSet::<M>::new())
            .graph()
            .to_mermaid();
        let expected = format!("```mermaid\n{mermaid}```");
        let root_readme = include_str!("../../../README.md").replace("\r\n", "\n");
        assert!(
            root_readme.contains(&expected),
            "README.md Mermaid diagram drifted from PhaseGraph::to_mermaid():\n{expected}"
        );
        let example_readme = include_str!("README.md").replace("\r\n", "\n");
        assert!(
            example_readme.contains(&expected),
            "examples/rust/concurrent_payments/README.md Mermaid diagram drifted:\n{expected}"
        );
    }
}
