//! Concurrent payment and refund state machine built with `Machine` + `Actor`.
//! Verifies no double-charge, no over-refund, bounded retries, clean terminals,
//! and deadlock-free lock ordering (`Account < Ledger < Audit`).

use spectre::{Actor, HasPhase, Machine, Phase};
const MAX_RETRIES: u8 = 2;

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
    Refund(u64),
    Cancel,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PaymentEffect {
    Lock(PaymentLock),
    Charge(u64),
    Refund(u64),
}
use {PaymentEffect as Fx, PaymentEvent as Ev, PaymentLock as L, PaymentState as S};
type Step = (S, Vec<Fx>);
struct PaymentMachine;

fn on_draft(s: &S, ev: &Ev, _: &()) -> Step {
    match (*s, *ev) {
        (S::Draft(a), Ev::Submit) if a > 0 => (
            S::Authorizing(a, 1),
            vec![Fx::Lock(L::Account), Fx::Charge(a)],
        ),
        (_, Ev::Cancel) => (S::Cancelled, vec![]),
        _ => (*s, vec![]),
    }
}
fn on_authorizing(s: &S, ev: &Ev, _: &()) -> Step {
    match (*s, *ev) {
        (S::Authorizing(a, _), Ev::AuthOk) => (S::Captured(a, 0), vec![Fx::Lock(L::Ledger)]),
        (S::Authorizing(a, n), Ev::AuthFail) if n < MAX_RETRIES => {
            (S::Authorizing(a, n + 1), vec![Fx::Charge(a)])
        }
        (_, Ev::AuthFail | Ev::Cancel) => (S::Cancelled, vec![]),
        _ => (*s, vec![]),
    }
}
fn on_captured(s: &S, ev: &Ev, _: &()) -> Step {
    match (*s, *ev) {
        (S::Captured(c, r), Ev::Refund(x)) if x > 0 && r + x == c => {
            (S::Refunded(c), vec![Fx::Lock(L::Audit), Fx::Refund(x)])
        }
        (S::Captured(c, r), Ev::Refund(x)) if x > 0 && r + x < c => (
            S::Captured(c, r + x),
            vec![Fx::Lock(L::Audit), Fx::Refund(x)],
        ),
        _ => (*s, vec![]),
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
            PaymentPhase::Captured    => on_captured,
            terminal: PaymentPhase::Refunded | PaymentPhase::Cancelled,
        })
    }
}

fn main() {
    use Ev::*;
    let mut actor = Actor::<PaymentMachine>::standalone(S::Draft(100), ());
    for ev in [Submit, Submit, Refund(40), Refund(80), Refund(60)] {
        actor.drive(ev, |fx| matches!(fx, Fx::Charge(_)).then_some(AuthOk));
        println!("{ev:?} -> {:?}", actor.state());
    }
}

#[cfg(test)]
mod tests {
    use super::{PaymentMachine as M, *};
    use spectre::verify::{Model, RuleSet};
    const INIT: S = S::Draft(100);

    fn events(_: &S) -> Vec<Ev> {
        let mut v = vec![Ev::Submit, Ev::AuthOk, Ev::AuthFail, Ev::Cancel];
        v.extend([20, 60, 150].map(Ev::Refund));
        v
    }

    fn held_lock(s: &S) -> Option<L> {
        match s {
            S::Authorizing(..) => Some(L::Account),
            S::Captured(..) => Some(L::Ledger),
            _ => None,
        }
    }

    #[test]
    fn verify_concurrent_payments() {
        let rules = RuleSet::<M>::new()
            .never(
                "refunded amount never exceeds captured amount",
                |s| matches!(*s, S::Captured(c, r) if r > c),
            )
            .never(
                "authorization attempts never exceed MAX_RETRIES",
                |s| matches!(*s, S::Authorizing(_, n) if n > MAX_RETRIES),
            )
            .effect_requires(
                "charge only on submit or retry",
                |fx| matches!(fx, Fx::Charge(_)),
                |prev, ev, _| {
                    matches!(prev, S::Draft(_)) && *ev == Ev::Submit
                        || matches!(prev, S::Authorizing(..)) && *ev == Ev::AuthFail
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
            .require_phases(PaymentPhase::ALL);
        let report = Model::new(INIT, events, rules).check(10_000);
        assert_eq!(report.phases_covered, PaymentPhase::ALL.len());
    }

    #[test]
    fn readme_mermaid_matches_phase_graph() {
        let mermaid = Model::new(INIT, events, RuleSet::<M>::new())
            .graph()
            .to_mermaid();
        let expected = format!("```mermaid\n{mermaid}```");
        assert!(
            include_str!("../../../README.md").contains(&expected),
            "README.md Mermaid diagram drifted from PhaseGraph::to_mermaid():\n{expected}"
        );
        assert!(
            include_str!("README.md").contains(&expected),
            "examples/rust/concurrent_payments/README.md Mermaid diagram drifted:\n{expected}"
        );
    }
}
