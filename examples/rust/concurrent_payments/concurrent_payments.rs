//! Concurrent payment and refund state machine built with `Machine` + `Actor`.
//! Verifies no double-charge, no over-refund, bounded retries, clean terminals,
//! and deadlock-free lock ordering (`Account -> Ledger -> Audit`).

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
    type Phase = PaymentPhase;
    fn phase(s: &S) -> PaymentPhase {
        s.phase()
    }
    fn is_terminal(s: &S) -> bool {
        s.is_terminal()
    }
    fn transition(s: &S, ev: &Ev, ctx: &()) -> Step {
        spectre::phase_transitions!(Self::phase(s), s, ev, ctx; {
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
    use spectre::concurrency::check_lock_order_report;
    use spectre::graph::PhaseGraph;
    use spectre::verify::{RuleSet, VerifyConfig, assert_verified, ensure, verify};
    const INIT: S = S::Draft(100);

    fn events(_: &S) -> Vec<Ev> {
        let mut v = vec![Ev::Submit, Ev::AuthOk, Ev::AuthFail, Ev::Cancel];
        v.extend([20, 60, 150].map(Ev::Refund));
        v
    }

    // Total refunded never exceeds the captured amount.
    fn no_over_refund(s: &S) -> Result<(), &'static str> {
        ensure(!matches!(*s, S::Captured(c, r) if r > c), "over-refund")
    }
    // Authorization attempts never exceed MAX_RETRIES.
    fn bounded_retries(s: &S) -> Result<(), &'static str> {
        let ok = !matches!(*s, S::Authorizing(_, n) if n > MAX_RETRIES);
        ensure(ok, "exceeded MAX_RETRIES")
    }
    // Charge is only emitted on Submit from Draft or a retry from Authorizing.
    fn no_double_charge(o: &S, e: &Ev, _: &S, fx: &[Fx]) -> Result<(), &'static str> {
        let ok = !fx.iter().any(|x| matches!(x, Fx::Charge(_)))
            || matches!(o, S::Draft(_)) && *e == Ev::Submit
            || matches!(o, S::Authorizing(..)) && *e == Ev::AuthFail;
        ensure(ok, "unexpected Charge")
    }

    #[test]
    fn verify_concurrent_payments() {
        let rules = RuleSet::<M>::new()
            .invariant(
                "refunded amount never exceeds captured amount",
                no_over_refund,
            )
            .invariant(
                "authorization attempts never exceed MAX_RETRIES",
                bounded_retries,
            )
            .post("payments are never double-charged", no_double_charge)
            // Every reachable state can reach Refunded/Cancelled, and terminals never change.
            .can_always_reach_terminal()
            .terminal_immutable()
            .require_phases(PaymentPhase::ALL);
        let cfg = VerifyConfig::exhaustive(10_000);
        let r = assert_verified!(verify(&INIT, &(), &rules, events, cfg), exhaustive);
        assert!(r.lints.is_empty() && r.phases_covered == PaymentPhase::ALL.len());
    }

    // Proves concurrent payment workers can never deadlock: every `Fx::Lock(...)`
    // emitted by `PaymentMachine` strictly follows `Account -> Ledger -> Audit`.
    #[test]
    fn verify_no_deadlocks() {
        let held = |s: &S, _: &Ev| match s {
            S::Authorizing(..) => vec![L::Account],
            S::Captured(..) => vec![L::Account, L::Ledger],
            _ => vec![],
        };
        let requested = |s: &S, e: &Ev| {
            M::transition(s, e, &())
                .1
                .into_iter()
                .filter_map(|fx| match fx {
                    Fx::Lock(lock) => Some(lock),
                    _ => None,
                })
                .collect()
        };
        let report =
            check_lock_order_report::<M, _, _, _, _>(&INIT, &(), events, held, requested, 10_000);
        assert!(report.is_ok(), "{}", report.format_pretty());
        assert!(report.is_exhaustive());
    }

    #[test]
    fn readme_mermaid_matches_phase_graph() {
        let mermaid = PhaseGraph::from_machine::<M, _>(&INIT, &(), events).to_mermaid();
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
