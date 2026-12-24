//! Concurrent payment and refund state machine built with `Machine` + `Actor`,
//! paired with unbounded-length SMT inductive proofs (`BuiltIn`, `Z3`, `Cvc5`).
//!
//! **Part 1 — Exhaustive BFS (`Machine` + `Verifier::verify`):**
//! - Refunded amount never exceeds captured amount.
//! - Authorization attempts never exceed `MAX_ATTEMPTS`.
//! - At most one `Charge` effect per transition, emitted only on `Submit` or `AuthFail` retry.
//! - Cancelling an in-flight authorization emits a compensating `Void` effect.
//! - Every reachable state can reach `Refunded` or `Cancelled`, and terminals are immutable.
//! - Lock acquisitions follow `Account < Ledger < Audit`.
//!
//! **Part 2 — Unbounded-Length SMT Inductive Proof (`SmtProof`):**
//! - Zero-install `BuiltIn` proves $10B per-variable balance bounds by interval refinement.
//! - `Z3` and `Cvc5` prove the relational conservation invariant
//!   `available + reserved + settled == total_deposited` across $10B balances for unbounded
//!   execution lengths, and refute a buggy unguarded `settle_unguarded` transition with a
//!   concrete relational counterexample.

use spectre::smt::backend::{BuiltIn, Cvc5, SmtBackend, Z3};
use spectre::smt::{SmtConfig, SmtOutcome, SmtProof, SymInt};
use spectre::{Actor, HasPhase, Machine, Phase};
const MAX_ATTEMPTS: u8 = 2;
/// $10,000,000,000.00 represented in integer cents for unbounded SMT proofs.
const MAX_CENTS: i128 = 1_000_000_000_000;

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

// ============================================================================
// Part 2: Unbounded-Length SMT Inductive Proofs ($10B Ledger Conservation)
// ============================================================================

/// Zero-install `BuiltIn` proof: a single escrow bucket stays within `0..=MAX_CENTS` ($10B)
/// across unbounded $1 credit/debit steps without any external solver.
fn payment_balance_bounds_proof() -> SmtProof {
    let balance = SymInt::var("balance");

    SmtProof::new()
        .var("balance", 0, MAX_CENTS)
        .init(balance.eq(0))
        .invariant(
            "balance stays within 0..=$10B",
            balance.ge(0).and(balance.le(MAX_CENTS)),
        )
        .transition(
            "credit_dollar",
            balance.le(MAX_CENTS - 100),
            [("balance", &balance + 100)],
        )
        .transition(
            "debit_dollar",
            balance.ge(100),
            [("balance", &balance - 100)],
        )
}

/// Relational conservation proof: `available + reserved + settled == total_deposited`
/// across all balances up to $10B (`MAX_CENTS`) for unbounded execution lengths.
fn payment_ledger_conservation_proof() -> SmtProof {
    let available = SymInt::var("available");
    let reserved = SymInt::var("reserved");
    let settled = SymInt::var("settled");
    let total_deposited = SymInt::var("total_deposited");
    let amount = SymInt::var("amount");

    SmtProof::new()
        .var("available", 0, MAX_CENTS)
        .var("reserved", 0, MAX_CENTS)
        .var("settled", 0, MAX_CENTS)
        .var("total_deposited", 0, MAX_CENTS)
        .var("amount", 1, MAX_CENTS)
        .init(
            available
                .eq(0)
                .and(reserved.eq(0))
                .and(settled.eq(0))
                .and(total_deposited.eq(0))
                .and(amount.ge(1))
                .and(amount.le(MAX_CENTS)),
        )
        .invariant(
            "ledger conservation: available + reserved + settled == total_deposited",
            (&available + &reserved + &settled).eq(&total_deposited),
        )
        .transition(
            "deposit",
            (&total_deposited + &amount).le(MAX_CENTS),
            [
                ("available", &available + &amount),
                ("total_deposited", &total_deposited + &amount),
            ],
        )
        .transition(
            "place_hold",
            available.ge(&amount),
            [
                ("available", &available - &amount),
                ("reserved", &reserved + &amount),
            ],
        )
        .transition(
            "settle_hold",
            reserved.ge(&amount),
            [
                ("reserved", &reserved - &amount),
                ("settled", &settled + &amount),
            ],
        )
        .transition(
            "release_hold",
            reserved.ge(&amount),
            [
                ("reserved", &reserved - &amount),
                ("available", &available + &amount),
            ],
        )
}

/// Deliberately buggy ledger where `settle_unguarded` omits the `reserved >= amount` guard
/// (allowing `reserved` to go negative while crediting `settled` from thin air).
fn buggy_payment_settle_proof() -> SmtProof {
    let available = SymInt::var("available");
    let reserved = SymInt::var("reserved");
    let settled = SymInt::var("settled");
    let total_deposited = SymInt::var("total_deposited");
    let amount = SymInt::var("amount");

    SmtProof::new()
        .var("available", 0, MAX_CENTS)
        .var("reserved", 0, MAX_CENTS)
        .var("settled", 0, MAX_CENTS)
        .var("total_deposited", 0, MAX_CENTS)
        .var("amount", 1, MAX_CENTS)
        .init(
            available
                .eq(0)
                .and(reserved.eq(0))
                .and(settled.eq(0))
                .and(total_deposited.eq(0))
                .and(amount.ge(1))
                .and(amount.le(MAX_CENTS)),
        )
        .invariant(
            "ledger conservation: available + reserved + settled == total_deposited",
            (&available + &reserved + &settled).eq(&total_deposited),
        )
        // BUG: omits `reserved.ge(&amount)` guard before debiting `reserved`!
        // Guarding on an interior `available` range keeps Stage 1 corner sampling from hitting it
        // trivially so Z3 and cvc5 themselves produce the relational counterexample.
        .transition(
            "settle_unguarded",
            available
                .ge(100)
                .and(available.le(MAX_CENTS - 100))
                .and((&settled + &amount).le(MAX_CENTS)),
            [
                ("reserved", &reserved - &amount),
                ("settled", &settled + &amount),
            ],
        )
}

fn is_runnable(bin: &str) -> bool {
    std::process::Command::new(bin)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn resolve_z3() -> Option<Z3> {
    let default = Z3::default();
    if is_runnable(default.binary()) {
        Some(default)
    } else if std::env::var("SPECTRE_REQUIRE_Z3").as_deref() == Ok("1") {
        Some(
            Z3::ensure_installed()
                .expect("SPECTRE_REQUIRE_Z3=1 is set, but `z3` could not be located or installed"),
        )
    } else {
        None
    }
}

fn resolve_cvc5() -> Option<Cvc5> {
    let default = Cvc5::default();
    if is_runnable(default.binary()) {
        Some(default)
    } else if std::env::var("SPECTRE_REQUIRE_CVC5").as_deref() == Ok("1") {
        Some(
            Cvc5::ensure_installed().expect(
                "SPECTRE_REQUIRE_CVC5=1 is set, but `cvc5` could not be located or installed",
            ),
        )
    } else {
        None
    }
}

fn assert_relational_backend<B: SmtBackend>(
    backend: &B,
    expected_method: &'static str,
) -> (spectre::smt::SmtReport, spectre::smt::SmtReport) {
    let cfg = SmtConfig::default().with_timeout_ms(5_000);

    let ledger = payment_ledger_conservation_proof().verify_with(backend, cfg.clone());
    assert_eq!(
        ledger.outcome,
        SmtOutcome::Proved {
            method: expected_method,
        }
    );

    let buggy = buggy_payment_settle_proof().verify_with(backend, cfg);
    match &buggy.outcome {
        SmtOutcome::Counterexample { phase, values, .. } => {
            assert_eq!(phase, "step:settle_unguarded");
            let reserved = values["reserved"];
            let amount = values["amount"];
            assert!(
                reserved < amount,
                "{expected_method} counterexample must violate reserved >= amount, got reserved={reserved}, amount={amount}"
            );
        }
        other => panic!("expected {expected_method} Counterexample, got {other:?}"),
    }

    (ledger, buggy)
}

fn main() {
    use Ev::*;

    // Part 1: Production payment actor driven through submit, duplicate submit, and refunds.
    println!("=== Part 1: Exhaustive BFS Payment Actor ===");
    let mut actor = Actor::<PaymentMachine>::standalone(S::Draft(100), ());
    for ev in [Submit, Submit, Refund(40), Refund(80), Refund(60)] {
        actor
            .drive(ev, |fx| matches!(fx, Fx::Charge(_)).then_some(AuthOk))
            .expect("payment effect loop should be bounded");
        println!("{ev:?} -> {:?}", actor.state());
    }

    // Part 2: Unbounded-length SMT inductive proofs over $10B balances.
    println!("\n=== Part 2: Unbounded-Length SMT Inductive Proofs ($10B Ledger) ===");
    let bounds_builtin = payment_balance_bounds_proof().verify::<BuiltIn>();
    assert!(bounds_builtin.is_proved());
    println!(
        "BuiltIn (bounds):       {}",
        bounds_builtin.format_compact()
    );

    let conservation_builtin = payment_ledger_conservation_proof().verify::<BuiltIn>();
    assert!(conservation_builtin.is_unknown());
    println!(
        "BuiltIn (conservation): {}",
        conservation_builtin.format_compact()
    );

    if let Some(z3) = resolve_z3() {
        let (proved, refuted) = assert_relational_backend(&z3, "z3");
        println!("Z3 (conservation):      {}", proved.format_compact());
        println!("Z3 (bug refutation):    {}", refuted.format_compact());
    } else {
        println!("Z3:   skipped (install `z3` or set SPECTRE_REQUIRE_Z3=1 to auto-install)");
    }

    if let Some(cvc5) = resolve_cvc5() {
        let (proved, refuted) = assert_relational_backend(&cvc5, "cvc5");
        println!("cvc5 (conservation):    {}", proved.format_compact());
        println!("cvc5 (bug refutation):  {}", refuted.format_compact());
    } else {
        println!("cvc5: skipped (install `cvc5` or set SPECTRE_REQUIRE_CVC5=1 to auto-install)");
    }
}

#[cfg(test)]
mod tests {
    use super::{PaymentMachine as M, *};
    use spectre::verify::{RuleSet, Verifier, VerifyResultExt};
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
        let report = Verifier::new(INIT, events, payment_rules::<M>())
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

        let violation = Verifier::new(INIT, events, payment_rules::<DoubleChargeMachine>())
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

        let cancel_violation =
            Verifier::new(INIT, events, payment_rules::<UnvoidedCancelMachine>())
                .verify(10_000)
                .expect_err("must catch cancel-during-authorization without compensating Void");
        assert_eq!(
            cancel_violation.rule,
            "cancelling in-flight authorization emits compensating Void"
        );
        assert_eq!(cancel_violation.trace, vec![Ev::Submit, Ev::Cancel]);
    }

    #[test]
    fn verify_smt_builtin_bounds_and_relational_boundary() {
        let bounds = payment_balance_bounds_proof().verify::<BuiltIn>();
        assert!(
            bounds.is_proved(),
            "expected BuiltIn to prove $10B per-variable bounds, got: {:?}",
            bounds.outcome
        );

        let relational = payment_ledger_conservation_proof().verify::<BuiltIn>();
        assert!(
            relational.is_unknown(),
            "expected BuiltIn to return Unknown on relational conservation, got: {:?}",
            relational.outcome
        );

        let buggy = buggy_payment_settle_proof().verify::<BuiltIn>();
        assert!(
            buggy.is_unknown(),
            "expected BuiltIn to return Unknown on interior relational bug, got: {:?}",
            buggy.outcome
        );
    }

    #[test]
    fn verify_smt_z3_and_cvc5_conservation_and_bug_refutation() {
        if let Some(z3) = resolve_z3() {
            assert_relational_backend(&z3, "z3");
        } else {
            eprintln!(
                "skipping Z3 concurrent_payments check: `z3` not found and SPECTRE_REQUIRE_Z3!=1"
            );
        }

        if let Some(cvc5) = resolve_cvc5() {
            assert_relational_backend(&cvc5, "cvc5");
        } else {
            eprintln!(
                "skipping cvc5 concurrent_payments check: `cvc5` not found and SPECTRE_REQUIRE_CVC5!=1"
            );
        }
    }

    #[test]
    fn readme_mermaid_matches_phase_graph() {
        let mermaid = Verifier::new(INIT, events, RuleSet::<M>::new())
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
