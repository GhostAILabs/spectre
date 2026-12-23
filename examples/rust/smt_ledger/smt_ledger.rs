//! End-to-end **Escrow & Fraud-Guard Ledger** combining explicit-state BFS on a
//! real Spectre [`Machine`] with inductive relational SMT proofs via [`Z3`] and
//! [`Cvc5`] (unbounded in execution length across all balances up to $10B).
//!
//! Real engineering teams combine both verification layers:
//!
//! - **Part A — Exhaustive BFS on [`EscrowMachine`]:** [`Model::verify`] checks
//!   protocol control-flow, phase invariants, effect-to-transition contracts
//!   (`PostLedgerEntry`, `FreezeAccount`), terminal immutability (`Settled` and
//!   `Frozen`), and liveness (`can_always_reach_terminal`) on small concrete
//!   amounts.
//! - **Part B — Inductive Symbolic SMT ([`Z3`] & [`Cvc5`]):** Explicit-state BFS
//!   cannot enumerate a $10B ledger (`available`, `reserved`, `settled`,
//!   `total_deposited` in `0..=1_000_000_000_000` cents — over `10^24` reachable
//!   combinations), nor can per-variable interval refinement ([`BuiltIn`]) prove
//!   multi-variable relational invariants. With [`Z3::ensure_installed`] and
//!   [`Cvc5::ensure_installed`], Spectre proves the exact same domain's
//!   **dollar conservation** (unbounded in execution length, all balances up to
//!   $10B) and **linear fraud-risk ceiling** by mathematical induction, and
//!   produces an exact concrete counterexample when a developer forgets the
//!   `reserved >= amount` guard.

use spectre::smt::backend::{BuiltIn, Cvc5, Z3};
use spectre::smt::{SmtConfig, SmtProof, SymInt};
use spectre::verify::{Model, RuleSet, VerifyResultExt};
use spectre::{HasPhase, Machine, Phase};

/// Linear fraud-risk ceiling before the account is frozen.
const RISK_CEILING: u16 = 100;
const FAILED_AUTH_WEIGHT: u16 = 3;
const FLAGGED_TRANSFER_WEIGHT: u16 = 5;

/// $10,000,000,000.00 represented in integer cents for unbounded SMT proofs.
const MAX_CENTS: i128 = 1_000_000_000_000;

// ============================================================================
// Part A: Production Escrow & Fraud-Guard State Machine (`Machine`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct LedgerSnapshot {
    available: u64,
    reserved: u64,
    settled: u64,
    total_deposited: u64,
    failed_auths: u16,
    flagged_transfers: u16,
}

impl LedgerSnapshot {
    const fn new(initial_deposit: u64) -> Self {
        Self {
            available: initial_deposit,
            reserved: 0,
            settled: 0,
            total_deposited: initial_deposit,
            failed_auths: 0,
            flagged_transfers: 0,
        }
    }

    const fn risk_score(&self) -> u16 {
        FAILED_AUTH_WEIGHT * self.failed_auths + FLAGGED_TRANSFER_WEIGHT * self.flagged_transfers
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Phase)]
#[phase(name = EscrowPhase)]
enum EscrowState {
    Open(LedgerSnapshot),
    HoldActive(LedgerSnapshot),
    #[terminal]
    Settled(LedgerSnapshot),
    #[terminal]
    Frozen(LedgerSnapshot),
}

impl EscrowState {
    const fn snapshot(&self) -> &LedgerSnapshot {
        match self {
            Self::Open(s) | Self::HoldActive(s) | Self::Settled(s) | Self::Frozen(s) => s,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EscrowEvent {
    PlaceHold(u64),
    ReleaseHold(u64),
    SettleHold(u64),
    RecordFailedAuth,
    RecordFlaggedTransfer,
    CoolDown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LedgerEntryKind {
    Hold,
    Release,
    Settle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EscrowEffect {
    PostLedgerEntry { kind: LedgerEntryKind, amount: u64 },
    FreezeAccount { risk_score: u16 },
}

struct EscrowMachine;

type Step = Option<(EscrowState, Vec<EscrowEffect>)>;

fn apply_risk_event(snap: LedgerSnapshot, in_hold: bool, ev: EscrowEvent) -> Step {
    let wrap = |next: LedgerSnapshot| {
        if in_hold {
            EscrowState::HoldActive(next)
        } else {
            EscrowState::Open(next)
        }
    };

    match ev {
        EscrowEvent::RecordFailedAuth => {
            let next_score = snap.risk_score().saturating_add(FAILED_AUTH_WEIGHT);
            if next_score <= RISK_CEILING {
                let mut next = snap;
                next.failed_auths += 1;
                Some((wrap(next), vec![]))
            } else {
                Some((
                    EscrowState::Frozen(snap),
                    vec![EscrowEffect::FreezeAccount {
                        risk_score: next_score,
                    }],
                ))
            }
        }
        EscrowEvent::RecordFlaggedTransfer => {
            let next_score = snap.risk_score().saturating_add(FLAGGED_TRANSFER_WEIGHT);
            if next_score <= RISK_CEILING {
                let mut next = snap;
                next.flagged_transfers += 1;
                Some((wrap(next), vec![]))
            } else {
                Some((
                    EscrowState::Frozen(snap),
                    vec![EscrowEffect::FreezeAccount {
                        risk_score: next_score,
                    }],
                ))
            }
        }
        EscrowEvent::CoolDown if snap.failed_auths > 0 || snap.flagged_transfers > 0 => {
            let mut next = snap;
            next.failed_auths = next.failed_auths.saturating_sub(1);
            next.flagged_transfers = next.flagged_transfers.saturating_sub(1);
            Some((wrap(next), vec![]))
        }
        _ => None,
    }
}

fn on_open(state: &EscrowState, ev: &EscrowEvent, _: &()) -> Step {
    let EscrowState::Open(snap) = *state else {
        return None;
    };
    match *ev {
        EscrowEvent::PlaceHold(amount) if amount > 0 && amount <= snap.available => {
            let mut next = snap;
            next.available -= amount;
            next.reserved += amount;
            Some((
                EscrowState::HoldActive(next),
                vec![EscrowEffect::PostLedgerEntry {
                    kind: LedgerEntryKind::Hold,
                    amount,
                }],
            ))
        }
        EscrowEvent::RecordFailedAuth
        | EscrowEvent::RecordFlaggedTransfer
        | EscrowEvent::CoolDown => apply_risk_event(snap, false, *ev),
        _ => None,
    }
}

fn on_hold_active(state: &EscrowState, ev: &EscrowEvent, _: &()) -> Step {
    let EscrowState::HoldActive(snap) = *state else {
        return None;
    };
    match *ev {
        EscrowEvent::PlaceHold(amount) if amount > 0 && amount <= snap.available => {
            let mut next = snap;
            next.available -= amount;
            next.reserved += amount;
            Some((
                EscrowState::HoldActive(next),
                vec![EscrowEffect::PostLedgerEntry {
                    kind: LedgerEntryKind::Hold,
                    amount,
                }],
            ))
        }
        EscrowEvent::ReleaseHold(amount) if amount > 0 && amount <= snap.reserved => {
            let mut next = snap;
            next.reserved -= amount;
            next.available += amount;
            let next_state = if next.reserved == 0 {
                EscrowState::Open(next)
            } else {
                EscrowState::HoldActive(next)
            };
            Some((
                next_state,
                vec![EscrowEffect::PostLedgerEntry {
                    kind: LedgerEntryKind::Release,
                    amount,
                }],
            ))
        }
        EscrowEvent::SettleHold(amount) if amount > 0 && amount <= snap.reserved => {
            let mut next = snap;
            next.reserved -= amount;
            next.settled += amount;
            let next_state = if next.available == 0 && next.reserved == 0 {
                EscrowState::Settled(next)
            } else if next.reserved == 0 {
                EscrowState::Open(next)
            } else {
                EscrowState::HoldActive(next)
            };
            Some((
                next_state,
                vec![EscrowEffect::PostLedgerEntry {
                    kind: LedgerEntryKind::Settle,
                    amount,
                }],
            ))
        }
        EscrowEvent::RecordFailedAuth
        | EscrowEvent::RecordFlaggedTransfer
        | EscrowEvent::CoolDown => apply_risk_event(snap, true, *ev),
        _ => None,
    }
}

impl Machine for EscrowMachine {
    type State = EscrowState;
    type Event = EscrowEvent;
    type Effect = EscrowEffect;
    type Ctx = ();

    fn transition(s: &EscrowState, ev: &EscrowEvent, ctx: &()) -> Step {
        spectre::phase_transitions!(s.phase(), s, ev, ctx; {
            EscrowPhase::Open       => on_open,
            EscrowPhase::HoldActive => on_hold_active,
            terminal: EscrowPhase::Settled | EscrowPhase::Frozen,
        })
    }
}

fn escrow_events(_: &EscrowState) -> Vec<EscrowEvent> {
    vec![
        EscrowEvent::PlaceHold(50),
        EscrowEvent::PlaceHold(100),
        EscrowEvent::ReleaseHold(50),
        EscrowEvent::ReleaseHold(100),
        EscrowEvent::SettleHold(50),
        EscrowEvent::SettleHold(100),
        EscrowEvent::RecordFailedAuth,
        EscrowEvent::RecordFlaggedTransfer,
        EscrowEvent::CoolDown,
    ]
}

fn escrow_rules() -> RuleSet<EscrowMachine> {
    RuleSet::<EscrowMachine>::new()
        .invariant("conservation of funds across all phases", |s| {
            let snap = s.snapshot();
            if snap.available + snap.reserved + snap.settled == snap.total_deposited {
                Ok(())
            } else {
                Err("available + reserved + settled != total_deposited")
            }
        })
        .invariant("phase matches reserved and settled balances", |s| match s {
            EscrowState::Open(snap) if snap.reserved == 0 && snap.available > 0 => Ok(()),
            EscrowState::HoldActive(snap) if snap.reserved > 0 => Ok(()),
            EscrowState::Settled(snap)
                if snap.available == 0
                    && snap.reserved == 0
                    && snap.settled == snap.total_deposited =>
            {
                Ok(())
            }
            EscrowState::Frozen(_) => Ok(()),
            _ => Err("escrow phase disagrees with bucket balances"),
        })
        .invariant("risk score stays within ceiling before freeze", |s| {
            if s.snapshot().risk_score() <= RISK_CEILING {
                Ok(())
            } else {
                Err("risk score exceeded RISK_CEILING")
            }
        })
        .post(
            "every PostLedgerEntry matches a valid hold/release/settle balance delta",
            |prev, ev, next, fx| {
                let p = prev.snapshot();
                let n = next.snapshot();
                fx.iter().all(|eff| match (*eff, *ev) {
                    (
                        EscrowEffect::PostLedgerEntry {
                            kind: LedgerEntryKind::Hold,
                            amount,
                        },
                        EscrowEvent::PlaceHold(ev_amt),
                    ) => {
                        amount == ev_amt
                            && p.available >= amount
                            && n.available == p.available - amount
                            && n.reserved == p.reserved + amount
                            && n.settled == p.settled
                    }
                    (
                        EscrowEffect::PostLedgerEntry {
                            kind: LedgerEntryKind::Release,
                            amount,
                        },
                        EscrowEvent::ReleaseHold(ev_amt),
                    ) => {
                        amount == ev_amt
                            && p.reserved >= amount
                            && n.reserved == p.reserved - amount
                            && n.available == p.available + amount
                            && n.settled == p.settled
                    }
                    (
                        EscrowEffect::PostLedgerEntry {
                            kind: LedgerEntryKind::Settle,
                            amount,
                        },
                        EscrowEvent::SettleHold(ev_amt),
                    ) => {
                        amount == ev_amt
                            && p.reserved >= amount
                            && n.reserved == p.reserved - amount
                            && n.settled == p.settled + amount
                            && n.available == p.available
                    }
                    (EscrowEffect::FreezeAccount { risk_score }, _) => {
                        matches!(next, EscrowState::Frozen(_)) && risk_score > RISK_CEILING
                    }
                    _ => false,
                })
            },
        )
        .effect_requires(
            "FreezeAccount is emitted only when entering Frozen",
            |fx| matches!(fx, EscrowEffect::FreezeAccount { .. }),
            |prev, _, next| !prev.is_terminal() && matches!(next, EscrowState::Frozen(_)),
        )
        .can_always_reach_terminal()
        .terminal_immutable()
        .require_phases(EscrowPhase::ALL)
}

// ============================================================================
// Part B: Unbounded Symbolic SMT Proofs (Z3 & cvc5)
// ============================================================================

/// Property 1: Conservation of money across `available`, `reserved`, and
/// `settled` buckets for arbitrary transfer amounts `1..=MAX_CENTS` ($10B).
fn ledger_conservation_proof() -> SmtProof {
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

/// Property 2: Weighted linear fraud-risk ceiling
/// (`3 * failed_auths + 5 * flagged_transfers <= 100` before `FreezeAccount`).
fn risk_score_ceiling_proof() -> SmtProof {
    let failed_auths = SymInt::var("failed_auths");
    let flagged_transfers = SymInt::var("flagged_transfers");
    let risk_score = SymInt::constant(i128::from(FAILED_AUTH_WEIGHT)) * &failed_auths
        + SymInt::constant(i128::from(FLAGGED_TRANSFER_WEIGHT)) * &flagged_transfers;
    let ceiling = i128::from(RISK_CEILING);

    SmtProof::new()
        .var("failed_auths", 0, ceiling)
        .var("flagged_transfers", 0, ceiling)
        .init(failed_auths.eq(0).and(flagged_transfers.eq(0)))
        .invariant(
            "linear fraud-risk ceiling (3*failed_auths + 5*flagged_transfers <= 100)",
            risk_score.le(ceiling),
        )
        .transition(
            "record_failed_auth",
            (&risk_score + i128::from(FAILED_AUTH_WEIGHT)).le(ceiling),
            [("failed_auths", &failed_auths + 1)],
        )
        .transition(
            "record_flagged_transfer",
            (&risk_score + i128::from(FLAGGED_TRANSFER_WEIGHT)).le(ceiling),
            [("flagged_transfers", &flagged_transfers + 1)],
        )
        .transition(
            "cool_down",
            failed_auths.gt(0).or(flagged_transfers.gt(0)),
            [
                ("failed_auths", SymInt::max(&failed_auths - 1, 0)),
                ("flagged_transfers", SymInt::max(&flagged_transfers - 1, 0)),
            ],
        )
}

/// Property 3: Deliberately buggy ledger where `settle_unguarded` omits the
/// `reserved >= amount` guard (allowing `reserved` to go negative while
/// crediting `settled` from thin air).
fn buggy_ledger_settle_proof() -> SmtProof {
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
        // Guarding on an interior `available` range keeps Stage 1 corner
        // sampling from hitting it trivially so Z3 and cvc5 themselves produce
        // the relational counterexample.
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

fn main() {
    // Part A: Exhaustive BFS on the real EscrowMachine (small concrete balance = $1.00 = 100 cents)
    println!("=== Part A: Exhaustive BFS on EscrowMachine ===");
    let init = EscrowState::Open(LedgerSnapshot::new(100));
    let bfs_report = Model::new(init, escrow_events, escrow_rules())
        .verify(10_000)
        .assert_ok();
    println!(
        "BFS OK: {} states, {} transitions, {}/{} phases covered (exhaustive={})\n",
        bfs_report.states_explored,
        bfs_report.transitions_checked,
        bfs_report.phases_covered,
        EscrowPhase::ALL.len(),
        bfs_report.exhaustive,
    );

    // Part B: Inductive SMT proofs (unbounded execution length, all balances up to $10B)
    let z3 = Z3::ensure_installed()
        .expect("failed to locate or download Z3; install `z3` or set SPECTRE_Z3_BIN");
    let cvc5 = Cvc5::ensure_installed()
        .expect("failed to locate or download cvc5; install `cvc5` or set SPECTRE_CVC5_BIN");
    let cfg = SmtConfig::default().with_timeout_ms(5_000);

    println!("Using Z3 binary:   {}", z3.binary());
    println!("Using cvc5 binary: {}\n", cvc5.binary());

    // 1. Ledger Conservation (unbounded execution length, all balances up to $10B in cents)
    println!("=== Part B.1: Ledger Conservation (unbounded steps, balances up to $10B) ===");
    let builtin_report = ledger_conservation_proof().verify::<BuiltIn>();
    println!(
        "BuiltIn (interval-refinement): {}",
        builtin_report.format_compact()
    );
    let ledger_z3 = ledger_conservation_proof().verify_with(&z3, cfg.clone());
    let ledger_cvc5 = ledger_conservation_proof().verify_with(&cvc5, cfg.clone());
    println!("Z3:   {}", ledger_z3.format_compact());
    println!("cvc5: {}", ledger_cvc5.format_compact());
    assert!(
        ledger_z3.is_proved() && ledger_cvc5.is_proved(),
        "expected both Z3 and cvc5 to prove ledger conservation"
    );

    // 2. Linear Fraud-Risk Ceiling
    println!("\n=== Part B.2: Linear Fraud-Risk Ceiling (3*failed_auths + 5*flagged <= 100) ===");
    let risk_z3 = risk_score_ceiling_proof().verify_with(&z3, cfg.clone());
    let risk_cvc5 = risk_score_ceiling_proof().verify_with(&cvc5, cfg.clone());
    println!("Z3:   {}", risk_z3.format_compact());
    println!("cvc5: {}", risk_cvc5.format_compact());
    assert!(
        risk_z3.is_proved() && risk_cvc5.is_proved(),
        "expected both Z3 and cvc5 to prove linear fraud-risk ceiling"
    );

    // 3. Buggy Transition Counterexample
    println!("\n=== Part B.3: Buggy Transition (missing `reserved >= amount` guard) ===");
    let buggy_z3 = buggy_ledger_settle_proof().verify_with(&z3, cfg.clone());
    let buggy_cvc5 = buggy_ledger_settle_proof().verify_with(&cvc5, cfg);
    println!("Z3 counterexample:\n{}", buggy_z3.format_pretty());
    println!("cvc5 counterexample:\n{}", buggy_cvc5.format_pretty());
    assert!(
        buggy_z3.is_counterexample() && buggy_cvc5.is_counterexample(),
        "expected both Z3 and cvc5 to refute buggy unguarded settle transition"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectre::smt::SmtOutcome;
    use spectre::smt::backend::SmtBackend;

    #[test]
    fn bfs_verifies_escrow_machine_protocol_rules() {
        let init = EscrowState::Open(LedgerSnapshot::new(100));
        let report = Model::new(init, escrow_events, escrow_rules())
            .verify(10_000)
            .assert_ok();
        assert!(report.exhaustive);
        assert_eq!(report.phases_covered, EscrowPhase::ALL.len());
    }

    #[test]
    fn builtin_cannot_prove_relational_ledger_conservation() {
        let report = ledger_conservation_proof().verify::<BuiltIn>();
        assert!(
            report.is_unknown(),
            "expected BuiltIn to return Unknown on relational sum invariant, got: {:?}",
            report.outcome
        );
    }

    fn assert_backend_proves_and_refutes<B: SmtBackend>(
        backend: &B,
        expected_method: &'static str,
    ) {
        let cfg = SmtConfig::default().with_timeout_ms(5_000);

        let ledger = ledger_conservation_proof().verify_with(backend, cfg.clone());
        assert_eq!(
            ledger.outcome,
            SmtOutcome::Proved {
                method: expected_method
            }
        );

        let risk = risk_score_ceiling_proof().verify_with(backend, cfg.clone());
        assert_eq!(
            risk.outcome,
            SmtOutcome::Proved {
                method: expected_method
            }
        );

        let buggy = buggy_ledger_settle_proof().verify_with(backend, cfg);
        match buggy.outcome {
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
    }

    #[test]
    fn z3_and_cvc5_prove_conservation_risk_ceiling_and_refute_bug() {
        // Confirm Stage 1+2 (`BuiltIn`) cannot refute the interior relational
        // bug on its own, so external solvers (Z3/cvc5) produce the counterexample.
        assert!(
            buggy_ledger_settle_proof().verify::<BuiltIn>().is_unknown(),
            "expected BuiltIn to return Unknown on interior relational buggy_ledger_settle_proof"
        );

        let is_runnable = |bin: &str| {
            std::process::Command::new(bin)
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };

        let z3 = {
            let default = Z3::default();
            if is_runnable(default.binary()) {
                Some(default)
            } else if std::env::var("SPECTRE_REQUIRE_Z3").as_deref() == Ok("1") {
                Some(Z3::ensure_installed().expect(
                    "SPECTRE_REQUIRE_Z3=1 is set, but `z3` could not be located or installed",
                ))
            } else {
                eprintln!("skipping Z3 smt_ledger check: `z3` not found and SPECTRE_REQUIRE_Z3!=1");
                None
            }
        };

        let cvc5 = {
            let default = Cvc5::default();
            if is_runnable(default.binary()) {
                Some(default)
            } else if std::env::var("SPECTRE_REQUIRE_CVC5").as_deref() == Ok("1") {
                Some(Cvc5::ensure_installed().expect(
                    "SPECTRE_REQUIRE_CVC5=1 is set, but `cvc5` could not be located or installed",
                ))
            } else {
                eprintln!(
                    "skipping cvc5 smt_ledger check: `cvc5` not found and SPECTRE_REQUIRE_CVC5!=1"
                );
                None
            }
        };

        if let Some(z3) = z3 {
            assert_backend_proves_and_refutes(&z3, "z3");
        }
        if let Some(cvc5) = cvc5 {
            assert_backend_proves_and_refutes(&cvc5, "cvc5");
        }
    }
}
