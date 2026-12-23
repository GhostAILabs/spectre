//! Relational SMT proofs over unbounded financial ledgers and linear risk models.
//!
//! Explicit-state BFS cannot verify a $10B ledger (`available`, `reserved`,
//! `settled`, `total_deposited` each in `0..=1_000_000_000_000` cents — over
//! `10^24` reachable combinations), nor can per-variable interval refinement
//! prove multi-variable relational invariants like conservation of money.
//!
//! With [`Z3::ensure_installed`], Spectre automatically locates or downloads
//! and SHA-256-verifies a cached Z3 binary, then proves all three properties
//! by mathematical induction in milliseconds:
//!
//! 1. **Unbounded Ledger Conservation:** `available + reserved + settled == total_deposited`
//!    for arbitrary transfer amounts up to `$10,000,000,000.00` (`10^12` cents).
//! 2. **Linear Risk-Score Ceiling:** `3 * failed_logins + 5 * flagged_transfers <= 100`
//!    under guarded risk-accumulation and cool-down transitions.
//! 3. **Concrete Counterexample on a Buggy Transition:** omitting the
//!    `reserved >= amount` guard on `settle` produces an exact Z3 counterexample
//!    assignment witnessing how conservation/bounds break.

use spectre::smt::backend::{BuiltIn, Z3};
use spectre::smt::{SmtConfig, SmtProof, SymInt};

/// $10,000,000,000.00 represented in integer cents.
const MAX_CENTS: i128 = 1_000_000_000_000;

/// Property 1: Conservation of money across `available`, `reserved`, and
/// `settled` buckets for arbitrary transfer amounts `1..=MAX_CENTS`.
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
            "reserve",
            available.ge(&amount),
            [
                ("available", &available - &amount),
                ("reserved", &reserved + &amount),
            ],
        )
        .transition(
            "settle",
            reserved.ge(&amount),
            [
                ("reserved", &reserved - &amount),
                ("settled", &settled + &amount),
            ],
        )
        .transition(
            "release",
            reserved.ge(&amount),
            [
                ("reserved", &reserved - &amount),
                ("available", &available + &amount),
            ],
        )
}

/// Property 2: Weighted linear risk model (`3 * failed_logins + 5 * flagged_transfers <= 100`).
fn risk_score_ceiling_proof() -> SmtProof {
    let failed_logins = SymInt::var("failed_logins");
    let flagged_transfers = SymInt::var("flagged_transfers");
    let risk_score =
        SymInt::constant(3) * &failed_logins + SymInt::constant(5) * &flagged_transfers;

    SmtProof::new()
        .var("failed_logins", 0, 100)
        .var("flagged_transfers", 0, 100)
        .init(failed_logins.eq(0).and(flagged_transfers.eq(0)))
        .invariant(
            "linear risk score never exceeds ceiling (3*failed_logins + 5*flagged_transfers <= 100)",
            risk_score.le(100),
        )
        .transition(
            "record_failed_login",
            (&risk_score + 3).le(100),
            [("failed_logins", &failed_logins + 1)],
        )
        .transition(
            "record_flagged_transfer",
            (&risk_score + 5).le(100),
            [("flagged_transfers", &flagged_transfers + 1)],
        )
        .transition(
            "cool_down",
            failed_logins.gt(0).or(flagged_transfers.gt(0)),
            [
                ("failed_logins", SymInt::max(&failed_logins - 1, 0)),
                ("flagged_transfers", SymInt::max(&flagged_transfers - 1, 0)),
            ],
        )
}

/// Property 3: Deliberately buggy ledger where `settle` omits the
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
        .transition(
            "settle_unguarded",
            (&settled + &amount).le(MAX_CENTS),
            [
                ("reserved", &reserved - &amount),
                ("settled", &settled + &amount),
            ],
        )
}

fn main() {
    let z3 = Z3::ensure_installed()
        .expect("failed to locate or download Z3; install `z3` or set SPECTRE_Z3_BIN");
    let cfg = SmtConfig::default().with_timeout_ms(5_000);

    println!("Using Z3 binary: {}\n", z3.binary());

    // 1. Unbounded Ledger Conservation ($10B in cents = 10^12 per bucket)
    println!("=== 1. Unbounded Ledger Conservation ($10B in cents) ===");
    let builtin_report = ledger_conservation_proof().verify::<BuiltIn>();
    println!(
        "BuiltIn (interval-refinement): {}",
        builtin_report.format_compact()
    );
    let ledger_report = ledger_conservation_proof().verify_with(&z3, cfg.clone());
    println!("{}", ledger_report.format_pretty());
    assert!(
        ledger_report.is_proved(),
        "expected Z3 to prove ledger conservation"
    );

    // 2. Linear Risk-Score Ceiling
    println!("\n=== 2. Linear Risk-Score Ceiling (3*failed + 5*flagged <= 100) ===");
    let risk_report = risk_score_ceiling_proof().verify_with(&z3, cfg.clone());
    println!("{}", risk_report.format_pretty());
    assert!(
        risk_report.is_proved(),
        "expected Z3 to prove linear risk-score ceiling"
    );

    // 3. Buggy Transition Counterexample
    println!("\n=== 3. Buggy Transition (missing `reserved >= amount` guard) ===");
    let buggy_report = buggy_ledger_settle_proof().verify_with(&z3, cfg);
    println!("{}", buggy_report.format_pretty());
    assert!(
        buggy_report.is_counterexample(),
        "expected Z3 to refute buggy unguarded settle transition"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectre::smt::SmtOutcome;

    #[test]
    fn builtin_cannot_prove_relational_ledger_conservation() {
        let report = ledger_conservation_proof().verify::<BuiltIn>();
        assert!(
            report.is_unknown(),
            "expected BuiltIn to return Unknown on relational sum invariant, got: {:?}",
            report.outcome
        );
    }

    #[test]
    fn z3_proves_ledger_conservation_and_risk_ceiling_and_refutes_bug() {
        let z3 = Z3::ensure_installed().expect("Z3::ensure_installed() should succeed");
        let cfg = SmtConfig::default().with_timeout_ms(5_000);

        let ledger = ledger_conservation_proof().verify_with(&z3, cfg.clone());
        assert_eq!(ledger.outcome, SmtOutcome::Proved { method: "z3" });

        let risk = risk_score_ceiling_proof().verify_with(&z3, cfg.clone());
        assert_eq!(risk.outcome, SmtOutcome::Proved { method: "z3" });

        let buggy = buggy_ledger_settle_proof().verify_with(&z3, cfg);
        match buggy.outcome {
            SmtOutcome::Counterexample { phase, values, .. } => {
                assert_eq!(phase, "step:settle_unguarded");
                let reserved = values["reserved"];
                let amount = values["amount"];
                assert!(
                    reserved < amount,
                    "counterexample must violate reserved >= amount, got reserved={reserved}, amount={amount}"
                );
            }
            other => panic!("expected Counterexample, got {other:?}"),
        }
    }
}
