use spectre_verify::{
    BfsConfig, FuzzConfig, HybridConfig, RuleSet, VerifyReport, Violation, ensure, verify_bfs,
    verify_hybrid,
};

use crate::machine::LockMachine;
use crate::types::{LockCtx, LockEffect, LockEvent, LockState, LockStatus};

/// Build the full [`RuleSet`] for [`LockMachine`].
#[must_use]
pub fn rule_set() -> RuleSet<LockMachine> {
    RuleSet::<LockMachine>::new()
        .invariant("held_token_valid", |s| match s.status {
            LockStatus::Unlocked => Ok(()),
            LockStatus::Held { token, .. } => ensure(
                token > 0 && token == s.last_token,
                "held lease token must be positive and equal to last_token",
            ),
        })
        .post("single_owner_mutual_exclusion", |old, ev, next, _fx| {
            if let LockStatus::Held {
                owner,
                token,
                expires_at,
            } = old.status
                && old.now < expires_at
                && next.now < expires_at
                && *ev != (LockEvent::Release { owner, token })
            {
                ensure(
                    next.active_owner() == Some((owner, token)),
                    "active unexpired lease was stolen or cleared",
                )?;
            }
            Ok(())
        })
        .post("fencing_token_strictly_monotonic", |old, _ev, next, _fx| {
            ensure(next.last_token >= old.last_token, "fencing token decreased")?;
            let new_grant =
                next.active_owner().is_some() && next.active_owner() != old.active_owner();
            ensure(
                !new_grant || next.last_token > old.last_token,
                "new lease grant did not strictly increment fencing token",
            )
        })
        .post("no_stale_write_effect", |old, _ev, _next, fx| {
            for LockEffect::ApplyWrite { owner, token } in fx {
                ensure(
                    old.active_owner() == Some((*owner, *token)) && *token == old.last_token,
                    "ApplyWrite emitted for stale, expired, or non-owner worker",
                )?;
            }
            Ok(())
        })
        .post("clock_monotonic", |old, _ev, next, _fx| {
            ensure(next.now >= old.now, "logical clock moved backwards")
        })
}

fn events_for(s: &LockState, workers: &[u8], tick: bool, grant: bool) -> Vec<LockEvent> {
    let mut evs = if tick {
        vec![LockEvent::Tick]
    } else {
        Vec::new()
    };
    let stale = s.last_token.saturating_sub(1);
    for &owner in workers {
        if grant || s.active_owner().is_some() {
            evs.push(LockEvent::Acquire { owner });
        }
        for token in [stale, s.last_token] {
            evs.push(LockEvent::Renew { owner, token });
            evs.push(LockEvent::Release { owner, token });
            evs.push(LockEvent::Write { owner, token });
        }
    }
    evs
}

/// Bounded event generator for exhaustive BFS verification.
#[must_use]
pub fn bfs_events(state: &LockState) -> Vec<LockEvent> {
    events_for(state, &[1, 2], state.now < 6, state.last_token < 3)
}

/// Richer event generator for seeded coverage-guided fuzzing and hybrid runs.
#[must_use]
pub fn fuzz_events(state: &LockState) -> Vec<LockEvent> {
    events_for(state, &[1, 2, 3], true, true)
}

/// Run exhaustive bounded BFS verification over [`LockMachine`].
pub fn verify_lock_bfs() -> Result<VerifyReport, Violation<LockMachine>> {
    let ctx = LockCtx { lease_ttl: 2 };
    verify_bfs(
        &rule_set(),
        LockState::new(),
        bfs_events,
        &ctx,
        BfsConfig::new(20_000),
    )
}

/// Run hybrid verification (bounded BFS + seeded coverage-guided fuzzing) over [`LockMachine`].
pub fn verify_lock_hybrid(seed: u64) -> Result<VerifyReport, Violation<LockMachine>> {
    let ctx = LockCtx { lease_ttl: 3 };
    let cfg = HybridConfig {
        bfs: BfsConfig::new(20),
        fuzz: FuzzConfig {
            seed,
            iterations: 500,
            max_steps: 24,
        },
    };
    verify_hybrid(&rule_set(), LockState::new(), fuzz_events, &ctx, cfg)
}
