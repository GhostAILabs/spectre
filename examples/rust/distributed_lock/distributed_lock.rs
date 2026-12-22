//! Distributed lock / lease state machine with monotonic fencing tokens.
//!
//! Models lock acquisition, renewal, lease expiry, and fenced writes across workers,
//! and proves mutual exclusion, strictly monotonic fencing tokens, and no stale writes.

use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use spectre::verify::{RuleSet, VerifyConfig, VerifyReport, Violation, ensure, verify};
use spectre::{HasPhase, Machine, Phase, TokioDriver};

// ---------------------------------------------------------------------------
// State, Event, Effect, Context
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Phase)]
#[phase(name = LockPhase)]
enum LockStatus {
    #[default]
    Unlocked,
    Held {
        owner: u8,
        token: u64,
        expires_at: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct LockCtx {
    lease_ttl: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
struct LockState {
    status: LockStatus,
    now: u64,
    last_token: u64,
}

impl LockState {
    const fn new() -> Self {
        Self {
            status: LockStatus::Unlocked,
            now: 0,
            last_token: 0,
        }
    }

    #[cfg(test)]
    fn phase(&self) -> LockPhase {
        self.status.phase()
    }

    const fn active_owner(&self) -> Option<(u8, u64)> {
        match self.status {
            LockStatus::Held {
                owner,
                token,
                expires_at,
            } if self.now < expires_at => Some((owner, token)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum LockEvent {
    Acquire { owner: u8 },
    Renew { owner: u8, token: u64 },
    Release { owner: u8, token: u64 },
    Tick,
    Write { owner: u8, token: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockEffect {
    ApplyWrite { owner: u8, token: u64 },
}

// ---------------------------------------------------------------------------
// Machine
// ---------------------------------------------------------------------------

struct LockMachine;

impl LockMachine {
    fn grant_lease(state: &LockState, owner: u8, ctx: &LockCtx) -> LockState {
        let mut next = *state;
        next.last_token = next.last_token.saturating_add(1);
        next.status = LockStatus::Held {
            owner,
            token: next.last_token,
            expires_at: next.now.saturating_add(ctx.lease_ttl),
        };
        next
    }

    fn on_unlocked(
        state: &LockState,
        event: &LockEvent,
        ctx: &LockCtx,
    ) -> (LockState, Vec<LockEffect>) {
        let mut next = *state;
        match *event {
            LockEvent::Tick => next.now = next.now.saturating_add(1),
            LockEvent::Acquire { owner } if ctx.lease_ttl > 0 => {
                next = Self::grant_lease(state, owner, ctx);
            }
            _ => {}
        }
        (next, Vec::new())
    }

    fn on_held(
        state: &LockState,
        event: &LockEvent,
        ctx: &LockCtx,
    ) -> (LockState, Vec<LockEffect>) {
        let mut next = *state;
        let mut fx = Vec::new();
        match *event {
            LockEvent::Tick => next.now = next.now.saturating_add(1),
            LockEvent::Acquire { owner } if ctx.lease_ttl > 0 && state.active_owner().is_none() => {
                next = Self::grant_lease(state, owner, ctx);
            }
            LockEvent::Renew { owner, token } if state.active_owner() == Some((owner, token)) => {
                next.status = LockStatus::Held {
                    owner,
                    token,
                    expires_at: next.now.saturating_add(ctx.lease_ttl),
                };
            }
            LockEvent::Release { owner, token } if matches!(state.status, LockStatus::Held { owner: o, token: t, .. } if o == owner && t == token) =>
            {
                next.status = LockStatus::Unlocked;
            }
            LockEvent::Write { owner, token } if state.active_owner() == Some((owner, token)) => {
                fx.push(LockEffect::ApplyWrite { owner, token });
            }
            _ => {}
        }
        (next, fx)
    }
}

impl Machine for LockMachine {
    type State = LockState;
    type Event = LockEvent;
    type Effect = LockEffect;
    type Ctx = LockCtx;
    type Phase = LockPhase;

    fn transition(
        state: &LockState,
        event: &LockEvent,
        ctx: &LockCtx,
    ) -> (LockState, Vec<LockEffect>) {
        spectre::phase_transitions!(Self::phase(state), state, event, ctx; {
            LockPhase::Unlocked => Self::on_unlocked,
            LockPhase::Held     => Self::on_held,
        })
    }

    fn phase(state: &LockState) -> LockPhase {
        state.status.phase()
    }

    fn is_terminal(state: &LockState) -> bool {
        state.status.is_terminal()
    }
}

// ---------------------------------------------------------------------------
// Proofs & Event Generators
// ---------------------------------------------------------------------------

fn rule_set() -> RuleSet<LockMachine> {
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
            Ok::<_, &'static str>(())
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
            Ok::<_, &'static str>(())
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

fn bfs_events(state: &LockState) -> Vec<LockEvent> {
    events_for(state, &[1, 2], state.now < 6, state.last_token < 3)
}

fn fuzz_events(state: &LockState) -> Vec<LockEvent> {
    events_for(state, &[1, 2, 3], true, true)
}

#[allow(clippy::result_large_err)]
fn verify_lock_bfs() -> Result<VerifyReport<LockMachine>, Violation<LockMachine>> {
    let ctx = LockCtx { lease_ttl: 2 };
    verify(
        &LockState::new(),
        &ctx,
        &rule_set(),
        bfs_events,
        VerifyConfig::exhaustive(20_000),
    )
}

#[allow(clippy::result_large_err)]
fn verify_lock_hybrid(seed: u64) -> Result<VerifyReport<LockMachine>, Violation<LockMachine>> {
    let ctx = LockCtx { lease_ttl: 3 };
    let cfg = VerifyConfig::fuzz(500, 24, seed);
    verify(&LockState::new(), &ctx, &rule_set(), fuzz_events, cfg)
}

// ---------------------------------------------------------------------------
// Demo Binary
// ---------------------------------------------------------------------------

fn print_report(label: &str, res: Result<VerifyReport<LockMachine>, Violation<LockMachine>>) {
    let r = res.unwrap_or_else(|v| {
        eprintln!("FAIL ({label}): {v}");
        std::process::exit(1);
    });
    println!(
        "=== {label} ===\nPASS: {} states, {} transitions, {} phases, exhaustive={}",
        r.states_explored, r.transitions_checked, r.phases_covered, r.exhaustive
    );
}

async fn run_tokio_lease_demo() -> (LockState, Vec<LockEffect>) {
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    let applied: Arc<Mutex<Vec<LockEffect>>> = Arc::new(Mutex::new(Vec::new()));

    let producer = tokio::spawn(async move {
        // Worker 1 acquires lease (ttl = 2 ticks) and writes with token 1.
        tx.send(LockEvent::Acquire { owner: 1 }).await.unwrap();
        tx.send(LockEvent::Write { owner: 1, token: 1 })
            .await
            .unwrap();

        // Wait for on_tick (15ms) to advance the logical clock past lease_ttl (2 ticks).
        tokio::time::sleep(Duration::from_millis(65)).await;

        // Stale write from worker 1 is rejected; worker 2 acquires token 2 and writes.
        tx.send(LockEvent::Write { owner: 1, token: 1 })
            .await
            .unwrap();
        tx.send(LockEvent::Acquire { owner: 2 }).await.unwrap();
        tx.send(LockEvent::Write { owner: 2, token: 2 })
            .await
            .unwrap();
        drop(tx);
    });

    let applied_cb = Arc::clone(&applied);
    let final_state = TokioDriver::<LockMachine>::new(LockState::new(), LockCtx { lease_ttl: 2 })
        .on_tick(Duration::from_millis(15), || LockEvent::Tick)
        .run(rx, move |effect| {
            let applied = Arc::clone(&applied_cb);
            async move {
                applied.lock().unwrap().push(effect);
                Ok::<_, Infallible>(Vec::new())
            }
        })
        .await
        .unwrap();

    producer.await.unwrap();
    let effects = applied.lock().unwrap().clone();
    (final_state, effects)
}

#[tokio::main]
async fn main() {
    println!("=== Distributed Lock / Fencing Token Demo ===");
    let ctx = LockCtx { lease_ttl: 2 };
    let mut state = LockState::new();
    for event in [
        LockEvent::Acquire { owner: 1 },
        LockEvent::Write { owner: 1, token: 1 },
        LockEvent::Tick,
        LockEvent::Tick,
        LockEvent::Write { owner: 1, token: 1 },
        LockEvent::Acquire { owner: 2 },
        LockEvent::Write { owner: 1, token: 1 },
        LockEvent::Write { owner: 2, token: 2 },
        LockEvent::Release { owner: 2, token: 2 },
    ] {
        let (next, effects) = LockMachine::transition(&state, &event, &ctx);
        println!(
            "  {event:?} -> now={} token={} {:?} fx={effects:?}",
            next.now, next.last_token, next.status
        );
        state = next;
    }
    println!();
    print_report("Exhaustive BFS Verification", verify_lock_bfs());
    print_report("Hybrid Verification", verify_lock_hybrid(0x5EED_2002));

    let (final_state, effects) = run_tokio_lease_demo().await;
    println!(
        "=== TokioDriver (on_tick) Demo ===\nfinal: now={} token={} {:?}, applied={effects:?}",
        final_state.now, final_state.last_token, final_state.status
    );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use spectre::verify::ViolationKind;

    #[test]
    fn mutual_exclusion_renewal_and_stale_write_rejection() {
        let ctx = LockCtx { lease_ttl: 2 };
        let rules = rule_set();
        let s = LockState::new();

        // Worker 1 acquires token 1 (expires at t=2); worker 2 cannot steal active lease
        let (s, _) = rules
            .check_step(&s, &LockEvent::Acquire { owner: 1 }, &ctx)
            .unwrap();
        assert_eq!(s.phase(), LockPhase::Held);
        assert_eq!(s.active_owner(), Some((1, 1)));
        let (s, _) = rules
            .check_step(&s, &LockEvent::Acquire { owner: 2 }, &ctx)
            .unwrap();
        assert_eq!(s.active_owner(), Some((1, 1)));
        assert_eq!(s.last_token, 1);

        // Valid write, tick, renew -> expires at t=3
        let (s, fx) = rules
            .check_step(&s, &LockEvent::Write { owner: 1, token: 1 }, &ctx)
            .unwrap();
        assert_eq!(fx, vec![LockEffect::ApplyWrite { owner: 1, token: 1 }]);
        let (s, _) = rules.check_step(&s, &LockEvent::Tick, &ctx).unwrap();
        let (s, _) = rules
            .check_step(&s, &LockEvent::Renew { owner: 1, token: 1 }, &ctx)
            .unwrap();
        assert_eq!(s.active_owner(), Some((1, 1)));

        // Advance 2 ticks -> t=3, expired; stale write rejected
        let (s, _) = rules.check_step(&s, &LockEvent::Tick, &ctx).unwrap();
        let (s, _) = rules.check_step(&s, &LockEvent::Tick, &ctx).unwrap();
        assert_eq!(s.active_owner(), None);
        let (s, fx) = rules
            .check_step(&s, &LockEvent::Write { owner: 1, token: 1 }, &ctx)
            .unwrap();
        assert!(fx.is_empty());

        // Worker 2 acquires token 2; stale worker 1 cannot write or release
        let (s, _) = rules
            .check_step(&s, &LockEvent::Acquire { owner: 2 }, &ctx)
            .unwrap();
        assert_eq!(s.active_owner(), Some((2, 2)));
        let (s, fx) = rules
            .check_step(&s, &LockEvent::Write { owner: 1, token: 1 }, &ctx)
            .unwrap();
        assert!(fx.is_empty());
        let (s, _) = rules
            .check_step(&s, &LockEvent::Release { owner: 1, token: 1 }, &ctx)
            .unwrap();
        assert_eq!(s.active_owner(), Some((2, 2)));

        // Worker 2 writes and releases cleanly
        let (s, fx) = rules
            .check_step(&s, &LockEvent::Write { owner: 2, token: 2 }, &ctx)
            .unwrap();
        assert_eq!(fx, vec![LockEffect::ApplyWrite { owner: 2, token: 2 }]);
        let (s, _) = rules
            .check_step(&s, &LockEvent::Release { owner: 2, token: 2 }, &ctx)
            .unwrap();
        assert_eq!(s.phase(), LockPhase::Unlocked);
    }

    #[test]
    fn distributed_lock_verified_exhaustively_with_bfs() {
        let report = verify_lock_bfs().expect("all distributed-lock rules must hold under BFS");
        assert!(report.exhaustive, "BFS should exhaust bounded state space");
        assert_eq!(report.phases_covered, 2);
        assert!(report.states_explored >= 20);
        assert!(report.transitions_checked >= 200);
    }

    #[test]
    fn distributed_lock_verified_with_hybrid() {
        let report = verify_lock_hybrid(0xDEAD_BEEF)
            .expect("all distributed-lock rules must hold under hybrid");
        assert!(!report.exhaustive);
        assert_eq!(report.phases_covered, 2);
        assert!(report.transitions_checked > 500);
    }

    #[test]
    fn catches_violated_rule_and_shrinks_counterexample() {
        let ctx = LockCtx { lease_ttl: 2 };
        let init = LockState::new();
        let broken_rules = rule_set().post("forbid_writes_bug", |_old, _ev, _next, fx| {
            ensure(
                !fx.iter()
                    .any(|e| matches!(e, LockEffect::ApplyWrite { .. })),
                "ApplyWrite unexpectedly emitted",
            )
        });
        let cfg = VerifyConfig::fuzz(2_000, 24, 42);
        let violation = verify(&init, &ctx, &broken_rules, fuzz_events, cfg)
            .expect_err("broken post-condition must be caught");
        assert_eq!(violation.kind, ViolationKind::PostCondition);
        assert_eq!(violation.rule, "forbid_writes_bug");
        assert!(
            broken_rules
                .check_trace(&init, &violation.trace, &ctx)
                .is_err()
        );
        // Minimal trace: Acquire { owner } -> Write { owner, token: 1 }
        assert_eq!(violation.trace.len(), 2);
    }

    #[tokio::test]
    async fn tokio_driver_expires_lease_on_tick() {
        let (final_state, effects) = run_tokio_lease_demo().await;
        assert!(
            final_state.now >= 2,
            "expected >= 2 ticks, got {}",
            final_state.now
        );
        assert_eq!(final_state.last_token, 2);
        assert_eq!(final_state.active_owner(), Some((2, 2)));
        assert_eq!(
            effects,
            vec![
                LockEffect::ApplyWrite { owner: 1, token: 1 },
                LockEffect::ApplyWrite { owner: 2, token: 2 },
            ]
        );
    }
}
