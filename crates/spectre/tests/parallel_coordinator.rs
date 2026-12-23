#![cfg(feature = "verify")]

use spectre::concurrency::check_lock_order;
use spectre::verify::engine::verify;
use spectre::verify::rules::ensure;
use spectre::verify::{RuleSet, VerifyConfig, ViolationKind};
use spectre::{HasPhase, Machine};

const NUM_WORKERS: usize = 2;
const MAX_QUEUED: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TerminationStatus {
    Running,
    DonePassed,
    DoneFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ShardLock {
    Frontier,
    VisitedA,
    VisitedB,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CoordinatorState {
    queued: u8,
    active_workers: u8,
    violation_found: bool,
    terminated: TerminationStatus,
    worker_locks: [Option<ShardLock>; NUM_WORKERS],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoordinatorEvent {
    WorkerClaim(usize),
    WorkerFinish {
        worker_id: usize,
        spawned: u8,
        found_violation: bool,
    },
    CheckTermination,
    AcquireLock(usize, ShardLock),
    ReleaseLock(usize),
}

#[derive(Debug, Clone, Copy)]
struct CoordinatorCtx {
    /// Deliberate bug toggle: when `true`, `CheckTermination` ignores `active_workers > 0`.
    ignore_active_workers: bool,
}

struct ParallelCoordinator;

impl HasPhase for CoordinatorState {
    type Phase = TerminationStatus;

    fn phase(&self) -> Self::Phase {
        self.terminated
    }

    fn is_terminal(&self) -> bool {
        matches!(
            self.terminated,
            TerminationStatus::DonePassed | TerminationStatus::DoneFailed
        )
    }
}

impl Machine for ParallelCoordinator {
    type State = CoordinatorState;
    type Event = CoordinatorEvent;
    type Effect = ();
    type Ctx = CoordinatorCtx;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        if state.is_terminal() {
            return (state.clone(), Vec::new());
        }

        let mut next = state.clone();
        match *event {
            CoordinatorEvent::WorkerClaim(worker_id) => {
                if worker_id < NUM_WORKERS
                    && next.queued > 0
                    && usize::from(next.active_workers) < NUM_WORKERS
                {
                    next.queued -= 1;
                    next.active_workers += 1;
                }
            }
            CoordinatorEvent::WorkerFinish {
                worker_id,
                spawned,
                found_violation,
            } => {
                if worker_id < NUM_WORKERS && next.active_workers > 0 {
                    next.active_workers -= 1;
                    next.queued = next.queued.saturating_add(spawned).min(MAX_QUEUED);
                    next.violation_found |= found_violation;
                }
            }
            CoordinatorEvent::CheckTermination => {
                if next.violation_found {
                    next.terminated = TerminationStatus::DoneFailed;
                } else if next.queued == 0
                    && (ctx.ignore_active_workers || next.active_workers == 0)
                {
                    next.terminated = TerminationStatus::DonePassed;
                }
            }
            CoordinatorEvent::AcquireLock(worker_id, lock) => {
                if worker_id < NUM_WORKERS && next.worker_locks[worker_id].is_none_or(|h| h < lock)
                {
                    next.worker_locks[worker_id] = Some(lock);
                }
            }
            CoordinatorEvent::ReleaseLock(worker_id) => {
                if worker_id < NUM_WORKERS {
                    next.worker_locks[worker_id] = None;
                }
            }
        }

        (next, Vec::new())
    }
}

fn init_coordinator() -> CoordinatorState {
    CoordinatorState {
        queued: 1,
        active_workers: 0,
        violation_found: false,
        terminated: TerminationStatus::Running,
        worker_locks: [None; NUM_WORKERS],
    }
}

fn coordinator_events(_state: &CoordinatorState) -> Vec<CoordinatorEvent> {
    let mut events = Vec::with_capacity(25);
    events.push(CoordinatorEvent::CheckTermination);

    for worker_id in 0..NUM_WORKERS {
        events.push(CoordinatorEvent::WorkerClaim(worker_id));
        for spawned in 0..=2 {
            events.push(CoordinatorEvent::WorkerFinish {
                worker_id,
                spawned,
                found_violation: false,
            });
            events.push(CoordinatorEvent::WorkerFinish {
                worker_id,
                spawned,
                found_violation: true,
            });
        }
        for lock in [
            ShardLock::Frontier,
            ShardLock::VisitedA,
            ShardLock::VisitedB,
        ] {
            events.push(CoordinatorEvent::AcquireLock(worker_id, lock));
        }
        events.push(CoordinatorEvent::ReleaseLock(worker_id));
    }

    events
}

fn coordinator_rules() -> RuleSet<ParallelCoordinator> {
    RuleSet::<ParallelCoordinator>::new()
        .invariant("no_premature_pass", |s| {
            ensure(
                s.terminated != TerminationStatus::DonePassed
                    || (s.queued == 0 && s.active_workers == 0),
                format!(
                    "DonePassed reached with queued={} active_workers={}",
                    s.queued, s.active_workers
                ),
            )
        })
        .invariant("no_missed_violation", |s| {
            ensure(
                !(s.terminated == TerminationStatus::DonePassed && s.violation_found),
                "DonePassed reached even though violation_found is true",
            )
        })
        .invariant("bounded_frontier_and_workers", |s| {
            ensure(
                s.queued <= MAX_QUEUED && usize::from(s.active_workers) <= NUM_WORKERS,
                format!(
                    "bounds exceeded: queued={}, active_workers={}",
                    s.queued, s.active_workers
                ),
            )
        })
        .post("terminal_is_absorbing", |old, _ev, next, effects| {
            ensure(
                !old.is_terminal()
                    || (next == old && next.terminated == old.terminated && effects.is_empty()),
                "terminal coordinator state must be absorbing",
            )
        })
}

#[test]
fn coordinator_safety_properties_hold_exhaustively() {
    let ctx = CoordinatorCtx {
        ignore_active_workers: false,
    };

    let report = verify(
        &[init_coordinator()],
        &ctx,
        &coordinator_rules(),
        coordinator_events,
        VerifyConfig::exhaustive(10_000),
    )
    .expect("valid parallel BFS coordinator must satisfy all safety rules");

    assert!(report.exhaustive, "state space must saturate exhaustively");
    assert_eq!(
        report.phases_covered, 3,
        "Running, DonePassed, and DoneFailed must all be reachable"
    );
}

#[test]
fn acyclic_shard_locks() {
    let ctx = CoordinatorCtx {
        ignore_active_workers: false,
    };

    let report = check_lock_order::<ParallelCoordinator, ShardLock, _, _, _>(
        &init_coordinator(),
        &ctx,
        coordinator_events,
        |state, event| match *event {
            CoordinatorEvent::AcquireLock(worker_id, _) if worker_id < NUM_WORKERS => {
                state.worker_locks[worker_id].into_iter().collect()
            }
            _ => Vec::new(),
        },
        |state, event| match *event {
            CoordinatorEvent::AcquireLock(worker_id, lock)
                if state.terminated == TerminationStatus::Running
                    && worker_id < NUM_WORKERS
                    && state.worker_locks[worker_id].is_none_or(|held| held < lock) =>
            {
                vec![lock]
            }
            _ => Vec::new(),
        },
        10_000,
    );
    assert!(
        report.is_ok(),
        "strict shard lock hierarchy (Frontier -> VisitedA -> VisitedB) must be acyclic"
    );
    let graph = report.graph.as_ref().expect("graph should be present");

    let edges: Vec<(ShardLock, ShardLock)> = graph.edges().map(|(&a, &b)| (a, b)).collect();
    assert_eq!(
        edges,
        vec![
            (ShardLock::Frontier, ShardLock::VisitedA),
            (ShardLock::Frontier, ShardLock::VisitedB),
            (ShardLock::VisitedA, ShardLock::VisitedB),
        ]
    );
}

#[test]
fn broken_termination_check_yields_shrunk_counterexample() {
    let buggy_ctx = CoordinatorCtx {
        ignore_active_workers: true,
    };

    let violation = verify(
        &[init_coordinator()],
        &buggy_ctx,
        &coordinator_rules(),
        coordinator_events,
        VerifyConfig::exhaustive(10_000),
    )
    .expect_err("ignoring active_workers in CheckTermination must be caught");

    assert_eq!(violation.kind, ViolationKind::Invariant);
    assert_eq!(violation.rule, "no_premature_pass");
    assert_eq!(
        violation.trace.len(),
        2,
        "shrunk counterexample should be WorkerClaim -> CheckTermination, got: {:?}",
        violation.trace
    );
    assert!(matches!(
        violation.trace.as_slice(),
        [
            CoordinatorEvent::WorkerClaim(_),
            CoordinatorEvent::CheckTermination
        ]
    ));
}
