#![cfg(feature = "verify")]

use spectre::Machine;
use spectre::verify::{
    Model, RuleSet, VerifyConfig, ViolationKind, verify_from_seeds_with_key, verify_with_key,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum UploadPhase {
    Idle,
    Receiving,
    Done,
    Failed,
}

/// Intentionally does NOT implement `Hash` to verify that `verify_with_key`
/// and `Model::state_key` only require the projected key `K` to be `Eq + Hash`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct UploadState {
    phase: UploadPhase,
    request_id: u64,
    body: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum UploadEvent {
    Start,
    Chunk(Vec<u8>),
    Finish,
    Abort,
    Tick,
}

struct UploadMachine;

impl Machine for UploadMachine {
    type State = UploadState;
    type Event = UploadEvent;
    type Effect = &'static str;
    type Ctx = usize; // max_body
    type Phase = UploadPhase;

    fn phase(state: &Self::State) -> Self::Phase {
        state.phase
    }

    fn is_terminal(state: &Self::State) -> bool {
        matches!(state.phase, UploadPhase::Done | UploadPhase::Failed)
    }

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        max_body: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        let mut next = state.clone();
        // Unbounded monotonic counter that would cause infinite state explosion without state_key
        next.request_id = next.request_id.wrapping_add(1);

        match (state.phase, event) {
            (UploadPhase::Idle, UploadEvent::Start) => {
                next.phase = UploadPhase::Receiving;
                (next, vec!["started"])
            }
            (UploadPhase::Receiving, UploadEvent::Chunk(bytes)) => {
                if next.body.len() + bytes.len() <= *max_body {
                    next.body.extend_from_slice(bytes);
                    (next, vec![])
                } else {
                    next.phase = UploadPhase::Failed;
                    (next, vec!["too_large"])
                }
            }
            (UploadPhase::Receiving, UploadEvent::Finish) => {
                next.phase = UploadPhase::Done;
                (next, vec!["done"])
            }
            (UploadPhase::Receiving, UploadEvent::Abort) => {
                next.phase = UploadPhase::Failed;
                (next, vec!["aborted"])
            }
            (UploadPhase::Idle | UploadPhase::Receiving, UploadEvent::Tick) => (next, vec![]),
            (UploadPhase::Done | UploadPhase::Failed, _) => (state.clone(), vec![]),
            _ => (next, vec![]),
        }
    }
}

fn upload_init() -> UploadState {
    UploadState {
        phase: UploadPhase::Idle,
        request_id: 0,
        body: Vec::new(),
    }
}

fn upload_events(s: &UploadState) -> Vec<UploadEvent> {
    match s.phase {
        UploadPhase::Idle => vec![UploadEvent::Start, UploadEvent::Tick],
        UploadPhase::Receiving => vec![
            UploadEvent::Chunk(b"a".to_vec()),
            UploadEvent::Chunk(b"bc".to_vec()),
            UploadEvent::Finish,
            UploadEvent::Abort,
            UploadEvent::Tick,
        ],
        UploadPhase::Done | UploadPhase::Failed => vec![UploadEvent::Tick],
    }
}

#[test]
fn state_key_terminates_exhaustively_with_unbounded_payload_and_id() {
    let max_body = 3;
    let rules = RuleSet::<UploadMachine>::new()
        .invariant("body_within_bound", move |s| {
            (s.body.len() <= max_body)
                .then_some(())
                .ok_or("body exceeded max_body")
        })
        .in_phase(UploadPhase::Idle, "empty_when_idle", |s| {
            s.body.is_empty().then_some(()).ok_or("idle had body")
        })
        .can_always_reach_terminal()
        .terminal_immutable();

    let model = Model::new(max_body, upload_events, rules)
        .state_key(|s: &UploadState| (s.phase, s.body.len()));

    let report = model
        .verify_exhaustive(&upload_init(), 100)
        .expect("should verify exhaustively in finite abstract states");
    assert!(report.exhaustive);
    // Abstract states: Idle(0), Receiving(0..=3), Done(0..=3), Failed(0..=3) => at most 13 states
    assert!(
        report.states_explored <= 13,
        "expected <= 13 abstract states, got {}",
        report.states_explored
    );
    assert_eq!(report.phases_covered, 4);

    // Also test standalone verify_with_key and verify_from_seeds_with_key
    let report2 = verify_with_key(
        &upload_init(),
        &max_body,
        &RuleSet::<UploadMachine>::new().can_always_reach_terminal(),
        upload_events,
        VerifyConfig::exhaustive(100),
        |s| (s.phase, s.body.len()),
    )
    .expect("verify_with_key should succeed");
    assert!(report2.exhaustive);

    let report3 = verify_from_seeds_with_key(
        &[upload_init()],
        &max_body,
        &RuleSet::<UploadMachine>::new(),
        upload_events,
        VerifyConfig::exhaustive(100),
        |s| (s.phase, s.body.len()),
    )
    .expect("verify_from_seeds_with_key should succeed");
    assert!(report3.exhaustive);
}

#[test]
fn state_key_catches_invariant_and_phase_scoped_violations() {
    let max_body = 3;
    // Deliberately stricter invariant that fails once body.len() > 1
    let rules =
        RuleSet::<UploadMachine>::new().in_phase(UploadPhase::Receiving, "max_one_byte", |s| {
            (s.body.len() <= 1)
                .then_some(())
                .ok_or("body exceeded 1 byte")
        });

    let model = Model::new(max_body, upload_events, rules)
        .state_key(|s: &UploadState| (s.phase, s.body.len()));

    let err = model
        .verify(&upload_init(), VerifyConfig::exhaustive(100))
        .expect_err("must catch phase-scoped invariant violation");
    assert_eq!(err.kind, ViolationKind::Invariant);
    assert_eq!(err.rule, "max_one_byte");
    // Counterexample trace must be shrunk and replayable on the full state
    assert_eq!(err.trace.len(), 2);
    assert_eq!(err.trace[0], UploadEvent::Start);
    assert_eq!(err.trace[1], UploadEvent::Chunk(b"bc".to_vec()));
    assert_eq!(err.state.body, b"bc");
}

#[test]
fn state_key_catches_liveness_violation() {
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct StuckState {
        phase: UploadPhase,
        seq: u64,
    }

    struct StuckMachine;

    impl Machine for StuckMachine {
        type State = StuckState;
        type Event = u8;
        type Effect = ();
        type Ctx = ();
        type Phase = UploadPhase;

        fn phase(s: &Self::State) -> Self::Phase {
            s.phase
        }

        fn is_terminal(s: &Self::State) -> bool {
            s.phase == UploadPhase::Done
        }

        fn transition(s: &Self::State, ev: &Self::Event, _: &()) -> (Self::State, Vec<()>) {
            let mut next = s.clone();
            next.seq = next.seq.wrapping_add(1);
            match (s.phase, ev) {
                (UploadPhase::Idle, 0) => {
                    next.phase = UploadPhase::Done;
                    (next, vec![])
                }
                (UploadPhase::Idle, 1) => {
                    next.phase = UploadPhase::Receiving;
                    (next, vec![])
                }
                // Receiving can never reach Done (livelock with incrementing seq!)
                (UploadPhase::Receiving, _) => (next, vec![]),
                _ => (s.clone(), vec![]),
            }
        }
    }

    let rules = RuleSet::<StuckMachine>::new().can_always_reach_terminal();
    let err = Model::new((), |_| vec![0, 1], rules)
        .state_key(|s: &StuckState| s.phase)
        .verify_exhaustive(
            &StuckState {
                phase: UploadPhase::Idle,
                seq: 0,
            },
            100,
        )
        .expect_err("must detect livelock even with unbounded seq");

    assert_eq!(err.kind, ViolationKind::Liveness);
    assert_eq!(err.rule, "can_always_reach_terminal");
    assert_eq!(err.state.phase, UploadPhase::Receiving);
}
