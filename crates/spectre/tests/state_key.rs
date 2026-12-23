#![cfg(feature = "verify")]

use spectre::verify::engine::verify_with_key;
use spectre::verify::{Model, RuleSet, VerifyConfig, VerifyResultExt, ViolationKind};
use spectre::{HasPhase, Machine};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

impl HasPhase for UploadState {
    type Phase = UploadPhase;

    fn phase(&self) -> Self::Phase {
        self.phase
    }

    fn is_terminal(&self) -> bool {
        matches!(self.phase, UploadPhase::Done | UploadPhase::Failed)
    }
}

impl Machine for UploadMachine {
    type State = UploadState;
    type Event = UploadEvent;
    type Effect = &'static str;
    type Ctx = usize; // max_body

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        max_body: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        if matches!(state.phase, UploadPhase::Done | UploadPhase::Failed) {
            return None;
        }
        let mut next = state.clone();
        // Unbounded monotonic counter that would cause infinite state explosion without state_key
        next.request_id = next.request_id.wrapping_add(1);

        match (state.phase, event) {
            (UploadPhase::Idle, UploadEvent::Start) => {
                next.phase = UploadPhase::Receiving;
                Some((next, vec!["started"]))
            }
            (UploadPhase::Receiving, UploadEvent::Chunk(bytes)) => {
                if next.body.len() + bytes.len() <= *max_body {
                    next.body.extend_from_slice(bytes);
                    Some((next, vec![]))
                } else {
                    next.phase = UploadPhase::Failed;
                    Some((next, vec!["too_large"]))
                }
            }
            (UploadPhase::Receiving, UploadEvent::Finish) => {
                next.phase = UploadPhase::Done;
                Some((next, vec!["done"]))
            }
            (UploadPhase::Receiving, UploadEvent::Abort) => {
                next.phase = UploadPhase::Failed;
                Some((next, vec!["aborted"]))
            }
            (UploadPhase::Idle | UploadPhase::Receiving, UploadEvent::Tick) => Some((next, vec![])),
            _ => Some((next, vec![])),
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

    let model = Model::with_ctx(upload_init(), max_body, upload_events, rules)
        .state_key(|s: &UploadState| (s.phase, s.body.len()));

    let report = model.verify(100).assert_ok();
    assert!(report.exhaustive);
    assert!(report.used_state_key);
    assert!(
        report
            .format_pretty()
            .starts_with("PASS (exhaustive (modulo state_key)): "),
        "unexpected format_pretty: {}",
        report.format_pretty()
    );
    assert!(
        report
            .format_compact()
            .starts_with("PASS (exhaustive (modulo state_key)): "),
        "unexpected format_compact: {}",
        report.format_compact()
    );
    assert!(
        report.format_json().contains("\"used_state_key\":true"),
        "expected used_state_key in JSON: {}",
        report.format_json()
    );
    // Abstract states: Idle(0), Receiving(0..=3), Done(0..=3), Failed(0..=3) => at most 13 states
    assert!(
        report.states_explored <= 13,
        "expected <= 13 abstract states, got {}",
        report.states_explored
    );
    assert_eq!(report.phases_covered, 4);

    // KeyedModel::graph deduplicates via state_key without turbofish
    let graph = model.graph();
    assert_eq!(graph.initial, UploadPhase::Idle);
    assert_eq!(graph.phases.len(), 4);
    assert!(graph.terminals.contains(&UploadPhase::Done));
    assert!(graph.terminals.contains(&UploadPhase::Failed));

    // Also test standalone engine::verify_with_key
    let report2 = verify_with_key(
        &[upload_init()],
        &max_body,
        &RuleSet::<UploadMachine>::new().can_always_reach_terminal(),
        upload_events,
        VerifyConfig::exhaustive(100),
        |s| (s.phase, s.body.len()),
    )
    .expect("verify_with_key should succeed");
    assert!(report2.exhaustive);

    let report3 = verify_with_key(
        &[upload_init()],
        &max_body,
        &RuleSet::<UploadMachine>::new(),
        upload_events,
        VerifyConfig::exhaustive(100),
        |s| (s.phase, s.body.len()),
    )
    .expect("verify_with_key with seeds should succeed");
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

    let model = Model::with_ctx(upload_init(), max_body, upload_events, rules)
        .state_key(|s: &UploadState| (s.phase, s.body.len()));

    let err = model
        .verify(100)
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

    impl HasPhase for StuckState {
        type Phase = UploadPhase;

        fn phase(&self) -> Self::Phase {
            self.phase
        }

        fn is_terminal(&self) -> bool {
            self.phase == UploadPhase::Done
        }
    }

    impl Machine for StuckMachine {
        type State = StuckState;
        type Event = u8;
        type Effect = ();
        type Ctx = ();

        fn transition(s: &Self::State, ev: &Self::Event, _: &()) -> Option<(Self::State, Vec<()>)> {
            let mut next = s.clone();
            next.seq = next.seq.wrapping_add(1);
            match (s.phase, ev) {
                (UploadPhase::Idle, 0) => {
                    next.phase = UploadPhase::Done;
                    Some((next, vec![]))
                }
                (UploadPhase::Idle, 1) => {
                    next.phase = UploadPhase::Receiving;
                    Some((next, vec![]))
                }
                // Receiving can never reach Done (livelock with incrementing seq!)
                (UploadPhase::Receiving, _) => Some((next, vec![])),
                _ => None,
            }
        }
    }

    let rules = RuleSet::<StuckMachine>::new().can_always_reach_terminal();
    let err = Model::new(
        StuckState {
            phase: UploadPhase::Idle,
            seq: 0,
        },
        |_| vec![0, 1],
        rules,
    )
    .state_key(|s: &StuckState| s.phase)
    .verify(100)
    .expect_err("must detect livelock even with unbounded seq");

    assert_eq!(err.kind, ViolationKind::Liveness);
    assert_eq!(err.rule, "can_always_reach_terminal");
    assert_eq!(err.state.phase, UploadPhase::Receiving);
}

#[test]
fn state_key_warns_when_collision_merges_phases_or_terminal_status() {
    let max_body = 3;
    // Deliberately unsound key that separates Idle from everything else, so Receiving
    // (non-terminal) is expanded and collides with Done/Failed (terminal, different phase).
    let report = Model::with_ctx(
        upload_init(),
        max_body,
        upload_events,
        RuleSet::<UploadMachine>::new(),
    )
    .state_key(|s: &UploadState| matches!(s.phase, UploadPhase::Idle))
    .verify(100)
    .expect("no invariant failure expected");

    assert!(report.used_state_key);
    assert!(
        report
            .lints
            .iter()
            .any(|w| { w.rule == "state_key_soundness" && w.message.contains("different phases") }),
        "expected phase collision lint warning, got: {:?}",
        report.lints
    );
    assert!(
        report.lints.iter().any(|w| {
            w.rule == "state_key_soundness" && w.message.contains("terminal and non-terminal")
        }),
        "expected terminal collision lint warning, got: {:?}",
        report.lints
    );
}
