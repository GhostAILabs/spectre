#![cfg(feature = "verify")]

use spectre::verify::engine::verify_with_key;
use spectre::verify::{RuleSet, Verifier, VerifyConfig, VerifyResultExt, ViolationKind};
use spectre::{HasPhase, Machine};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum UploadPhase {
    Idle,
    Receiving,
    Done,
    Failed,
}

/// Intentionally does NOT implement `Hash` to verify that `verify_with_key`
/// and `Verifier::state_key` only require the projected key `K` to be `Eq + Hash`.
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

    let model = Verifier::with_ctx(upload_init(), max_body, upload_events, rules)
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

    // KeyedVerifier::graph deduplicates via state_key without turbofish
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

    let model = Verifier::with_ctx(upload_init(), max_body, upload_events, rules)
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
    let err = Verifier::new(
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
    let report = Verifier::with_ctx(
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum TrapPhase {
    Init,
    Active,
    Primed,
    Done,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TrapState {
    phase: TrapPhase,
    armed: bool,
    exploded: bool,
}

impl HasPhase for TrapState {
    type Phase = TrapPhase;

    fn phase(&self) -> Self::Phase {
        self.phase
    }

    fn is_terminal(&self) -> bool {
        self.phase == TrapPhase::Done
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrapEvent {
    GoSafe,
    GoArmed,
    Step,
    Detonate,
}

struct DirectTrapMachine;

impl Machine for DirectTrapMachine {
    type State = TrapState;
    type Event = TrapEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &Self::State, ev: &Self::Event, _: &()) -> Option<(Self::State, Vec<()>)> {
        match (s.phase, ev) {
            (TrapPhase::Init, TrapEvent::GoSafe) => Some((
                TrapState {
                    phase: TrapPhase::Active,
                    armed: false,
                    exploded: false,
                },
                vec![],
            )),
            (TrapPhase::Init, TrapEvent::GoArmed) => Some((
                TrapState {
                    phase: TrapPhase::Active,
                    armed: true,
                    exploded: false,
                },
                vec![],
            )),
            (TrapPhase::Active, TrapEvent::Step) => Some((
                TrapState {
                    phase: TrapPhase::Done,
                    armed: s.armed,
                    exploded: s.armed,
                },
                vec![],
            )),
            _ => None,
        }
    }
}

struct TwoStepTrapMachine;

impl Machine for TwoStepTrapMachine {
    type State = TrapState;
    type Event = TrapEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &Self::State, ev: &Self::Event, _: &()) -> Option<(Self::State, Vec<()>)> {
        match (s.phase, ev) {
            (TrapPhase::Init, TrapEvent::GoSafe) => Some((
                TrapState {
                    phase: TrapPhase::Active,
                    armed: false,
                    exploded: false,
                },
                vec![],
            )),
            (TrapPhase::Init, TrapEvent::GoArmed) => Some((
                TrapState {
                    phase: TrapPhase::Active,
                    armed: true,
                    exploded: false,
                },
                vec![],
            )),
            (TrapPhase::Active, TrapEvent::Step) if !s.armed => Some((
                TrapState {
                    phase: TrapPhase::Done,
                    armed: false,
                    exploded: false,
                },
                vec![],
            )),
            (TrapPhase::Active, TrapEvent::Step) if s.armed => Some((
                TrapState {
                    phase: TrapPhase::Primed,
                    armed: true,
                    exploded: false,
                },
                vec![],
            )),
            (TrapPhase::Primed, TrapEvent::Detonate) => Some((
                TrapState {
                    phase: TrapPhase::Done,
                    armed: true,
                    exploded: true,
                },
                vec![],
            )),
            _ => None,
        }
    }
}

#[test]
fn bad_state_key_preserving_phase_and_terminal_fails_fast() {
    let init = TrapState {
        phase: TrapPhase::Init,
        armed: false,
        exploded: false,
    };
    let events = |s: &TrapState| match s.phase {
        TrapPhase::Init => vec![TrapEvent::GoSafe, TrapEvent::GoArmed],
        TrapPhase::Active => vec![TrapEvent::Step],
        TrapPhase::Primed => vec![TrapEvent::Detonate],
        TrapPhase::Done => vec![],
    };

    // Case A: Bad state_key `|s| s.phase` preserves phase & is_terminal, but collapses
    // `Active { armed: false }` with `Active { armed: true }` where 1 step hits a bug.
    // Behavioral congruence check catches the violation directly!
    let direct_rules = RuleSet::<DirectTrapMachine>::new().never("never_explode", |s| s.exploded);
    let err = Verifier::new(init.clone(), events, direct_rules)
        .state_key(|s: &TrapState| s.phase)
        .verify(100)
        .expect_err("1-step congruence check must catch violation hidden behind bad state_key");
    assert_eq!(err.kind, ViolationKind::Invariant);
    assert_eq!(err.rule, "never_explode");
    assert_eq!(err.trace, vec![TrapEvent::GoArmed, TrapEvent::Step]);

    // Case B: Bad state_key `|s| s.phase` collapses `Active { armed: false }` (steps to Done)
    // with `Active { armed: true }` (steps to Primed, 2 steps from bug).
    // 1-step congruence check sees different next_key values and emits `state_key_soundness`!
    let two_step_rules =
        RuleSet::<TwoStepTrapMachine>::new().never("never_explode", |s| s.exploded);
    let report = Verifier::new(init, events, two_step_rules)
        .state_key(|s: &TrapState| s.phase)
        .verify(100)
        .expect("no 1-step violation, should emit soundness lint");
    assert!(
        report
            .lints
            .iter()
            .any(|w| w.rule == "state_key_soundness" && w.message.contains("1-step behavior")),
        "expected behavioral congruence state_key_soundness lint, got: {:?}",
        report.lints
    );
}

#[test]
#[should_panic(expected = "state_key_soundness")]
fn bad_state_key_behavioral_mismatch_panics_on_assert_ok() {
    let init = TrapState {
        phase: TrapPhase::Init,
        armed: false,
        exploded: false,
    };
    let events = |s: &TrapState| match s.phase {
        TrapPhase::Init => vec![TrapEvent::GoSafe, TrapEvent::GoArmed],
        TrapPhase::Active => vec![TrapEvent::Step],
        TrapPhase::Primed => vec![TrapEvent::Detonate],
        TrapPhase::Done => vec![],
    };
    let rules = RuleSet::<TwoStepTrapMachine>::new().never("never_explode", |s| s.exploded);
    Verifier::new(init, events, rules)
        .state_key(|s: &TrapState| s.phase)
        .verify(100)
        .assert_ok();
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ThreeWayState {
    phase: TrapPhase,
    variant: u8,
    exploded: bool,
}

impl HasPhase for ThreeWayState {
    type Phase = TrapPhase;

    fn phase(&self) -> TrapPhase {
        self.phase
    }

    fn is_terminal(&self) -> bool {
        self.phase == TrapPhase::Done
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ThreeWayEvent {
    GoSafe0,
    GoSafe1,
    GoArmed2,
    Step,
}

struct ThreeWayTrapMachine;

impl Machine for ThreeWayTrapMachine {
    type State = ThreeWayState;
    type Event = ThreeWayEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &Self::State, ev: &Self::Event, _: &()) -> Option<(Self::State, Vec<()>)> {
        match (s.phase, ev) {
            (TrapPhase::Init, ThreeWayEvent::GoSafe0) => Some((
                ThreeWayState {
                    phase: TrapPhase::Active,
                    variant: 0,
                    exploded: false,
                },
                vec![],
            )),
            (TrapPhase::Init, ThreeWayEvent::GoSafe1) => Some((
                ThreeWayState {
                    phase: TrapPhase::Active,
                    variant: 1,
                    exploded: false,
                },
                vec![],
            )),
            (TrapPhase::Init, ThreeWayEvent::GoArmed2) => Some((
                ThreeWayState {
                    phase: TrapPhase::Active,
                    variant: 2,
                    exploded: false,
                },
                vec![],
            )),
            (TrapPhase::Active, ThreeWayEvent::Step) if s.variant < 2 => Some((
                ThreeWayState {
                    phase: TrapPhase::Done,
                    variant: s.variant,
                    exploded: false,
                },
                vec![],
            )),
            (TrapPhase::Active, ThreeWayEvent::Step) => Some((
                ThreeWayState {
                    phase: TrapPhase::Done,
                    variant: s.variant,
                    exploded: true,
                },
                vec![],
            )),
            _ => None,
        }
    }
}

#[test]
fn state_key_three_way_collision_catches_third_diverging_state() {
    let init = ThreeWayState {
        phase: TrapPhase::Init,
        variant: 0,
        exploded: false,
    };
    let events = |s: &ThreeWayState| match s.phase {
        TrapPhase::Init => vec![
            ThreeWayEvent::GoSafe0,
            ThreeWayEvent::GoSafe1,
            ThreeWayEvent::GoArmed2,
        ],
        TrapPhase::Active => vec![ThreeWayEvent::Step],
        TrapPhase::Primed | TrapPhase::Done => vec![],
    };
    let rules = RuleSet::<ThreeWayTrapMachine>::new().never("never_explode", |s| s.exploded);

    // 3 distinct states share `state_key == Active`:
    //   1st (`variant: 0`, canonical rep) and 2nd (`variant: 1`) are behaviorally identical,
    //   3rd (`variant: 2`) diverges into a bug on `Step`.
    // Keyed BFS must check EVERY distinct colliding state, not stop after the 2nd!
    let err = Verifier::new(init, events, rules)
        .state_key(|s: &ThreeWayState| s.phase)
        .verify(100)
        .expect_err("N-way congruence check must catch 3rd colliding state diverging into a bug");
    assert_eq!(err.kind, ViolationKind::Invariant);
    assert_eq!(err.rule, "never_explode");
    assert_eq!(
        err.trace,
        vec![ThreeWayEvent::GoArmed2, ThreeWayEvent::Step]
    );
}

#[test]
fn state_key_catches_colliding_states_with_different_enabled_events() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    enum ArmPhase {
        Ready,
        Done,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct ArmState {
        phase: ArmPhase,
        armed: bool,
    }

    impl HasPhase for ArmState {
        type Phase = ArmPhase;

        fn phase(&self) -> ArmPhase {
            self.phase
        }

        fn is_terminal(&self) -> bool {
            self.phase == ArmPhase::Done
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ArmEvent {
        Arm,
        Fire,
        Next,
    }

    struct ArmMachine;

    impl Machine for ArmMachine {
        type State = ArmState;
        type Event = ArmEvent;
        type Effect = &'static str;
        type Ctx = ();

        fn transition(
            s: &Self::State,
            ev: &Self::Event,
            _: &(),
        ) -> Option<(Self::State, Vec<&'static str>)> {
            match (s.phase, ev) {
                (ArmPhase::Ready, ArmEvent::Arm) => Some((
                    ArmState {
                        phase: ArmPhase::Ready,
                        armed: true,
                    },
                    vec![],
                )),
                (ArmPhase::Ready, ArmEvent::Fire) => Some((
                    ArmState {
                        phase: ArmPhase::Ready,
                        armed: s.armed,
                    },
                    vec![],
                )),
                (ArmPhase::Ready, ArmEvent::Next) => Some((
                    ArmState {
                        phase: ArmPhase::Done,
                        armed: s.armed,
                    },
                    vec![],
                )),
                _ => None,
            }
        }
    }

    let init = ArmState {
        phase: ArmPhase::Ready,
        armed: false,
    };
    let events = |s: &ArmState| match s.phase {
        ArmPhase::Ready if s.armed => vec![ArmEvent::Fire, ArmEvent::Next],
        ArmPhase::Ready => vec![ArmEvent::Arm, ArmEvent::Next],
        ArmPhase::Done => vec![],
    };

    let model =
        Verifier::new(init, events, RuleSet::<ArmMachine>::new()).state_key(|s: &ArmState| s.phase);

    let report = model.verify(100).expect("should emit soundness lint");
    assert!(
        report.lints.iter().any(|w| {
            w.rule == "state_key_soundness" && w.message.contains("different event sets")
        }),
        "expected enabled event set mismatch lint, got: {:?}",
        report.lints
    );

    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        model.verify(100).assert_ok();
    }));
    assert!(
        panic_res.is_err(),
        "assert_ok() must panic when colliding states enable different event sets"
    );
}

#[test]
fn state_key_catches_colliding_states_with_different_effects_of_same_length() {
    struct EffectDiffMachine;

    impl Machine for EffectDiffMachine {
        type State = TrapState;
        type Event = TrapEvent;
        type Effect = &'static str;
        type Ctx = ();

        fn transition(
            s: &Self::State,
            ev: &Self::Event,
            _: &(),
        ) -> Option<(Self::State, Vec<&'static str>)> {
            match (s.phase, ev) {
                (TrapPhase::Init, TrapEvent::GoSafe) => Some((
                    TrapState {
                        phase: TrapPhase::Active,
                        armed: false,
                        exploded: false,
                    },
                    vec![],
                )),
                (TrapPhase::Init, TrapEvent::GoArmed) => Some((
                    TrapState {
                        phase: TrapPhase::Active,
                        armed: true,
                        exploded: false,
                    },
                    vec![],
                )),
                (TrapPhase::Active, TrapEvent::Step) => {
                    let eff = if s.armed { "detonate" } else { "noop" };
                    Some((
                        TrapState {
                            phase: TrapPhase::Done,
                            armed: s.armed,
                            exploded: false,
                        },
                        vec![eff],
                    ))
                }
                _ => None,
            }
        }
    }

    let init = TrapState {
        phase: TrapPhase::Init,
        armed: false,
        exploded: false,
    };
    let events = |s: &TrapState| match s.phase {
        TrapPhase::Init => vec![TrapEvent::GoSafe, TrapEvent::GoArmed],
        TrapPhase::Active => vec![TrapEvent::Step],
        TrapPhase::Primed | TrapPhase::Done => vec![],
    };

    let report = Verifier::new(init, events, RuleSet::<EffectDiffMachine>::new())
        .state_key(|s: &TrapState| s.phase)
        .verify(100)
        .expect("should emit soundness lint");
    assert!(
        report.lints.iter().any(|w| {
            w.rule == "state_key_soundness" && w.message.contains("different effects")
        }),
        "expected differing effects lint, got: {:?}",
        report.lints
    );
}
