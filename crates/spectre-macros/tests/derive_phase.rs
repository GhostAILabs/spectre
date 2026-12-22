use std::collections::HashSet;

use spectre_core::{HasPhase, Machine};
use spectre_macros::Phase;

#[derive(Debug, Clone, PartialEq, Eq, Phase)]
enum JobState {
    Queued,
    Running(u32, String),
    #[terminal]
    Completed {
        exit_code: i32,
    },
    #[terminal]
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Phase)]
#[phase(name = CustomTrafficPhase)]
enum TrafficLight {
    Red,
    Yellow,
    Green,
}

mod visibility {
    use spectre_macros::Phase;

    #[derive(Debug, Clone, PartialEq, Eq, Phase)]
    pub enum DoorState {
        Closed,
        Open {
            angle_deg: u16,
        },
        #[terminal]
        Locked,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Phase)]
enum GenericState<T> {
    Pending(T),
    #[terminal]
    Done,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JobEvent {
    Start { pid: u32, worker: String },
    Finish { exit_code: i32 },
    Crash(String),
}

struct JobMachine;

impl Machine for JobMachine {
    type State = JobState;
    type Event = JobEvent;
    type Effect = ();
    type Ctx = ();
    type Phase = JobStatePhase;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        _ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        match (state, event) {
            (JobState::Queued, JobEvent::Start { pid, worker }) => {
                (JobState::Running(*pid, worker.clone()), Vec::new())
            }
            (JobState::Running(..), JobEvent::Finish { exit_code }) => (
                JobState::Completed {
                    exit_code: *exit_code,
                },
                Vec::new(),
            ),
            (JobState::Running(..), JobEvent::Crash(reason)) => {
                (JobState::Failed(reason.clone()), Vec::new())
            }
            _ => (state.clone(), Vec::new()),
        }
    }

    fn phase(state: &Self::State) -> Self::Phase {
        state.phase()
    }

    fn is_terminal(state: &Self::State) -> bool {
        state.is_terminal()
    }
}

#[test]
fn unit_tuple_and_struct_variants_with_default_name() {
    let queued = JobState::Queued;
    let running = JobState::Running(42, "worker-1".into());
    let completed = JobState::Completed { exit_code: 0 };
    let failed = JobState::Failed("oom".into());

    assert_eq!(queued.phase(), JobStatePhase::Queued);
    assert_eq!(running.phase(), JobStatePhase::Running);
    assert_eq!(completed.phase(), JobStatePhase::Completed);
    assert_eq!(failed.phase(), JobStatePhase::Failed);

    assert!(!queued.is_terminal());
    assert!(!running.is_terminal());
    assert!(completed.is_terminal());
    assert!(failed.is_terminal());

    // Generated phase enum derives Debug, Clone, Copy, PartialEq, Eq, Hash.
    let copied = queued.phase();
    let set: HashSet<JobStatePhase> = [copied, running.phase(), completed.phase(), failed.phase()]
        .into_iter()
        .collect();
    assert_eq!(set.len(), 4);
}

#[test]
fn custom_phase_name_and_non_terminal_defaults() {
    let states = [TrafficLight::Red, TrafficLight::Yellow, TrafficLight::Green];
    let expected = [
        CustomTrafficPhase::Red,
        CustomTrafficPhase::Yellow,
        CustomTrafficPhase::Green,
    ];

    for (state, phase) in states.iter().zip(expected) {
        assert_eq!(state.phase(), phase);
        assert!(!state.is_terminal());
    }
}

#[test]
fn preserves_visibility_and_supports_generics() {
    let closed = visibility::DoorState::Closed;
    assert_eq!(closed.phase(), visibility::DoorStatePhase::Closed);
    assert!(!closed.is_terminal());

    let open = visibility::DoorState::Open { angle_deg: 90 };
    assert_eq!(open.phase(), visibility::DoorStatePhase::Open);
    assert!(!open.is_terminal());

    let locked = visibility::DoorState::Locked;
    assert_eq!(locked.phase(), visibility::DoorStatePhase::Locked);
    assert!(locked.is_terminal());

    let pending = GenericState::Pending("payload");
    assert_eq!(pending.phase(), GenericStatePhase::Pending);
    assert!(!pending.is_terminal());

    let done: GenericState<&str> = GenericState::Done;
    assert_eq!(done.phase(), GenericStatePhase::Done);
    assert!(done.is_terminal());
}

#[test]
fn derived_has_phase_works_in_machine_impl() {
    let state = JobState::Queued;
    assert_eq!(JobMachine::phase(&state), JobStatePhase::Queued);
    assert!(!JobMachine::is_terminal(&state));

    let (running, _) = JobMachine::transition(
        &state,
        &JobEvent::Start {
            pid: 7,
            worker: "node-a".into(),
        },
        &(),
    );
    assert_eq!(JobMachine::phase(&running), JobStatePhase::Running);
    assert!(!JobMachine::is_terminal(&running));

    let (completed, _) = JobMachine::transition(&running, &JobEvent::Finish { exit_code: 0 }, &());
    assert_eq!(JobMachine::phase(&completed), JobStatePhase::Completed);
    assert!(JobMachine::is_terminal(&completed));

    let (failed, _) = JobMachine::transition(&running, &JobEvent::Crash("sigkill".into()), &());
    assert_eq!(JobMachine::phase(&failed), JobStatePhase::Failed);
    assert!(JobMachine::is_terminal(&failed));
}
