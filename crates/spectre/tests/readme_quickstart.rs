#![cfg(all(feature = "verify", feature = "derive"))]

//! Runs the access-control quickstart shown in the repository `README.md`: the buggy `Write`
//! handler must reproduce the counterexample block printed there, and the fixed handler must pass.
//! The full program is `examples/rust/access_controls/access_controls.rs`.

use spectre::verify::{Proof, RuleSet, VerifyReport, VerifyResultExt};
use spectre::{Machine, Phase};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Phase)]
#[phase(name = SessionPhase)]
enum SessionState {
    SignedOut,
    Viewer,
    Editor,
}

#[derive(Debug, Clone, Copy)]
enum SessionEvent {
    LoginViewer,
    LoginEditor,
    Read,
    Write,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionEffect {
    ReadOk,
    WriteOk,
}

use SessionEffect::{ReadOk, WriteOk};
use SessionEvent::{LoginEditor, LoginViewer, Read, Write};
use SessionState::{Editor, SignedOut, Viewer};

/// `VIEWER_WRITES = true` is the README's buggy `Write` arm; `false` is its fix.
struct AccessControlMachine<const VIEWER_WRITES: bool>;

impl<const VIEWER_WRITES: bool> Machine for AccessControlMachine<VIEWER_WRITES> {
    type State = SessionState;
    type Event = SessionEvent;
    type Effect = SessionEffect;
    type Ctx = ();

    fn transition(
        s: &SessionState,
        ev: &SessionEvent,
        _: &(),
    ) -> Option<(SessionState, Vec<SessionEffect>)> {
        match (s, ev) {
            (SignedOut, LoginViewer) => Some((Viewer, vec![])),
            (SignedOut, LoginEditor) => Some((Editor, vec![])),
            (Viewer | Editor, Read) => Some((*s, vec![ReadOk])),
            (Viewer, Write) if VIEWER_WRITES => Some((*s, vec![WriteOk])),
            (Editor, Write) => Some((*s, vec![WriteOk])),
            _ => None,
        }
    }
}

fn events(_: &SessionState) -> Vec<SessionEvent> {
    vec![LoginViewer, LoginEditor, Read, Write]
}

type Events = fn(&SessionState) -> Vec<SessionEvent>;

fn proof<const VIEWER_WRITES: bool>() -> Proof<AccessControlMachine<VIEWER_WRITES>, Events> {
    let rules = RuleSet::<AccessControlMachine<VIEWER_WRITES>>::new().forbid_effect_in(
        SessionPhase::Viewer,
        "viewers never emit WriteOk",
        |fx| *fx == SessionEffect::WriteOk,
    );
    Proof::new(SessionState::SignedOut, events as Events, rules)
}

#[test]
fn readme_quickstart_fixed_handler_passes() {
    let report = proof::<false>().verify(10_000).assert_ok();
    assert_eq!(report.phases_reached, SessionPhase::ALL.len());
}

#[test]
fn readme_quickstart_buggy_handler_matches_documented_counterexample() {
    let report = VerifyReport::from_result(proof::<true>().verify(10_000));
    let documented = format!(
        "```text\nverification failed with violation:\n{}\n```",
        report.format_pretty().trim_end()
    );
    let readme = include_str!("../../../README.md").replace("\r\n", "\n");
    assert!(
        readme.contains(&documented),
        "README.md counterexample drifted from real verifier output:\n{documented}"
    );
}
