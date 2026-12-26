//! Minimal role-based access-control state machine (Rust).
//! Proves viewers never escalate to Editor or write, and revoked sessions stay silent.

use spectre::{Actor, Machine, Phase};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Phase)]
#[phase(name = SessionPhase)]
enum SessionState {
    SignedOut,
    Viewer,
    Editor,
    #[terminal]
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum SessionEvent {
    LoginViewer,
    LoginEditor,
    Read,
    Write,
    DropToViewer,
    Revoke,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionEffect {
    ReadOk,
    WriteOk,
}

use {SessionEffect as Fx, SessionEvent as Ev, SessionState as S};
struct AccessControlMachine;

impl Machine for AccessControlMachine {
    type State = SessionState;
    type Event = SessionEvent;
    type Effect = SessionEffect;
    type Ctx = ();

    fn transition(s: &S, ev: &Ev, _: &()) -> Option<(S, Vec<Fx>)> {
        match (s, ev) {
            (S::SignedOut, Ev::LoginViewer) => Some((S::Viewer, vec![])),
            (S::SignedOut, Ev::LoginEditor) => Some((S::Editor, vec![])),
            (S::Viewer | S::Editor, Ev::Read) => Some((*s, vec![Fx::ReadOk])),
            (S::Editor, Ev::Write) => Some((*s, vec![Fx::WriteOk])),
            (S::Editor, Ev::DropToViewer) => Some((S::Viewer, vec![])),
            (S::SignedOut | S::Viewer | S::Editor, Ev::Revoke) => Some((S::Revoked, vec![])),
            _ => None,
        }
    }
}

fn main() {
    use Ev::*;
    let mut actor = Actor::<AccessControlMachine>::standalone(S::SignedOut, ());
    let script = [LoginEditor, Read, Write, DropToViewer, Write, Revoke, Read];
    for ev in script {
        let out = actor.step(&ev);
        println!(
            "{ev:?} -> {:?} accepted={} fx={:?}",
            actor.state(),
            out.accepted,
            out.effects.into_vec()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{AccessControlMachine as M, *};
    use spectre::verify::{Proof, RuleSet, VerifyResultExt};

    fn events(_: &S) -> Vec<Ev> {
        use Ev::*;
        vec![LoginViewer, LoginEditor, Read, Write, DropToViewer, Revoke]
    }

    #[test]
    fn verify_access_controls() {
        let rules = RuleSet::<M>::new()
            .forbid_transition(SessionPhase::Viewer, SessionPhase::Editor)
            .forbid_effect_in(SessionPhase::Viewer, "viewers never emit WriteOk", |fx| {
                *fx == Fx::WriteOk
            })
            .can_always_reach_terminal()
            .terminal_immutable()
            .require_phases(SessionPhase::ALL);
        let report = Proof::new(S::SignedOut, events, rules)
            .verify(10_000)
            .assert_ok();
        assert_eq!(report.phases_reached, SessionPhase::ALL.len());
    }

    #[test]
    fn readme_mermaid_matches_phase_graph() {
        let mermaid = Proof::new(S::SignedOut, events, RuleSet::<M>::new())
            .graph()
            .to_mermaid();
        let expected = format!("```mermaid\n{mermaid}```");
        let readme = include_str!("README.md").replace("\r\n", "\n");
        assert!(
            readme.contains(&expected),
            "examples/rust/access_controls/README.md Mermaid diagram drifted:\n{expected}"
        );
    }
}
