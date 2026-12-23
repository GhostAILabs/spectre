//! Minimal role-based access-control state machine (Rust).
//! Proves viewers never escalate to Editor or write, and revoked sessions stay silent.

use spectre::{Actor, HasPhase, Machine, Phase};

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
    type Phase = SessionPhase;

    fn phase(s: &S) -> SessionPhase {
        s.phase()
    }
    fn is_terminal(s: &S) -> bool {
        s.is_terminal()
    }
    fn transition(s: &S, ev: &Ev, _: &()) -> (S, Vec<Fx>) {
        match (s, ev) {
            (S::SignedOut, Ev::LoginViewer) => (S::Viewer, vec![]),
            (S::SignedOut, Ev::LoginEditor) => (S::Editor, vec![]),
            (S::Viewer | S::Editor, Ev::Read) => (*s, vec![Fx::ReadOk]),
            (S::Editor, Ev::Write) => (*s, vec![Fx::WriteOk]),
            (S::Editor, Ev::DropToViewer) => (S::Viewer, vec![]),
            (S::SignedOut | S::Viewer | S::Editor, Ev::Revoke) => (S::Revoked, vec![]),
            _ => (*s, vec![]),
        }
    }
}

fn main() {
    use Ev::*;
    let mut actor = Actor::<AccessControlMachine>::standalone(S::SignedOut, ());
    let script = [LoginEditor, Read, Write, DropToViewer, Write, Revoke, Read];
    for ev in script {
        let fx = actor.dispatch(&ev);
        println!("{ev:?} -> {:?} fx={fx:?}", actor.state());
    }
}

#[cfg(test)]
mod tests {
    use super::{AccessControlMachine as M, *};
    use spectre::graph::PhaseGraph;
    use spectre::verify::{RuleSet, VerifyConfig, assert_verified, ensure, verify};

    fn events(_: &S) -> Vec<Ev> {
        use Ev::*;
        vec![LoginViewer, LoginEditor, Read, Write, DropToViewer, Revoke]
    }

    #[test]
    fn verify_access_controls() {
        let base = || {
            RuleSet::<M>::new()
                .post(
                    "viewers never escalate to Editor or emit WriteOk",
                    |o, _, n, fx| {
                        ensure(
                            *o != S::Viewer || (*n != S::Editor && !fx.contains(&Fx::WriteOk)),
                            "viewer escalated to Editor or emitted WriteOk",
                        )
                    },
                )
                .post("revoked sessions never emit actions", |o, _, _, fx| {
                    ensure(*o != S::Revoked || fx.is_empty(), "effect after revoke")
                })
                .can_always_reach_terminal()
                .terminal_immutable()
        };
        let cfg = VerifyConfig::exhaustive(100);
        let full = base().require_phases(SessionPhase::ALL);
        let r = assert_verified!(verify(&S::SignedOut, &(), &full, events, cfg), exhaustive);
        assert!(r.lints.is_empty() && r.phases_covered == SessionPhase::ALL.len());

        let r = assert_verified!(verify(&S::Viewer, &(), &base(), events, cfg), exhaustive);
        assert!(r.lints.is_empty());
    }

    #[test]
    fn readme_mermaid_matches_phase_graph() {
        let mermaid = PhaseGraph::from_machine::<M, _>(&S::SignedOut, &(), events).to_mermaid();
        let expected = format!("```mermaid\n{mermaid}```");
        assert!(
            include_str!("README.md").contains(&expected),
            "examples/rust/access_controls/README.md Mermaid diagram drifted:\n{expected}"
        );
    }
}
