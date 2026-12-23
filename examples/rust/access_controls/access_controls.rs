//! Session role & access-control state machine built with `Machine` + `Actor`.
//! Verifies no read-only write escalation, no actions after revoke, and clean terminals.

use spectre::{Actor, HasPhase, Machine, Phase};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Phase)]
#[phase(name = SessionPhase)]
enum SessionState {
    SignedOut,
    ReadOnly,
    ReadWrite,
    #[terminal]
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum SessionEvent {
    AuthReadOnly,
    AuthReadWrite,
    Read,
    Write,
    Revoke,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionEffect {
    Read,
    Write,
}

use {SessionEffect as Fx, SessionEvent as Ev, SessionState as S};
type Step = (S, Vec<Fx>);
struct AccessControlMachine;

fn on_signed_out(s: &S, ev: &Ev, _: &()) -> Step {
    match ev {
        Ev::AuthReadOnly => (S::ReadOnly, vec![]),
        Ev::AuthReadWrite => (S::ReadWrite, vec![]),
        Ev::Revoke => (S::Revoked, vec![]),
        _ => (*s, vec![]),
    }
}
fn on_read_only(s: &S, ev: &Ev, _: &()) -> Step {
    match ev {
        Ev::Read => (*s, vec![Fx::Read]),
        Ev::Revoke => (S::Revoked, vec![]),
        _ => (*s, vec![]),
    }
}
fn on_read_write(s: &S, ev: &Ev, _: &()) -> Step {
    match ev {
        Ev::Read => (*s, vec![Fx::Read]),
        Ev::Write => (*s, vec![Fx::Write]),
        Ev::Revoke => (S::Revoked, vec![]),
        _ => (*s, vec![]),
    }
}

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
    fn transition(s: &S, ev: &Ev, ctx: &()) -> Step {
        spectre::phase_transitions!(Self::phase(s), s, ev, ctx; {
            SessionPhase::SignedOut => on_signed_out,
            SessionPhase::ReadOnly  => on_read_only,
            SessionPhase::ReadWrite => on_read_write,
            terminal: SessionPhase::Revoked,
        })
    }
}

fn main() {
    use Ev::*;
    let mut actor = Actor::<AccessControlMachine>::standalone(S::SignedOut, ());
    for ev in [AuthReadOnly, Read, Write, AuthReadWrite, Revoke, Read] {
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
        vec![AuthReadOnly, AuthReadWrite, Read, Write, Revoke]
    }
    // A read-only session can never reach ReadWrite or emit a Write effect.
    fn no_read_only_write_escalation(o: &S, _: &Ev, n: &S, fx: &[Fx]) -> Result<(), &'static str> {
        ensure(
            *o != S::ReadOnly || (*n != S::ReadWrite && !fx.contains(&Fx::Write)),
            "read-only escalated to write",
        )
    }
    // Revoked sessions never emit read or write effects.
    fn no_action_after_revoke(o: &S, _: &Ev, _: &S, fx: &[Fx]) -> Result<(), &'static str> {
        ensure(*o != S::Revoked || fx.is_empty(), "effect after revoke")
    }

    #[test]
    fn verify_access_controls() {
        let base = || {
            RuleSet::<M>::new()
                .post(
                    "read-only sessions never gain write access",
                    no_read_only_write_escalation,
                )
                .post(
                    "revoked sessions never emit actions",
                    no_action_after_revoke,
                )
                .can_always_reach_terminal()
                .terminal_immutable()
        };
        let cfg = VerifyConfig::exhaustive(1_000);
        let rules = base().require_phases(SessionPhase::ALL);
        let r = assert_verified!(verify(&S::SignedOut, &(), &rules, events, cfg), exhaustive);
        assert!(r.lints.is_empty() && r.phases_covered == SessionPhase::ALL.len());

        // Starting directly in ReadOnly can never reach ReadWrite across any path.
        let ro = base().invariant("sessions starting read-only never reach ReadWrite", |s| {
            ensure(*s != S::ReadWrite, "reached ReadWrite from ReadOnly")
        });
        assert_verified!(verify(&S::ReadOnly, &(), &ro, events, cfg), exhaustive);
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
