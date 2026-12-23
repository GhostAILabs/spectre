//! Step-up auth & access-control state machine with expiring grants and lockout.
//! Verifies secret-reveal authorization, TTL/failure bounds, lockout, and read-only isolation.

use spectre::{Actor, HasPhase, Machine, Phase};

const MAX_TTL: u8 = 2;
const MAX_FAILURES: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Phase)]
#[phase(name = SessionPhase)]
enum SessionState {
    SignedOut,
    ReadOnly {
        can_step_up: bool,
    },
    StepUpPending {
        failures: u8,
    },
    Elevated {
        ttl: u8,
    },
    #[terminal]
    Locked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum SessionEvent {
    LoginReadOnly,
    LoginOwner,
    Read,
    RequestStepUp,
    StepUpOk,
    StepUpFail,
    RevealSecret,
    Tick,
    DropPrivilege,
    Revoke,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionEffect {
    ReadAllowed,
    SecretRevealed,
}

use {SessionEffect as Fx, SessionEvent as Ev, SessionState as S};
type Step = (S, Vec<Fx>);
struct AccessControlMachine;

fn on_signed_out(s: &S, ev: &Ev, _: &()) -> Step {
    match ev {
        Ev::LoginReadOnly => (S::ReadOnly { can_step_up: false }, vec![]),
        Ev::LoginOwner => (S::ReadOnly { can_step_up: true }, vec![]),
        Ev::Revoke => (S::Locked, vec![]),
        _ => (*s, vec![]),
    }
}

fn on_read_only(s: &S, ev: &Ev, _: &()) -> Step {
    let S::ReadOnly { can_step_up } = *s else {
        unreachable!()
    };
    match ev {
        Ev::Read => (*s, vec![Fx::ReadAllowed]),
        Ev::RequestStepUp if can_step_up => (S::StepUpPending { failures: 0 }, vec![]),
        Ev::Revoke => (S::Locked, vec![]),
        _ => (*s, vec![]),
    }
}

fn on_step_up_pending(s: &S, ev: &Ev, _: &()) -> Step {
    let S::StepUpPending { failures } = *s else {
        unreachable!()
    };
    match ev {
        Ev::StepUpOk => (S::Elevated { ttl: MAX_TTL }, vec![]),
        Ev::StepUpFail if failures + 1 >= MAX_FAILURES => (S::Locked, vec![]),
        Ev::StepUpFail => (
            S::StepUpPending {
                failures: failures + 1,
            },
            vec![],
        ),
        Ev::DropPrivilege => (S::ReadOnly { can_step_up: true }, vec![]),
        Ev::Revoke => (S::Locked, vec![]),
        _ => (*s, vec![]),
    }
}

fn on_elevated(s: &S, ev: &Ev, _: &()) -> Step {
    let S::Elevated { ttl } = *s else {
        unreachable!()
    };
    match ev {
        Ev::Read => (*s, vec![Fx::ReadAllowed]),
        Ev::RevealSecret if ttl > 0 => (*s, vec![Fx::SecretRevealed]),
        Ev::Tick if ttl <= 1 => (S::ReadOnly { can_step_up: true }, vec![]),
        Ev::Tick => (S::Elevated { ttl: ttl - 1 }, vec![]),
        Ev::DropPrivilege => (S::ReadOnly { can_step_up: true }, vec![]),
        Ev::Revoke => (S::Locked, vec![]),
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
            SessionPhase::SignedOut     => on_signed_out,
            SessionPhase::ReadOnly      => on_read_only,
            SessionPhase::StepUpPending => on_step_up_pending,
            SessionPhase::Elevated      => on_elevated,
            terminal: SessionPhase::Locked,
        })
    }
}

fn main() {
    use Ev::*;
    let mut actor = Actor::<AccessControlMachine>::standalone(S::SignedOut, ());
    let script = [
        LoginOwner,
        Read,
        RequestStepUp,
        StepUpOk,
        RevealSecret,
        Tick,
        Tick,
        RevealSecret,
        RequestStepUp,
        StepUpFail,
        StepUpFail,
        Read,
    ];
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
        vec![
            LoginReadOnly,
            LoginOwner,
            Read,
            RequestStepUp,
            StepUpOk,
            StepUpFail,
            RevealSecret,
            Tick,
            DropPrivilege,
            Revoke,
        ]
    }

    fn secret_requires_active_grant(o: &S, _: &Ev, _: &S, fx: &[Fx]) -> Result<(), &'static str> {
        ensure(
            !fx.contains(&Fx::SecretRevealed) || matches!(o, S::Elevated { ttl } if *ttl > 0),
            "SecretRevealed emitted without an active Elevated grant",
        )
    }

    fn ttl_within_bound(s: &S) -> Result<(), &'static str> {
        ensure(
            !matches!(s, S::Elevated { ttl } if *ttl == 0 || *ttl > MAX_TTL),
            "Elevated TTL out of bounds (1..=MAX_TTL)",
        )
    }

    fn failures_below_lockout(s: &S) -> Result<(), &'static str> {
        ensure(
            !matches!(s, S::StepUpPending { failures } if *failures >= MAX_FAILURES),
            "StepUpPending failures reached or exceeded MAX_FAILURES",
        )
    }

    fn no_action_after_lock(o: &S, _: &Ev, _: &S, fx: &[Fx]) -> Result<(), &'static str> {
        ensure(*o != S::Locked || fx.is_empty(), "effect after lock")
    }

    fn read_only_isolation(_: &S, _: &Ev, n: &S, fx: &[Fx]) -> Result<(), &'static str> {
        ensure(
            !matches!(n, S::StepUpPending { .. } | S::Elevated { .. })
                && !fx.contains(&Fx::SecretRevealed),
            "read-only session escalated or revealed a secret",
        )
    }

    #[test]
    fn verify_access_controls() {
        let base = || {
            RuleSet::<M>::new()
                .invariant("step-up TTL never exceeds MAX_TTL", ttl_within_bound)
                .invariant(
                    "step-up failures stay below MAX_FAILURES before lockout",
                    failures_below_lockout,
                )
                .post(
                    "sensitive actions require an active, non-expired step-up grant",
                    secret_requires_active_grant,
                )
                .post("locked sessions never emit actions", no_action_after_lock)
                .can_always_reach_terminal()
                .terminal_immutable()
        };
        let cfg = VerifyConfig::exhaustive(1_000);
        let rules = base().require_phases(SessionPhase::ALL);
        let r = assert_verified!(verify(&S::SignedOut, &(), &rules, events, cfg), exhaustive);
        assert!(r.lints.is_empty() && r.phases_covered == SessionPhase::ALL.len());

        // Starting directly in ReadOnly { can_step_up: false } with all events can never
        // escalate to StepUpPending/Elevated or emit SecretRevealed.
        let ro = base().post(
            "read-only sessions never escalate to Elevated or reveal secrets",
            read_only_isolation,
        );
        let ro_init = S::ReadOnly { can_step_up: false };
        assert_verified!(verify(&ro_init, &(), &ro, events, cfg), exhaustive);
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
