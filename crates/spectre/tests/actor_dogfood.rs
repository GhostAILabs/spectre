#![cfg(feature = "verify")]

//! Dogfood formal verification of Spectre's own [`spectre::Actor`] lifecycle.
//!
//! Models the exact `Actor::run` / `drive_bounded_async` commit, effect-drain,
//! follow-up, cancellation, error, `max_effect_steps`, and resume protocol as a
//! Spectre [`Machine`] and exhaustively verifies its safety, work-conservation,
//! and liveness guarantees using [`Verifier::verify`].

use spectre::verify::{RuleSet, Verifier, VerifyConfig, VerifyResultExt};
use spectre::{HasPhase, Machine};

const MAX_COMMITS: u8 = 2;
const MAX_EFFECT_STEPS: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ActorPhase {
    /// No async driver call is in-flight; queues may be empty or waiting to resume.
    Idle,
    /// `Driver::on_commit(&next, &effects)` is in-flight for the front pending event.
    Committing,
    /// `Driver::handle(effect)` is in-flight for a single popped effect.
    HandlingEffect,
    /// Terminal target reached with all pending effects and events cleanly drained.
    Drained,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ActorProtocolState {
    phase: ActorPhase,
    /// Number of transitions durably committed (`0..=MAX_COMMITS`).
    committed_step: u8,
    /// Total effects emitted by all committed transitions so far.
    committed_effects_total: u8,
    /// Unstarted effects currently queued in `Actor::pending_effects`.
    pending_effects: u8,
    /// Uncommitted or follow-up events currently queued in `Actor::pending_events`.
    pending_events: u8,
    /// `1` while `Driver::handle` owns a popped effect, `0` otherwise.
    in_flight_effect: u8,
    /// Effects whose `Driver::handle` completed successfully.
    effects_completed: u8,
    /// In-flight effects that errored or were cancelled inside `Driver::handle`.
    effects_aborted: u8,
    /// Follow-up steps consumed in the current `Actor::run` call (`0..=MAX_EFFECT_STEPS`).
    effect_steps: u8,
}

impl HasPhase for ActorProtocolState {
    type Phase = ActorPhase;

    fn phase(&self) -> Self::Phase {
        self.phase
    }

    fn is_terminal(&self) -> bool {
        self.phase == ActorPhase::Drained
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActorEvent {
    /// `Driver::next_event` delivers a new external event when queues are empty.
    ReceiveExternalEvent,
    /// `Actor::run` pops the front effect from `pending_effects` and awaits `handle`.
    StartEffect,
    /// `Actor::run` peeks the front event from `pending_events` and awaits `on_commit`.
    StartCommit,
    /// `Driver::on_commit` succeeds: pop event, advance state, enqueue effects.
    CommitOk,
    /// `Driver::on_commit` returns `Err`: return `DriverError::Commit`, leaving state & queues intact.
    CommitFail,
    /// Future cancelled while awaiting `Driver::on_commit`: state & queues stay intact.
    CancelCommit,
    /// `Driver::handle` succeeds with no follow-up events.
    EffectOkNoFollowUp,
    /// `Driver::handle` succeeds with a follow-up event within `max_effect_steps`.
    EffectOkFollowUp,
    /// `Driver::handle` succeeds with a follow-up event that exceeds `max_effect_steps`;
    /// follow-up is still preserved in `pending_events` before returning `MaxEffectStepsExceeded`.
    EffectOkMaxStepsExceeded,
    /// `Driver::handle` returns `Err`: return `DriverError::Driver`, preserving remaining queues.
    EffectFail,
    /// Future cancelled while awaiting `Driver::handle`: remaining queues stay intact.
    CancelEffect,
    /// All commits and queued work are complete; actor reaches clean terminal `Drained`.
    DrainComplete,
}

struct ActorProtocolMachine;

impl Machine for ActorProtocolMachine {
    type State = ActorProtocolState;
    type Event = ActorEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        _ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        let mut next = *state;
        match (state.phase, event) {
            (ActorPhase::Idle, ActorEvent::StartEffect) if state.pending_effects > 0 => {
                next.pending_effects -= 1;
                next.in_flight_effect = 1;
                next.phase = ActorPhase::HandlingEffect;
                Some((next, Vec::new()))
            }
            (ActorPhase::Idle, ActorEvent::StartCommit)
                if state.pending_effects == 0
                    && state.pending_events > 0
                    && state.committed_step < MAX_COMMITS =>
            {
                next.phase = ActorPhase::Committing;
                Some((next, Vec::new()))
            }
            (ActorPhase::Idle, ActorEvent::ReceiveExternalEvent)
                if state.pending_effects == 0
                    && state.pending_events == 0
                    && state.committed_step < MAX_COMMITS =>
            {
                next.pending_events += 1;
                Some((next, Vec::new()))
            }
            (ActorPhase::Idle, ActorEvent::DrainComplete)
                if state.pending_effects == 0
                    && state.pending_events == 0
                    && state.committed_step == MAX_COMMITS =>
            {
                next.effect_steps = 0;
                next.phase = ActorPhase::Drained;
                Some((next, Vec::new()))
            }
            (ActorPhase::Committing, ActorEvent::CommitOk) => {
                let emitted = if state.committed_step == 0 { 2 } else { 1 };
                next.pending_events -= 1;
                next.committed_step += 1;
                next.pending_effects += emitted;
                next.committed_effects_total += emitted;
                next.phase = ActorPhase::Idle;
                Some((next, Vec::new()))
            }
            (ActorPhase::Committing, ActorEvent::CommitFail | ActorEvent::CancelCommit) => {
                // `run()` exits with `DriverError::Commit` or is cancelled:
                // committed state, `pending_events`, and `pending_effects` are untouched,
                // and the next `run()` starts with a fresh `effect_steps` budget.
                next.effect_steps = 0;
                next.phase = ActorPhase::Idle;
                Some((next, Vec::new()))
            }
            (ActorPhase::HandlingEffect, ActorEvent::EffectOkNoFollowUp) => {
                next.in_flight_effect = 0;
                next.effects_completed += 1;
                next.phase = ActorPhase::Idle;
                Some((next, Vec::new()))
            }
            (ActorPhase::HandlingEffect, ActorEvent::EffectOkFollowUp)
                if state.committed_step + state.pending_events < MAX_COMMITS
                    && state.effect_steps < MAX_EFFECT_STEPS =>
            {
                next.in_flight_effect = 0;
                next.effects_completed += 1;
                next.pending_events += 1;
                next.effect_steps += 1;
                next.phase = ActorPhase::Idle;
                Some((next, Vec::new()))
            }
            (ActorPhase::HandlingEffect, ActorEvent::EffectOkMaxStepsExceeded)
                if state.committed_step + state.pending_events < MAX_COMMITS
                    && state.effect_steps == MAX_EFFECT_STEPS =>
            {
                // Follow-up is pushed to `pending_events` BEFORE returning
                // `MaxEffectStepsExceeded`; the next `run()` resumes with fresh `effect_steps`.
                next.in_flight_effect = 0;
                next.effects_completed += 1;
                next.pending_events += 1;
                next.effect_steps = 0;
                next.phase = ActorPhase::Idle;
                Some((next, Vec::new()))
            }
            (ActorPhase::HandlingEffect, ActorEvent::EffectFail | ActorEvent::CancelEffect) => {
                // The in-flight effect failed/aborted inside `driver.handle`, while all
                // remaining unstarted `pending_effects` and `pending_events` stay intact.
                next.in_flight_effect = 0;
                next.effects_aborted += 1;
                next.effect_steps = 0;
                next.phase = ActorPhase::Idle;
                Some((next, Vec::new()))
            }
            _ => None,
        }
    }
}

fn events(state: &ActorProtocolState) -> Vec<ActorEvent> {
    match state.phase {
        ActorPhase::Idle => {
            if state.pending_effects > 0 {
                vec![ActorEvent::StartEffect]
            } else if state.pending_events > 0 && state.committed_step < MAX_COMMITS {
                vec![ActorEvent::StartCommit]
            } else if state.committed_step < MAX_COMMITS {
                vec![ActorEvent::ReceiveExternalEvent]
            } else {
                vec![ActorEvent::DrainComplete]
            }
        }
        ActorPhase::Committing => vec![
            ActorEvent::CommitOk,
            ActorEvent::CommitFail,
            ActorEvent::CancelCommit,
        ],
        ActorPhase::HandlingEffect => {
            let mut out = vec![
                ActorEvent::EffectOkNoFollowUp,
                ActorEvent::EffectFail,
                ActorEvent::CancelEffect,
            ];
            if state.committed_step + state.pending_events < MAX_COMMITS {
                if state.effect_steps < MAX_EFFECT_STEPS {
                    out.push(ActorEvent::EffectOkFollowUp);
                } else {
                    out.push(ActorEvent::EffectOkMaxStepsExceeded);
                }
            }
            out
        }
        ActorPhase::Drained => Vec::new(),
    }
}

#[test]
fn actor_lifecycle_protocol_is_exhaustively_verified() {
    let init = ActorProtocolState {
        phase: ActorPhase::Idle,
        committed_step: 0,
        committed_effects_total: 0,
        pending_effects: 0,
        pending_events: 0,
        in_flight_effect: 0,
        effects_completed: 0,
        effects_aborted: 0,
        effect_steps: 0,
    };

    let rules = RuleSet::<ActorProtocolMachine>::new()
        .invariant("work_conservation", |s| {
            let accounted =
                s.effects_completed + s.effects_aborted + s.in_flight_effect + s.pending_effects;
            if accounted != s.committed_effects_total {
                return Err("conserved effect work accounting diverged");
            }
            let expected_in_flight = u8::from(s.phase == ActorPhase::HandlingEffect);
            if s.in_flight_effect != expected_in_flight {
                return Err("in_flight_effect out of sync with HandlingEffect phase");
            }
            Ok(())
        })
        .invariant("pending_events_bounded", |s| {
            if s.committed_step + s.pending_events <= MAX_COMMITS {
                Ok(())
            } else {
                Err("pending_events exceeded remaining commit work")
            }
        })
        .invariant("drained_has_no_pending_work", |s| {
            if s.phase != ActorPhase::Drained {
                return Ok(());
            }
            if s.committed_step == MAX_COMMITS
                && s.pending_effects == 0
                && s.pending_events == 0
                && s.in_flight_effect == 0
            {
                Ok(())
            } else {
                Err("Drained phase reached with incomplete work")
            }
        })
        .post(
            "on_commit_fail_preserves_state_and_event",
            |prev, ev, next, _| {
                if matches!(ev, ActorEvent::CommitFail | ActorEvent::CancelCommit)
                    && (next.committed_step != prev.committed_step
                        || next.committed_effects_total != prev.committed_effects_total
                        || next.pending_events != prev.pending_events
                        || next.pending_effects != prev.pending_effects)
                {
                    return Err("failed/cancelled on_commit mutated state or dropped event");
                }
                Ok(())
            },
        )
        .post(
            "effect_interruption_preserves_queues",
            |prev, ev, next, _| {
                match ev {
                    ActorEvent::EffectFail | ActorEvent::CancelEffect
                        if next.committed_step != prev.committed_step
                            || next.pending_effects != prev.pending_effects
                            || next.pending_events != prev.pending_events =>
                    {
                        return Err(
                            "effect error/cancel dropped pending_effects or pending_events",
                        );
                    }
                    ActorEvent::EffectOkMaxStepsExceeded
                        if next.committed_step != prev.committed_step
                            || next.pending_effects != prev.pending_effects
                            || next.pending_events != prev.pending_events + 1
                            || next.effects_completed != prev.effects_completed + 1 =>
                    {
                        return Err("max_effect_steps dropped pending_effects or follow-up event");
                    }
                    _ => {}
                }
                Ok(())
            },
        )
        .post("work_never_lost_across_steps", |prev, _ev, next, _| {
            let prev_total = prev.effects_completed
                + prev.effects_aborted
                + prev.in_flight_effect
                + prev.pending_effects;
            let next_total = next.effects_completed
                + next.effects_aborted
                + next.in_flight_effect
                + next.pending_effects;
            if next_total >= prev_total {
                Ok(())
            } else {
                Err("conserved effect work decreased across transition")
            }
        })
        .allow_phase_transitions("actor_phase_order", |from, to| {
            matches!(
                (from, to),
                (ActorPhase::Idle, ActorPhase::Idle)
                    | (ActorPhase::Idle, ActorPhase::Committing)
                    | (ActorPhase::Idle, ActorPhase::HandlingEffect)
                    | (ActorPhase::Idle, ActorPhase::Drained)
                    | (ActorPhase::Committing, ActorPhase::Idle)
                    | (ActorPhase::HandlingEffect, ActorPhase::Idle)
            )
        })
        .terminal_immutable()
        .can_always_reach_terminal()
        .require_phases(&[
            ActorPhase::Idle,
            ActorPhase::Committing,
            ActorPhase::HandlingEffect,
            ActorPhase::Drained,
        ])
        .warn_vacuous_rules();

    let report = Verifier::new(init, events, rules)
        .verify(VerifyConfig::exhaustive(10_000))
        .assert_ok();

    assert!(report.exhaustive);
    assert!(
        report.lints.is_empty(),
        "unexpected lints: {:?}",
        report.lints
    );
    assert_eq!(report.dead_end_states, 0);
    assert_eq!(report.phases_covered, 4);
}
