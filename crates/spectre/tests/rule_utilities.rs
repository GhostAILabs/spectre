#![cfg(all(feature = "derive", feature = "verify"))]
#![allow(clippy::result_large_err)]

//! Rigorous tests for `RuleOutcome` (`bool` vs `Result<(), &'static str>` / `Result<(), String>`)
//! and the 5 `RuleSet` utility wrappers:
//! - `.never`
//! - `.forbid_phase`
//! - `.forbid_transition`
//! - `.no_effects_in`
//! - `.forbid_effect_in`

use spectre::verify::engine;
use spectre::verify::rules::RuleOutcome;
use spectre::verify::{RuleSet, VerifyConfig, VerifyResult, ViolationKind};
use spectre::{Machine, MachinePhase, Phase};

fn verify<M, F>(
    init: &M::State,
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: VerifyConfig,
) -> VerifyResult<M>
where
    M: Machine,
    M::State: core::hash::Hash,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    engine::verify(core::slice::from_ref(init), ctx, rules, events, config)
}

fn verify_parallel<M, F>(
    init: &M::State,
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: VerifyConfig,
) -> VerifyResult<M>
where
    M: Machine,
    M::State: core::hash::Hash + Send + Sync,
    M::Event: Send + Sync,
    M::Ctx: Sync,
    MachinePhase<M>: Send + Sync,
    F: Fn(&M::State) -> Vec<M::Event> + Sync,
{
    engine::verify_parallel(core::slice::from_ref(init), ctx, rules, events, config)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Phase)]
#[phase(name = UtilPhase)]
enum UtilState {
    Init(u8),
    Active(u8),
    Danger(u8),
    #[terminal]
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UtilEvent {
    Start,
    Step,
    SelfLoop,
    EmitAllowed,
    EmitForbidden,
    EmitMixed,
    GoDanger,
    Finish,
    PokeDone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UtilEffect {
    Allowed,
    Forbidden,
}

#[derive(Debug, Clone, Copy, Default)]
struct UtilCtx {
    allow_danger: bool,
    allow_active_self_loop: bool,
    allow_init_to_done: bool,
    emit_in_init: bool,
    emit_in_done: bool,
    emit_forbidden_in_active: bool,
    emit_mixed_in_active: bool,
    emit_forbidden_in_init: bool,
    allow_step_past_limit: bool,
    emit_on_enter_done: bool,
    emit_on_exit_init: bool,
}

struct UtilMachine;

impl Machine for UtilMachine {
    type State = UtilState;
    type Event = UtilEvent;
    type Effect = UtilEffect;
    type Ctx = UtilCtx;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        match (*state, *event) {
            (UtilState::Init(n), UtilEvent::Start) => {
                let fx = if ctx.emit_on_exit_init {
                    vec![UtilEffect::Allowed]
                } else {
                    vec![]
                };
                Some((UtilState::Active(n), fx))
            }
            (UtilState::Init(n), UtilEvent::EmitAllowed) if ctx.emit_in_init => {
                Some((UtilState::Init(n), vec![UtilEffect::Allowed]))
            }
            (UtilState::Init(n), UtilEvent::EmitForbidden) if ctx.emit_forbidden_in_init => {
                Some((UtilState::Init(n), vec![UtilEffect::Forbidden]))
            }
            (UtilState::Init(_), UtilEvent::Finish) if ctx.allow_init_to_done => {
                let fx = if ctx.emit_on_enter_done {
                    vec![UtilEffect::Allowed]
                } else {
                    vec![]
                };
                Some((UtilState::Done, fx))
            }
            (UtilState::Active(n), UtilEvent::Step)
                if n < 2 || (ctx.allow_step_past_limit && n < 4) =>
            {
                Some((UtilState::Active(n + 1), vec![]))
            }
            (UtilState::Active(n), UtilEvent::SelfLoop) if ctx.allow_active_self_loop => {
                Some((UtilState::Active(n), vec![]))
            }
            (UtilState::Active(n), UtilEvent::EmitAllowed) => {
                Some((UtilState::Active(n), vec![UtilEffect::Allowed]))
            }
            (UtilState::Active(n), UtilEvent::EmitForbidden) if ctx.emit_forbidden_in_active => {
                Some((UtilState::Active(n), vec![UtilEffect::Forbidden]))
            }
            (UtilState::Active(n), UtilEvent::EmitMixed) if ctx.emit_mixed_in_active => Some((
                UtilState::Active(n),
                vec![
                    UtilEffect::Allowed,
                    UtilEffect::Forbidden,
                    UtilEffect::Allowed,
                ],
            )),
            (UtilState::Active(n), UtilEvent::GoDanger) if ctx.allow_danger && n >= 2 => {
                Some((UtilState::Danger(n), vec![]))
            }
            (UtilState::Active(_), UtilEvent::Finish) => {
                let fx = if ctx.emit_on_enter_done {
                    vec![UtilEffect::Allowed]
                } else {
                    vec![]
                };
                Some((UtilState::Done, fx))
            }
            (UtilState::Danger(_), UtilEvent::Finish) => Some((UtilState::Done, vec![])),
            (UtilState::Done, UtilEvent::PokeDone) if ctx.emit_in_done => {
                Some((UtilState::Done, vec![UtilEffect::Allowed]))
            }
            _ => None,
        }
    }
}

fn all_events(_: &UtilState) -> Vec<UtilEvent> {
    vec![
        UtilEvent::Start,
        UtilEvent::Step,
        UtilEvent::SelfLoop,
        UtilEvent::EmitAllowed,
        UtilEvent::EmitForbidden,
        UtilEvent::EmitMixed,
        UtilEvent::GoDanger,
        UtilEvent::Finish,
        UtilEvent::PokeDone,
    ]
}

const CFG: VerifyConfig = VerifyConfig::exhaustive(1_000);

// ---------------------------------------------------------------------------
// 1. RuleOutcome unit checks + bool vs Result<(), &'static str> equivalence
// ---------------------------------------------------------------------------

#[test]
fn rule_outcome_trait_direct_behavior() {
    assert_eq!(true.into_rule_result("my_rule"), Ok(()));
    assert_eq!(false.into_rule_result("my_rule"), Err("my_rule".to_owned()));
    assert_eq!(
        Ok::<(), &'static str>(()).into_rule_result("my_rule"),
        Ok(())
    );
    assert_eq!(
        Err("custom msg").into_rule_result("my_rule"),
        Err("custom msg".to_owned())
    );
    assert_eq!(
        Err("owned msg".to_owned()).into_rule_result("my_rule"),
        Err("owned msg".to_owned())
    );
}

#[test]
fn bool_vs_result_equivalence_invariant() {
    let bool_rules = RuleSet::<UtilMachine>::new().invariant(
        "counter_le_2",
        |s| !matches!(s, UtilState::Active(n) if *n > 2),
    );
    let res_rules = RuleSet::<UtilMachine>::new().invariant("counter_le_2", |s| {
        if matches!(s, UtilState::Active(n) if *n > 2) {
            Err("counter exceeded 2")
        } else {
            Ok(())
        }
    });

    // Passing case
    let clean = UtilCtx::default();
    let r_bool = verify(&UtilState::Init(0), &clean, &bool_rules, all_events, CFG).unwrap();
    let r_res = verify(&UtilState::Init(0), &clean, &res_rules, all_events, CFG).unwrap();
    assert_eq!(r_bool, r_res);

    // Failing case
    let bad = UtilCtx {
        allow_step_past_limit: true,
        ..UtilCtx::default()
    };
    let v_bool = verify(&UtilState::Init(0), &bad, &bool_rules, all_events, CFG).unwrap_err();
    let v_res = verify(&UtilState::Init(0), &bad, &res_rules, all_events, CFG).unwrap_err();
    assert_eq!(v_bool.kind, ViolationKind::Invariant);
    assert_eq!(v_bool.kind, v_res.kind);
    assert_eq!(v_bool.rule, v_res.rule);
    assert_eq!(v_bool.trace, v_res.trace);
    assert_eq!(v_bool.state, v_res.state);
    assert_eq!(v_bool.message, "counter_le_2");
    assert_eq!(v_res.message, "counter exceeded 2");
}

#[test]
fn bool_vs_result_equivalence_post() {
    let bool_rules = RuleSet::<UtilMachine>::new().post("no_forbidden_fx", |_, _, _, fx| {
        !fx.contains(&UtilEffect::Forbidden)
    });
    let res_rules = RuleSet::<UtilMachine>::new().post("no_forbidden_fx", |_, _, _, fx| {
        if fx.contains(&UtilEffect::Forbidden) {
            Err("saw forbidden effect")
        } else {
            Ok(())
        }
    });

    let clean = UtilCtx::default();
    let r_bool = verify(&UtilState::Init(0), &clean, &bool_rules, all_events, CFG).unwrap();
    let r_res = verify(&UtilState::Init(0), &clean, &res_rules, all_events, CFG).unwrap();
    assert_eq!(r_bool, r_res);

    let bad = UtilCtx {
        emit_forbidden_in_active: true,
        ..UtilCtx::default()
    };
    let v_bool = verify(&UtilState::Init(0), &bad, &bool_rules, all_events, CFG).unwrap_err();
    let v_res = verify(&UtilState::Init(0), &bad, &res_rules, all_events, CFG).unwrap_err();
    assert_eq!(v_bool.kind, ViolationKind::PostCondition);
    assert_eq!(v_bool.kind, v_res.kind);
    assert_eq!(v_bool.rule, v_res.rule);
    assert_eq!(v_bool.trace, v_res.trace);
    assert_eq!(v_bool.message, "no_forbidden_fx");
    assert_eq!(v_res.message, "saw forbidden effect");
}

#[test]
fn bool_vs_result_equivalence_in_phase() {
    let bool_rules = RuleSet::<UtilMachine>::new().in_phase(
        UtilPhase::Active,
        "active_cap",
        |s| matches!(s, UtilState::Active(n) if *n <= 2),
    );
    let res_rules = RuleSet::<UtilMachine>::new().in_phase(UtilPhase::Active, "active_cap", |s| {
        if matches!(s, UtilState::Active(n) if *n <= 2) {
            Ok(())
        } else {
            Err("active exceeded cap")
        }
    });

    let clean = UtilCtx::default();
    assert!(verify(&UtilState::Init(0), &clean, &bool_rules, all_events, CFG).is_ok());
    assert!(verify(&UtilState::Init(0), &clean, &res_rules, all_events, CFG).is_ok());

    let bad = UtilCtx {
        allow_step_past_limit: true,
        ..UtilCtx::default()
    };
    let v_bool = verify(&UtilState::Init(0), &bad, &bool_rules, all_events, CFG).unwrap_err();
    let v_res = verify(&UtilState::Init(0), &bad, &res_rules, all_events, CFG).unwrap_err();
    assert_eq!(v_bool.kind, ViolationKind::Invariant);
    assert_eq!(v_bool.kind, v_res.kind);
    assert_eq!(v_bool.rule, v_res.rule);
    assert_eq!(v_bool.trace, v_res.trace);
    assert_eq!(v_bool.message, "active_cap");
    assert_eq!(v_res.message, "active exceeded cap");
}

#[test]
fn bool_vs_result_equivalence_on_enter() {
    let bool_rules = RuleSet::<UtilMachine>::new().on_enter(
        UtilPhase::Done,
        "done_silent_entry",
        |_, _, _, fx| fx.is_empty(),
    );
    let res_rules = RuleSet::<UtilMachine>::new().on_enter(
        UtilPhase::Done,
        "done_silent_entry",
        |_, _, _, fx| {
            if fx.is_empty() {
                Ok(())
            } else {
                Err("emitted effect entering Done")
            }
        },
    );

    let clean = UtilCtx::default();
    assert!(verify(&UtilState::Init(0), &clean, &bool_rules, all_events, CFG).is_ok());
    assert!(verify(&UtilState::Init(0), &clean, &res_rules, all_events, CFG).is_ok());

    let bad = UtilCtx {
        emit_on_enter_done: true,
        ..UtilCtx::default()
    };
    let v_bool = verify(&UtilState::Init(0), &bad, &bool_rules, all_events, CFG).unwrap_err();
    let v_res = verify(&UtilState::Init(0), &bad, &res_rules, all_events, CFG).unwrap_err();
    assert_eq!(v_bool.kind, ViolationKind::PostCondition);
    assert_eq!(v_bool.kind, v_res.kind);
    assert_eq!(v_bool.rule, v_res.rule);
    assert_eq!(v_bool.trace, v_res.trace);
    assert_eq!(v_bool.message, "done_silent_entry");
    assert_eq!(v_res.message, "emitted effect entering Done");
}

#[test]
fn bool_vs_result_equivalence_on_exit() {
    let bool_rules = RuleSet::<UtilMachine>::new().on_exit(
        UtilPhase::Init,
        "init_silent_exit",
        |_, _, _, fx| fx.is_empty(),
    );
    let res_rules = RuleSet::<UtilMachine>::new().on_exit(
        UtilPhase::Init,
        "init_silent_exit",
        |_, _, _, fx| {
            if fx.is_empty() {
                Ok(())
            } else {
                Err("emitted effect exiting Init")
            }
        },
    );

    let clean = UtilCtx::default();
    assert!(verify(&UtilState::Init(0), &clean, &bool_rules, all_events, CFG).is_ok());
    assert!(verify(&UtilState::Init(0), &clean, &res_rules, all_events, CFG).is_ok());

    let bad = UtilCtx {
        emit_on_exit_init: true,
        ..UtilCtx::default()
    };
    let v_bool = verify(&UtilState::Init(0), &bad, &bool_rules, all_events, CFG).unwrap_err();
    let v_res = verify(&UtilState::Init(0), &bad, &res_rules, all_events, CFG).unwrap_err();
    assert_eq!(v_bool.kind, ViolationKind::PostCondition);
    assert_eq!(v_bool.kind, v_res.kind);
    assert_eq!(v_bool.rule, v_res.rule);
    assert_eq!(v_bool.trace, v_res.trace);
    assert_eq!(v_bool.message, "init_silent_exit");
    assert_eq!(v_res.message, "emitted effect exiting Init");
}

#[test]
fn bool_vs_result_equivalence_on_transition() {
    let bool_rules = RuleSet::<UtilMachine>::new().on_transition(
        UtilPhase::Active,
        UtilPhase::Active,
        "no_forbidden_on_active_step",
        |_, _, _, fx| !fx.contains(&UtilEffect::Forbidden),
    );
    let res_rules = RuleSet::<UtilMachine>::new().on_transition(
        UtilPhase::Active,
        UtilPhase::Active,
        "no_forbidden_on_active_step",
        |_, _, _, fx| {
            if fx.contains(&UtilEffect::Forbidden) {
                Err("forbidden during Active -> Active")
            } else {
                Ok(())
            }
        },
    );

    let clean = UtilCtx::default();
    assert!(verify(&UtilState::Init(0), &clean, &bool_rules, all_events, CFG).is_ok());
    assert!(verify(&UtilState::Init(0), &clean, &res_rules, all_events, CFG).is_ok());

    let bad = UtilCtx {
        emit_forbidden_in_active: true,
        ..UtilCtx::default()
    };
    let v_bool = verify(&UtilState::Init(0), &bad, &bool_rules, all_events, CFG).unwrap_err();
    let v_res = verify(&UtilState::Init(0), &bad, &res_rules, all_events, CFG).unwrap_err();
    assert_eq!(v_bool.kind, ViolationKind::PostCondition);
    assert_eq!(v_bool.kind, v_res.kind);
    assert_eq!(v_bool.rule, v_res.rule);
    assert_eq!(v_bool.trace, v_res.trace);
    assert_eq!(v_bool.message, "no_forbidden_on_active_step");
    assert_eq!(v_res.message, "forbidden during Active -> Active");
}

// ---------------------------------------------------------------------------
// 2. .never utility
// ---------------------------------------------------------------------------

#[test]
fn never_passes_when_unreachable() {
    let rules = RuleSet::<UtilMachine>::new().never(
        "over_limit",
        |s| matches!(s, UtilState::Active(n) if *n > 2),
    );
    let clean = UtilCtx::default();

    let seq = verify(&UtilState::Init(0), &clean, &rules, all_events, CFG).unwrap();
    let par = verify_parallel(&UtilState::Init(0), &clean, &rules, all_events, CFG).unwrap();
    assert!(seq.exhaustive);
    assert_eq!(seq, par);
}

#[test]
fn never_catches_initial_state_violation() {
    let rules = RuleSet::<UtilMachine>::new().never(
        "over_limit",
        |s| matches!(s, UtilState::Active(n) if *n > 2),
    );
    let v = verify(
        &UtilState::Active(3),
        &UtilCtx::default(),
        &rules,
        all_events,
        CFG,
    )
    .unwrap_err();

    assert_eq!(v.kind, ViolationKind::Invariant);
    assert_eq!(v.rule, "over_limit");
    assert_eq!(v.message, "over_limit");
    assert!(
        v.trace.is_empty(),
        "initial violation must have trace.len() == 0"
    );
    assert_eq!(*v.state, UtilState::Active(3));
}

#[test]
fn never_catches_multi_step_violation_with_shrunk_trace() {
    let rules = RuleSet::<UtilMachine>::new().never(
        "over_limit",
        |s| matches!(s, UtilState::Active(n) if *n > 2),
    );
    let ctx = UtilCtx {
        allow_step_past_limit: true,
        ..UtilCtx::default()
    };
    let v = verify(&UtilState::Init(0), &ctx, &rules, all_events, CFG).unwrap_err();

    assert_eq!(v.kind, ViolationKind::Invariant);
    assert_eq!(v.rule, "over_limit");
    assert_eq!(
        v.trace,
        vec![
            UtilEvent::Start,
            UtilEvent::Step,
            UtilEvent::Step,
            UtilEvent::Step,
        ]
    );
    assert_eq!(*v.state, UtilState::Active(3));
}

// ---------------------------------------------------------------------------
// 3. .forbid_phase utility
// ---------------------------------------------------------------------------

#[test]
fn forbid_phase_passes_when_unreachable_and_not_vacuous() {
    let rules = RuleSet::<UtilMachine>::new()
        .forbid_phase(UtilPhase::Danger)
        .warn_vacuous_rules();
    let clean = UtilCtx::default();

    let report = verify(&UtilState::Init(0), &clean, &rules, all_events, CFG).unwrap();
    assert!(report.exhaustive);
    assert!(
        report.lints.is_empty(),
        "forbid_phase must not trigger vacuous-rule warnings: {:?}",
        report.lints
    );

    let par = verify_parallel(&UtilState::Init(0), &clean, &rules, all_events, CFG).unwrap();
    assert_eq!(report, par);
}

#[test]
fn forbid_phase_catches_initial_state_violation() {
    let rules = RuleSet::<UtilMachine>::new().forbid_phase(UtilPhase::Danger);
    let v = verify(
        &UtilState::Danger(0),
        &UtilCtx::default(),
        &rules,
        all_events,
        CFG,
    )
    .unwrap_err();

    assert_eq!(v.kind, ViolationKind::Invariant);
    assert_eq!(v.rule, "forbid_phase(Danger)");
    assert!(
        v.trace.is_empty(),
        "initial violation must have trace.len() == 0"
    );
    assert_eq!(*v.state, UtilState::Danger(0));
}

#[test]
fn forbid_phase_catches_multi_step_violation() {
    let rules = RuleSet::<UtilMachine>::new().forbid_phase(UtilPhase::Danger);
    let ctx = UtilCtx {
        allow_danger: true,
        ..UtilCtx::default()
    };
    let v = verify(&UtilState::Init(0), &ctx, &rules, all_events, CFG).unwrap_err();

    assert_eq!(v.kind, ViolationKind::Invariant);
    assert_eq!(v.rule, "forbid_phase(Danger)");
    assert_eq!(
        v.trace,
        vec![
            UtilEvent::Start,
            UtilEvent::Step,
            UtilEvent::Step,
            UtilEvent::GoDanger,
        ]
    );
    assert_eq!(*v.state, UtilState::Danger(2));
}

// ---------------------------------------------------------------------------
// 4. .forbid_transition utility
// ---------------------------------------------------------------------------

#[test]
fn forbid_transition_passes_when_edge_absent_and_not_vacuous() {
    let rules = RuleSet::<UtilMachine>::new()
        .forbid_transition(UtilPhase::Init, UtilPhase::Done)
        .warn_vacuous_rules();
    let clean = UtilCtx::default();

    let report = verify(&UtilState::Init(0), &clean, &rules, all_events, CFG).unwrap();
    assert!(report.exhaustive);
    assert!(
        report.lints.is_empty(),
        "forbid_transition must not trigger vacuous-rule warnings: {:?}",
        report.lints
    );
}

#[test]
fn forbid_transition_catches_cross_phase_edge() {
    let rules = RuleSet::<UtilMachine>::new().forbid_transition(UtilPhase::Init, UtilPhase::Done);
    let ctx = UtilCtx {
        allow_init_to_done: true,
        ..UtilCtx::default()
    };
    let v = verify(&UtilState::Init(0), &ctx, &rules, all_events, CFG).unwrap_err();

    assert_eq!(v.kind, ViolationKind::PostCondition);
    assert_eq!(v.rule, "forbid_transition(Init -> Done)");
    assert_eq!(v.trace, vec![UtilEvent::Finish]);
    assert_eq!(*v.state, UtilState::Done);
}

#[test]
fn forbid_transition_catches_self_loop() {
    // Use a minimal event generator that only triggers SelfLoop when Active so we test A -> A cleanly.
    let rules =
        RuleSet::<UtilMachine>::new().forbid_transition(UtilPhase::Active, UtilPhase::Active);
    let events = |s: &UtilState| match s {
        UtilState::Init(_) => vec![UtilEvent::Start],
        UtilState::Active(_) => vec![UtilEvent::SelfLoop, UtilEvent::Finish],
        _ => vec![],
    };

    // With allow_active_self_loop = false, SelfLoop is still a no-op Active -> Active!
    // Verify that `Active -> Active` self-loop is caught immediately.
    let v = verify(
        &UtilState::Init(0),
        &UtilCtx {
            allow_active_self_loop: true,
            ..UtilCtx::default()
        },
        &rules,
        events,
        CFG,
    )
    .unwrap_err();

    assert_eq!(v.kind, ViolationKind::PostCondition);
    assert_eq!(v.rule, "forbid_transition(Active -> Active)");
    assert_eq!(v.trace, vec![UtilEvent::Start, UtilEvent::SelfLoop]);
    assert_eq!(*v.state, UtilState::Active(0));

    // And when no Active -> Active transition is generated, it passes.
    let no_loop_events = |s: &UtilState| match s {
        UtilState::Init(_) => vec![UtilEvent::Start],
        UtilState::Active(_) => vec![UtilEvent::Finish],
        _ => vec![],
    };
    assert!(
        verify(
            &UtilState::Init(0),
            &UtilCtx::default(),
            &rules,
            no_loop_events,
            CFG,
        )
        .is_ok()
    );
}

// ---------------------------------------------------------------------------
// 5. .no_effects_in utility
// ---------------------------------------------------------------------------

#[test]
fn no_effects_in_passes_when_phase_is_silent() {
    let rules = RuleSet::<UtilMachine>::new()
        .no_effects_in(UtilPhase::Init)
        .no_effects_in(UtilPhase::Done);
    let clean = UtilCtx::default();

    let seq = verify(&UtilState::Init(0), &clean, &rules, all_events, CFG).unwrap();
    let par = verify_parallel(&UtilState::Init(0), &clean, &rules, all_events, CFG).unwrap();
    assert!(seq.exhaustive);
    assert_eq!(seq, par);
}

#[test]
fn no_effects_in_catches_non_terminal_phase_effects() {
    let rules = RuleSet::<UtilMachine>::new().no_effects_in(UtilPhase::Init);
    let ctx = UtilCtx {
        emit_in_init: true,
        ..UtilCtx::default()
    };
    let v = verify(&UtilState::Init(0), &ctx, &rules, all_events, CFG).unwrap_err();

    assert_eq!(v.kind, ViolationKind::PostCondition);
    assert_eq!(v.rule, "no_effects_in(Init)");
    assert_eq!(v.trace, vec![UtilEvent::EmitAllowed]);
}

#[test]
fn no_effects_in_catches_terminal_phase_effects() {
    let rules = RuleSet::<UtilMachine>::new().no_effects_in(UtilPhase::Done);
    let ctx = UtilCtx {
        emit_in_done: true,
        ..UtilCtx::default()
    };
    let v = verify(&UtilState::Init(0), &ctx, &rules, all_events, CFG).unwrap_err();

    assert_eq!(v.kind, ViolationKind::PostCondition);
    assert_eq!(v.rule, "no_effects_in(Done)");
    assert_eq!(
        v.trace,
        vec![UtilEvent::Start, UtilEvent::Finish, UtilEvent::PokeDone]
    );
}

// ---------------------------------------------------------------------------
// 6. .forbid_effect_in utility
// ---------------------------------------------------------------------------

#[test]
fn forbid_effect_in_passes_when_only_other_effects_or_other_phases_emit_it() {
    // Active emits UtilEffect::Allowed, and Init emits UtilEffect::Forbidden;
    // forbidding UtilEffect::Forbidden in Active must still pass.
    let rules = RuleSet::<UtilMachine>::new().forbid_effect_in(
        UtilPhase::Active,
        "active_never_emits_forbidden",
        |fx| *fx == UtilEffect::Forbidden,
    );
    let ctx = UtilCtx {
        emit_forbidden_in_init: true,
        ..UtilCtx::default()
    };

    let report = verify(&UtilState::Init(0), &ctx, &rules, all_events, CFG).unwrap();
    assert!(report.exhaustive);
}

#[test]
fn forbid_effect_in_catches_single_forbidden_effect() {
    let rules = RuleSet::<UtilMachine>::new().forbid_effect_in(
        UtilPhase::Active,
        "active_never_emits_forbidden",
        |fx| *fx == UtilEffect::Forbidden,
    );
    let ctx = UtilCtx {
        emit_forbidden_in_active: true,
        ..UtilCtx::default()
    };

    let v = verify(&UtilState::Init(0), &ctx, &rules, all_events, CFG).unwrap_err();
    assert_eq!(v.kind, ViolationKind::PostCondition);
    assert_eq!(v.rule, "active_never_emits_forbidden");
    assert_eq!(v.message, "active_never_emits_forbidden");
    assert_eq!(v.trace, vec![UtilEvent::Start, UtilEvent::EmitForbidden]);
}

#[test]
fn forbid_effect_in_catches_forbidden_effect_mixed_with_allowed_effects() {
    let rules = RuleSet::<UtilMachine>::new().forbid_effect_in(
        UtilPhase::Active,
        "active_never_emits_forbidden",
        |fx| *fx == UtilEffect::Forbidden,
    );
    let ctx = UtilCtx {
        emit_mixed_in_active: true,
        ..UtilCtx::default()
    };

    let v = verify(&UtilState::Init(0), &ctx, &rules, all_events, CFG).unwrap_err();
    assert_eq!(v.kind, ViolationKind::PostCondition);
    assert_eq!(v.rule, "active_never_emits_forbidden");
    assert_eq!(v.trace, vec![UtilEvent::Start, UtilEvent::EmitMixed]);
}

// ---------------------------------------------------------------------------
// 7. .effect_requires utility
// ---------------------------------------------------------------------------

#[test]
fn effect_requires_passes_when_guard_holds() {
    let rules = RuleSet::<UtilMachine>::new().effect_requires(
        "allowed_only_on_start_or_emit",
        |fx| *fx == UtilEffect::Allowed,
        |_prev, ev, _next| matches!(ev, UtilEvent::Start | UtilEvent::EmitAllowed),
    );
    let ctx = UtilCtx {
        emit_on_exit_init: true,
        emit_in_init: true,
        ..UtilCtx::default()
    };

    let report = verify(&UtilState::Init(0), &ctx, &rules, all_events, CFG).unwrap();
    assert!(report.exhaustive);
}

#[test]
fn effect_requires_catches_disallowed_emission_with_bool_and_result() {
    let bool_rules = RuleSet::<UtilMachine>::new().effect_requires(
        "allowed_only_on_start",
        |fx| *fx == UtilEffect::Allowed,
        |_prev, ev, _next| *ev == UtilEvent::Start,
    );
    let res_rules = RuleSet::<UtilMachine>::new().effect_requires(
        "allowed_only_on_start",
        |fx| *fx == UtilEffect::Allowed,
        |_prev, ev, _next| {
            if *ev == UtilEvent::Start {
                Ok(())
            } else {
                Err(format!("unexpected Allowed on {ev:?}"))
            }
        },
    );
    let ctx = UtilCtx {
        emit_in_init: true,
        ..UtilCtx::default()
    };

    let v_bool = verify(&UtilState::Init(0), &ctx, &bool_rules, all_events, CFG).unwrap_err();
    let v_res = verify(&UtilState::Init(0), &ctx, &res_rules, all_events, CFG).unwrap_err();
    assert_eq!(v_bool.kind, ViolationKind::PostCondition);
    assert_eq!(v_bool.rule, "allowed_only_on_start");
    assert_eq!(v_bool.message, "allowed_only_on_start");
    assert_eq!(v_bool.trace, vec![UtilEvent::EmitAllowed]);
    assert_eq!(v_res.kind, ViolationKind::PostCondition);
    assert_eq!(v_res.trace, v_bool.trace);
    assert_eq!(v_res.message, "unexpected Allowed on EmitAllowed");
}

// ---------------------------------------------------------------------------
// 8. warn_vacuous_rules for forbid_transition, no_effects_in, forbid_effect_in
// ---------------------------------------------------------------------------

#[test]
fn warn_vacuous_rules_flags_unreachable_source_phase_for_forbid_and_no_effects() {
    // Danger is unreachable when allow_danger == false.
    let rules = RuleSet::<UtilMachine>::new()
        .forbid_transition(UtilPhase::Danger, UtilPhase::Init)
        .no_effects_in(UtilPhase::Danger)
        .forbid_effect_in(UtilPhase::Danger, "no_forbidden_in_danger", |fx| {
            *fx == UtilEffect::Forbidden
        })
        .warn_vacuous_rules();

    let clean = UtilCtx::default();
    let report = verify(&UtilState::Init(0), &clean, &rules, all_events, CFG).unwrap();
    let vacuous: Vec<&str> = report
        .lints
        .iter()
        .filter(|w| w.rule == "vacuous_rule")
        .map(|w| w.message.as_str())
        .collect();
    assert_eq!(
        vacuous.len(),
        3,
        "expected 3 vacuous lints, got: {vacuous:?}"
    );
    assert!(vacuous.iter().any(|m| m.contains("forbid_transition")));
    assert!(vacuous.iter().any(|m| m.contains("no_effects_in")));
    assert!(vacuous.iter().any(|m| m.contains("no_forbidden_in_danger")));

    // When Danger IS reachable (and none of the forbidden behaviors happen), 0 vacuous warnings.
    let reachable = UtilCtx {
        allow_danger: true,
        ..UtilCtx::default()
    };
    let report2 = verify(&UtilState::Init(0), &reachable, &rules, all_events, CFG).unwrap();
    assert!(
        report2.lints.is_empty(),
        "expected no vacuous lints when Danger is reached, got: {:?}",
        report2.lints
    );
}
