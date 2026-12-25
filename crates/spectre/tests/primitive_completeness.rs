#![cfg(all(feature = "derive", feature = "verify"))]

//! Rigorous tests verifying:
//! 1. Exact pass/fail equivalence between every Layer 1 utility rule and its Layer 0 expansion.
//! 2. Generalized `can_always_reach` liveness on both terminating and cyclic (non-terminating)
//!    machines (pass + counterexample + multiple targets + parallel wide frontier).
//! 3. Parallel-safe BFS stat trackers (`count_transitions`, `track_max`) determinism across
//!    single-threaded and parallel BFS, `.lint(...)` visibility, and JSON/pretty formatting.
//! 4. Clean resolution of `spectre::verify::rules::concurrency::check_lock_order_report`.

use spectre::concurrency::{Cycle, LockOrderReport, check_lock_order};
use spectre::verify::engine;
use spectre::verify::rules::ensure;
use spectre::verify::{Mode, RuleSet, VerifyConfig, VerifyResult, ViolationKind};
use spectre::{HasPhase, Machine, MachinePhase, Phase};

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

fn verify_with_key<M, F, K, KF>(
    init: &M::State,
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: VerifyConfig,
    state_key: KF,
) -> VerifyResult<M>
where
    M: Machine,
    M::Event: core::fmt::Debug,
    M::Effect: core::fmt::Debug,
    F: Fn(&M::State) -> Vec<M::Event>,
    K: Eq + core::hash::Hash,
    KF: Fn(&M::State) -> K,
{
    engine::verify_with_key(
        core::slice::from_ref(init),
        ctx,
        rules,
        events,
        config,
        state_key,
    )
}

// ============================================================================
// 1. Layer 1 Utilities vs Layer 0 Primitives Exact Equivalence
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Phase)]
#[phase(name = EqPhase)]
enum EqState {
    Init(u8),
    Active(u8),
    Fault(u8),
    #[terminal]
    Done(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EqEvent {
    Start,
    Step,
    EmitSafe,
    EmitBad,
    Fail,
    Finish,
    PokeDone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EqEffect {
    Safe,
    Bad,
}

#[derive(Debug, Clone, Copy, Default)]
struct EqCtx {
    allow_fault: bool,
    allow_high_active: bool,
    allow_init_to_done: bool,
    emit_in_init: bool,
    emit_bad_in_active: bool,
    emit_on_enter_done: bool,
    emit_on_exit_init: bool,
    mutate_done: bool,
    livelock_fault: bool,
}

struct EqMachine;

impl Machine for EqMachine {
    type State = EqState;
    type Event = EqEvent;
    type Effect = EqEffect;
    type Ctx = EqCtx;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        match (*state, *event) {
            (EqState::Init(n), EqEvent::Start) => {
                let fx = if ctx.emit_on_exit_init {
                    vec![EqEffect::Safe]
                } else {
                    vec![]
                };
                Some((EqState::Active(n), fx))
            }
            (EqState::Init(n), EqEvent::EmitSafe) if ctx.emit_in_init => {
                Some((EqState::Init(n), vec![EqEffect::Safe]))
            }
            (EqState::Init(n), EqEvent::Finish) if ctx.allow_init_to_done => {
                let fx = if ctx.emit_on_enter_done {
                    vec![EqEffect::Safe]
                } else {
                    vec![]
                };
                Some((EqState::Done(n), fx))
            }
            (EqState::Active(n), EqEvent::Step) if n < 2 || (ctx.allow_high_active && n < 3) => {
                Some((EqState::Active(n + 1), vec![]))
            }
            (EqState::Active(n), EqEvent::EmitBad) if ctx.emit_bad_in_active => {
                Some((EqState::Active(n), vec![EqEffect::Bad]))
            }
            (EqState::Active(n), EqEvent::Fail) if ctx.allow_fault => {
                Some((EqState::Fault(n), vec![]))
            }
            (EqState::Active(n), EqEvent::Finish) => {
                let fx = if ctx.emit_on_enter_done {
                    vec![EqEffect::Safe]
                } else {
                    vec![]
                };
                Some((EqState::Done(n), fx))
            }
            (EqState::Fault(n), EqEvent::Finish) if !ctx.livelock_fault => {
                Some((EqState::Done(n), vec![]))
            }
            (EqState::Done(n), EqEvent::PokeDone) if ctx.mutate_done => {
                Some((EqState::Done(n.saturating_add(1)), vec![]))
            }
            _ => None,
        }
    }
}

fn eq_events(_: &EqState) -> Vec<EqEvent> {
    vec![
        EqEvent::Start,
        EqEvent::Step,
        EqEvent::EmitSafe,
        EqEvent::EmitBad,
        EqEvent::Fail,
        EqEvent::Finish,
        EqEvent::PokeDone,
    ]
}

fn assert_equivalent(
    label: &str,
    ctx: EqCtx,
    layer1: &RuleSet<EqMachine>,
    layer0: &RuleSet<EqMachine>,
    expect_ok: bool,
) {
    let init = EqState::Init(0);
    let cfg = VerifyConfig::exhaustive(500);
    let r1 = verify(&init, &ctx, layer1, eq_events, cfg);
    let r0 = verify(&init, &ctx, layer0, eq_events, cfg);

    assert_eq!(r1.is_ok(), expect_ok, "{label}: layer1 ok mismatch");
    assert_eq!(r0.is_ok(), expect_ok, "{label}: layer0 ok mismatch");

    match (r1, r0) {
        (Ok(rep1), Ok(rep0)) => assert_eq!(rep1, rep0, "{label}: passing reports differ"),
        (Err(v1), Err(v0)) => {
            assert_eq!(v1.kind, v0.kind, "{label}: violation kind differs");
            assert_eq!(v1.rule, v0.rule, "{label}: violation rule differs");
            assert_eq!(v1.message, v0.message, "{label}: violation message differs");
            assert_eq!(v1.trace, v0.trace, "{label}: violation trace differs");
            assert_eq!(v1.state, v0.state, "{label}: violation state differs");
        }
        _ => unreachable!(),
    }
}

#[test]
fn layer1_utilities_match_layer0_expansions_on_pass_and_fail() {
    let clean = EqCtx::default();

    // 1. never
    let l1 = RuleSet::<EqMachine>::new().never("no_active_3", |s| matches!(s, EqState::Active(3)));
    let l0 =
        RuleSet::<EqMachine>::new().invariant("no_active_3", |s| !matches!(s, EqState::Active(3)));
    assert_equivalent("never pass", clean, &l1, &l0, true);
    assert_equivalent(
        "never fail",
        EqCtx {
            allow_high_active: true,
            ..clean
        },
        &l1,
        &l0,
        false,
    );

    // 2. in_phase
    let l1 = RuleSet::<EqMachine>::new().in_phase(
        EqPhase::Active,
        "active_le_2",
        |s| matches!(s, EqState::Active(n) if *n <= 2),
    );
    let l0 = RuleSet::<EqMachine>::new().invariant("active_le_2", |s| {
        if HasPhase::phase(s) == EqPhase::Active {
            matches!(s, EqState::Active(n) if *n <= 2)
        } else {
            true
        }
    });
    assert_equivalent("in_phase pass", clean, &l1, &l0, true);
    assert_equivalent(
        "in_phase fail",
        EqCtx {
            allow_high_active: true,
            ..clean
        },
        &l1,
        &l0,
        false,
    );

    // 3. forbid_phase
    let l1 = RuleSet::<EqMachine>::new().forbid_phase(EqPhase::Fault);
    let l0 = RuleSet::<EqMachine>::new().invariant("forbid_phase(Fault)", |s| {
        if HasPhase::phase(s) == EqPhase::Fault {
            Err("reached forbidden phase Fault")
        } else {
            Ok(())
        }
    });
    assert_equivalent("forbid_phase pass", clean, &l1, &l0, true);
    assert_equivalent(
        "forbid_phase fail",
        EqCtx {
            allow_fault: true,
            ..clean
        },
        &l1,
        &l0,
        false,
    );

    // 4. on_enter
    let l1 = RuleSet::<EqMachine>::new()
        .on_enter(EqPhase::Done, "done_emits", |_p, _e, _n, fx| !fx.is_empty());
    let l0 = RuleSet::<EqMachine>::new().post("done_emits", |p, _e, n, fx| {
        if HasPhase::phase(p) != EqPhase::Done && HasPhase::phase(n) == EqPhase::Done {
            !fx.is_empty()
        } else {
            true
        }
    });
    assert_equivalent(
        "on_enter pass",
        EqCtx {
            emit_on_enter_done: true,
            ..clean
        },
        &l1,
        &l0,
        true,
    );
    assert_equivalent("on_enter fail", clean, &l1, &l0, false);

    // 5. on_exit
    let l1 =
        RuleSet::<EqMachine>::new().on_exit(EqPhase::Init, "init_exit_emits", |_p, _e, _n, fx| {
            !fx.is_empty()
        });
    let l0 = RuleSet::<EqMachine>::new().post("init_exit_emits", |p, _e, n, fx| {
        if HasPhase::phase(p) == EqPhase::Init && HasPhase::phase(n) != EqPhase::Init {
            !fx.is_empty()
        } else {
            true
        }
    });
    assert_equivalent(
        "on_exit pass",
        EqCtx {
            emit_on_exit_init: true,
            ..clean
        },
        &l1,
        &l0,
        true,
    );
    assert_equivalent("on_exit fail", clean, &l1, &l0, false);

    // 6. on_transition
    let l1 = RuleSet::<EqMachine>::new().on_transition(
        EqPhase::Init,
        EqPhase::Active,
        "start_emits",
        |_p, _e, _n, fx| !fx.is_empty(),
    );
    let l0 = RuleSet::<EqMachine>::new().post("start_emits", |p, _e, n, fx| {
        if HasPhase::phase(p) == EqPhase::Init && HasPhase::phase(n) == EqPhase::Active {
            !fx.is_empty()
        } else {
            true
        }
    });
    assert_equivalent(
        "on_transition pass",
        EqCtx {
            emit_on_exit_init: true,
            ..clean
        },
        &l1,
        &l0,
        true,
    );
    assert_equivalent("on_transition fail", clean, &l1, &l0, false);

    // 7. allow_phase_transitions
    let allow = |a: EqPhase, b: EqPhase| {
        a == b
            || matches!(
                (a, b),
                (EqPhase::Init, EqPhase::Active) | (EqPhase::Active, EqPhase::Done)
            )
    };
    let l1 = RuleSet::<EqMachine>::new().allow_phase_transitions("phase_order", allow);
    let l0 = RuleSet::<EqMachine>::new().post("phase_order", move |p, _e, n, _fx| {
        ensure(
            allow(HasPhase::phase(p), HasPhase::phase(n)),
            "disallowed phase transition",
        )
    });
    assert_equivalent("allow_phase_transitions pass", clean, &l1, &l0, true);
    assert_equivalent(
        "allow_phase_transitions fail",
        EqCtx {
            allow_init_to_done: true,
            ..clean
        },
        &l1,
        &l0,
        false,
    );

    // 8. forbid_transition
    let l1 = RuleSet::<EqMachine>::new().forbid_transition(EqPhase::Init, EqPhase::Done);
    let l0 =
        RuleSet::<EqMachine>::new().post("forbid_transition(Init -> Done)", |p, _e, n, _fx| {
            if HasPhase::phase(p) == EqPhase::Init && HasPhase::phase(n) == EqPhase::Done {
                Err("forbidden transition Init -> Done")
            } else {
                Ok(())
            }
        });
    assert_equivalent("forbid_transition pass", clean, &l1, &l0, true);
    assert_equivalent(
        "forbid_transition fail",
        EqCtx {
            allow_init_to_done: true,
            ..clean
        },
        &l1,
        &l0,
        false,
    );

    // 9. no_effects_in
    let l1 = RuleSet::<EqMachine>::new().no_effects_in(EqPhase::Init);
    let l0 = RuleSet::<EqMachine>::new().post("no_effects_in(Init)", |p, _e, _n, fx| {
        if HasPhase::phase(p) == EqPhase::Init && !fx.is_empty() {
            Err("emitted effect(s) while in phase Init")
        } else {
            Ok(())
        }
    });
    assert_equivalent("no_effects_in pass", clean, &l1, &l0, true);
    assert_equivalent(
        "no_effects_in fail",
        EqCtx {
            emit_in_init: true,
            ..clean
        },
        &l1,
        &l0,
        false,
    );

    // 10. forbid_effect_in
    let l1 =
        RuleSet::<EqMachine>::new().forbid_effect_in(EqPhase::Active, "no_bad_in_active", |fx| {
            *fx == EqEffect::Bad
        });
    let l0 = RuleSet::<EqMachine>::new().post("no_bad_in_active", |p, _e, _n, fx| {
        !(HasPhase::phase(p) == EqPhase::Active && fx.contains(&EqEffect::Bad))
    });
    assert_equivalent("forbid_effect_in pass", clean, &l1, &l0, true);
    assert_equivalent(
        "forbid_effect_in fail",
        EqCtx {
            emit_bad_in_active: true,
            ..clean
        },
        &l1,
        &l0,
        false,
    );

    // 11. terminal_immutable
    let l1 = RuleSet::<EqMachine>::new().terminal_immutable();
    let l0 = RuleSet::<EqMachine>::new().post("terminal_immutable", |old, _e, next, fx| {
        ensure(
            !HasPhase::is_terminal(old) || (next == old && fx.is_empty()),
            "terminal state mutated or emitted effects",
        )
    });
    assert_equivalent("terminal_immutable pass", clean, &l1, &l0, true);
    assert_equivalent(
        "terminal_immutable fail",
        EqCtx {
            mutate_done: true,
            ..clean
        },
        &l1,
        &l0,
        false,
    );

    // 12. can_always_reach_terminal
    let l1 = RuleSet::<EqMachine>::new().can_always_reach_terminal();
    let l0 = RuleSet::<EqMachine>::new()
        .can_always_reach("can_always_reach_terminal", HasPhase::is_terminal);
    assert_equivalent("can_always_reach_terminal pass", clean, &l1, &l0, true);
    assert_equivalent(
        "can_always_reach_terminal fail",
        EqCtx {
            allow_fault: true,
            livelock_fault: true,
            ..clean
        },
        &l1,
        &l0,
        false,
    );
}

// ============================================================================
// 2. Generalized `can_always_reach` on Terminating AND Cyclic Machines
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Phase)]
#[phase(name = DaemonPhase)]
enum DaemonState {
    Idle,
    Working(u8),
    Recovering(u8),
    Stuck(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonEvent {
    Accept(u8),
    Complete,
    Fault,
    Recover,
    Spin,
}

#[derive(Debug, Clone, Copy)]
struct DaemonCtx {
    /// When true, `Fault` transitions into an inescapable `Stuck(0) <-> Stuck(1)` cycle.
    inject_stuck_cycle: bool,
    /// Number of parallel worker slots to fan out (`>= 128` exercises multi-worker parallel BFS).
    fanout: u8,
}

/// Non-terminating (cyclic) daemon machine: `is_terminal` is ALWAYS `false`.
struct CyclicDaemon;

impl Machine for CyclicDaemon {
    type State = DaemonState;
    type Event = DaemonEvent;
    type Effect = ();
    type Ctx = DaemonCtx;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<()>)> {
        match (*state, *event) {
            (DaemonState::Idle, DaemonEvent::Accept(id)) if id < ctx.fanout => {
                Some((DaemonState::Working(id), vec![]))
            }
            (DaemonState::Working(_), DaemonEvent::Complete) => Some((DaemonState::Idle, vec![])),
            (DaemonState::Working(id), DaemonEvent::Fault) => {
                if ctx.inject_stuck_cycle && id == ctx.fanout.saturating_sub(1) {
                    Some((DaemonState::Stuck(0), vec![]))
                } else {
                    Some((DaemonState::Recovering(id), vec![]))
                }
            }
            (DaemonState::Recovering(_), DaemonEvent::Recover) => Some((DaemonState::Idle, vec![])),
            (DaemonState::Stuck(b), DaemonEvent::Spin) => Some((DaemonState::Stuck(1 - b), vec![])),
            _ => None,
        }
    }
}

fn daemon_events(state: &DaemonState, fanout: u8) -> Vec<DaemonEvent> {
    match *state {
        DaemonState::Idle => (0..fanout).map(DaemonEvent::Accept).collect(),
        DaemonState::Working(_) => vec![DaemonEvent::Complete, DaemonEvent::Fault],
        DaemonState::Recovering(_) => vec![DaemonEvent::Recover],
        DaemonState::Stuck(_) => vec![DaemonEvent::Spin],
    }
}

#[test]
fn can_always_reach_on_cyclic_non_terminating_machine_seq_and_parallel() {
    let rules = RuleSet::<CyclicDaemon>::new()
        .can_always_reach("can_return_to_idle", |s| *s == DaemonState::Idle)
        .can_always_reach("can_do_work", |s| matches!(s, DaemonState::Working(_)));

    // Clean cyclic machine with wide frontier (fanout = 160 >= PARALLEL_MIN_FRONTIER 128):
    // has ZERO terminal states, yet every state can always reach both Idle and Working(_).
    let clean_ctx = DaemonCtx {
        inject_stuck_cycle: false,
        fanout: 160,
    };
    let seq_ok = verify(
        &DaemonState::Idle,
        &clean_ctx,
        &rules,
        |s| daemon_events(s, clean_ctx.fanout),
        VerifyConfig::exhaustive(10_000),
    )
    .expect("clean cyclic daemon must satisfy can_always_reach");
    let par_ok = verify_parallel(
        &DaemonState::Idle,
        &clean_ctx,
        &rules,
        |s| daemon_events(s, clean_ctx.fanout),
        VerifyConfig::exhaustive(10_000),
    )
    .expect("parallel clean cyclic daemon must satisfy can_always_reach");

    assert!(seq_ok.exhaustive);
    assert_eq!(seq_ok, par_ok);

    // Buggy cyclic machine: Stuck(0) <-> Stuck(1) can never return to Idle.
    let buggy_ctx = DaemonCtx {
        inject_stuck_cycle: true,
        fanout: 160,
    };
    let seq_err = verify(
        &DaemonState::Idle,
        &buggy_ctx,
        &rules,
        |s| daemon_events(s, buggy_ctx.fanout),
        VerifyConfig::exhaustive(10_000),
    )
    .expect_err("stuck cycle must fail can_always_reach");
    let par_err = verify_parallel(
        &DaemonState::Idle,
        &buggy_ctx,
        &rules,
        |s| daemon_events(s, buggy_ctx.fanout),
        VerifyConfig::exhaustive(10_000),
    )
    .expect_err("parallel stuck cycle must fail can_always_reach");

    for (label, err) in [("seq", &seq_err), ("par", &par_err)] {
        assert_eq!(err.kind, ViolationKind::Liveness, "{label}");
        assert_eq!(err.rule, "can_return_to_idle", "{label}");
        assert!(
            err.message.contains("can_return_to_idle"),
            "{label}: unexpected message: {}",
            err.message
        );
        assert!(
            matches!(*err.state, DaemonState::Stuck(_)),
            "{label}: expected Stuck state, got {:?}",
            err.state
        );
        assert!(!err.trace.is_empty(), "{label}: trace should reach Stuck");
    }

    // Non-exhaustive bounded run emits advisory lint warnings for each custom liveness target.
    let bounded = verify(
        &DaemonState::Idle,
        &clean_ctx,
        &rules,
        |s| daemon_events(s, clean_ctx.fanout),
        VerifyConfig::exhaustive(10),
    )
    .expect("bounded run should not falsely fail liveness");
    assert!(!bounded.exhaustive);
    assert_eq!(bounded.lints.len(), 2);
    assert_eq!(bounded.lints[0].rule, "can_return_to_idle");
    assert_eq!(bounded.lints[1].rule, "can_do_work");
}

#[test]
fn can_always_reach_on_terminating_machine_with_multiple_targets() {
    let rules = RuleSet::<EqMachine>::new()
        .can_always_reach("reach_done", |s| matches!(s, EqState::Done(_)))
        .can_always_reach("reach_done_with_value_0", |s| *s == EqState::Done(0));

    // Clean terminating machine: Active(2) can only reach Done(2), NOT Done(0)!
    let err = verify(
        &EqState::Init(0),
        &EqCtx::default(),
        &rules,
        eq_events,
        VerifyConfig::exhaustive(500),
    )
    .expect_err("second target reach_done_with_value_0 must fail");
    assert_eq!(err.kind, ViolationKind::Liveness);
    assert_eq!(err.rule, "reach_done_with_value_0");

    // Passing when only requiring reach_done:
    let pass_rules = RuleSet::<EqMachine>::new()
        .can_always_reach("reach_done", |s| matches!(s, EqState::Done(_)));
    let report = verify(
        &EqState::Init(0),
        &EqCtx::default(),
        &pass_rules,
        eq_events,
        VerifyConfig::exhaustive(500),
    )
    .expect("reach_done must pass on clean terminating machine");
    assert!(report.exhaustive);
}

// ============================================================================
// 3. Parallel-Safe BFS Stat Trackers (`count_transitions` & `track_max`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Phase)]
#[phase(name = GridPhase)]
enum GridState {
    Start,
    Layer1(u16),
    Layer2(u16, u8),
    #[terminal]
    Done(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GridEvent {
    Fan(u16),
    Bump(u8),
    Finish,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GridEffect {
    Emit,
}

struct WideGridMachine;

impl Machine for WideGridMachine {
    type State = GridState;
    type Event = GridEvent;
    type Effect = GridEffect;
    type Ctx = ();

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        _ctx: &(),
    ) -> Option<(Self::State, Vec<GridEffect>)> {
        match (*state, *event) {
            (GridState::Start, GridEvent::Fan(i)) => Some((GridState::Layer1(i), vec![])),
            (GridState::Layer1(i), GridEvent::Bump(w)) => {
                Some((GridState::Layer2(i, w), vec![GridEffect::Emit]))
            }
            (GridState::Layer2(i, _), GridEvent::Finish) => Some((GridState::Done(i), vec![])),
            _ => None,
        }
    }
}

const WIDE_FAN: u16 = 160; // >= PARALLEL_MIN_FRONTIER (128) so verify_parallel spawns workers

fn wide_grid_events(s: &GridState) -> Vec<GridEvent> {
    match *s {
        GridState::Start => (0..WIDE_FAN).map(GridEvent::Fan).collect(),
        GridState::Layer1(_) => vec![GridEvent::Bump(3), GridEvent::Bump(7)],
        GridState::Layer2(_, _) => vec![GridEvent::Finish],
        GridState::Done(_) => vec![],
    }
}

#[test]
fn stat_trackers_are_deterministic_across_seq_parallel_keyed_and_visible_to_lints() {
    let rules = RuleSet::<WideGridMachine>::new()
        .count_transitions("effectful_transitions", |_p, _e, _n, fx| !fx.is_empty())
        .count_transitions("finishes", |_p, e, _n, _fx| matches!(e, GridEvent::Finish))
        .count_transitions("never_matches", |_p, _e, _n, _fx| false)
        .track_max("max_bucket_id", |s| match *s {
            GridState::Start => 0,
            GridState::Layer1(i) | GridState::Layer2(i, _) | GridState::Done(i) => u64::from(i),
        })
        .track_max("max_weight", |s| match *s {
            GridState::Layer2(_, w) => u64::from(w),
            _ => 0,
        })
        .lint("check_stats_pass", |report| {
            let expected_fx = u64::from(WIDE_FAN) * 2;
            let got_fx = report
                .counters
                .get("effectful_transitions")
                .copied()
                .unwrap_or(0);
            let got_weight = report.maxima.get("max_weight").copied().unwrap_or(0);
            if got_fx == expected_fx && got_weight == 7 {
                Ok(())
            } else {
                Err(format!(
                    "unexpected stats: fx={got_fx}, weight={got_weight}"
                ))
            }
        })
        .lint("warn_high_bucket", |report| {
            let max_id = report.maxima.get("max_bucket_id").copied().unwrap_or(0);
            if max_id >= 100 {
                Err(format!("max_bucket_id={max_id} exceeds 99"))
            } else {
                Ok(())
            }
        });

    let cfg = VerifyConfig::exhaustive(10_000);
    let seq = verify(&GridState::Start, &(), &rules, wide_grid_events, cfg)
        .expect("seq verify must pass");
    let par = verify_parallel(&GridState::Start, &(), &rules, wide_grid_events, cfg)
        .expect("par verify must pass");
    let keyed = verify_with_key(&GridState::Start, &(), &rules, wide_grid_events, cfg, |s| {
        *s
    })
    .expect("keyed verify must pass");

    assert!(seq.exhaustive);
    assert!(!seq.used_state_key);
    assert!(keyed.used_state_key);
    assert_eq!(seq, par);
    let mut keyed_normalized = keyed.clone();
    keyed_normalized.used_state_key = false;
    assert_eq!(seq, keyed_normalized);

    // Exact expected counter & maxima values:
    // - 160 Fan transitions (no effects)
    // - 160 * 2 = 320 Bump transitions (each emits GridEffect::Emit)
    // - 320 Finish transitions (no effects)
    assert_eq!(seq.counters.get("effectful_transitions"), Some(&320));
    assert_eq!(seq.counters.get("finishes"), Some(&320));
    assert_eq!(seq.counters.get("never_matches"), Some(&0));
    assert_eq!(
        seq.maxima.get("max_bucket_id"),
        Some(&u64::from(WIDE_FAN - 1))
    );
    assert_eq!(seq.maxima.get("max_weight"), Some(&7));

    // Lints observed the populated stats: check_stats_pass succeeded, warn_high_bucket fired.
    assert_eq!(seq.lints.len(), 1);
    assert_eq!(seq.lints[0].rule, "warn_high_bucket");
    assert!(seq.lints[0].message.contains("159"));

    // Pretty and JSON output include counters & maxima when non-empty.
    let pretty = seq.format_pretty();
    assert!(pretty.contains("counters: "));
    assert!(pretty.contains("effectful_transitions=320"));
    assert!(pretty.contains("maxima: "));
    assert!(pretty.contains("max_bucket_id=159"));

    let json = seq.format_json();
    assert!(json.contains(
        "\"counters\":{\"effectful_transitions\":320,\"finishes\":320,\"never_matches\":0}"
    ));
    assert!(json.contains("\"maxima\":{\"max_bucket_id\":159,\"max_weight\":7}"));

    // Fuzz mode determinism between single-threaded and parallel fuzzing.
    let fuzz_cfg = VerifyConfig::from(Mode::Fuzz {
        iterations: 256,
        max_steps: 8,
        rng_seed: 0xDEAD_BEEF,
    });
    let fuzz_seq = verify(&GridState::Start, &(), &rules, wide_grid_events, fuzz_cfg)
        .expect("seq fuzz must pass");
    let fuzz_par = verify_parallel(&GridState::Start, &(), &rules, wide_grid_events, fuzz_cfg)
        .expect("par fuzz must pass");
    assert_eq!(fuzz_seq.counters, fuzz_par.counters);
    assert_eq!(fuzz_seq.maxima, fuzz_par.maxima);

    // Unused trackers: counters & maxima are empty and omitted from JSON/pretty output.
    let bare = verify(
        &GridState::Start,
        &(),
        &RuleSet::<WideGridMachine>::new(),
        wide_grid_events,
        cfg,
    )
    .expect("bare verify must pass");
    assert!(bare.counters.is_empty());
    assert!(bare.maxima.is_empty());
    assert!(!bare.format_json().contains("\"counters\""));
    assert!(!bare.format_json().contains("\"maxima\""));
    assert!(!bare.format_pretty().contains("counters:"));
    assert!(!bare.format_pretty().contains("maxima:"));
}

// ============================================================================
// 4. `spectre::verify::rules::concurrency` Re-export Verification
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum LockRes {
    A,
    B,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct LockState {
    held_a: bool,
    held_b: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockEvent {
    AcqA,
    AcqB,
    RelAll,
}

impl HasPhase for LockState {
    type Phase = (bool, bool);
    fn phase(&self) -> Self::Phase {
        (self.held_a, self.held_b)
    }
}

struct LockMachine;

impl Machine for LockMachine {
    type State = LockState;
    type Event = LockEvent;
    type Effect = ();
    type Ctx = bool; // true => allow acquiring A while holding B (deadlock cycle)

    fn transition(
        s: &Self::State,
        e: &Self::Event,
        allow_cycle: &bool,
    ) -> Option<(Self::State, Vec<()>)> {
        let mut next = *s;
        match e {
            LockEvent::AcqA if !s.held_a && (*allow_cycle || !s.held_b) => next.held_a = true,
            LockEvent::AcqB if !s.held_b => next.held_b = true,
            LockEvent::RelAll => {
                next.held_a = false;
                next.held_b = false;
            }
            _ => return None,
        }
        Some((next, vec![]))
    }
}

#[test]
fn rules_concurrency_reexports_resolve_and_work() {
    let init = LockState {
        held_a: false,
        held_b: false,
    };
    let events = |_: &LockState| vec![LockEvent::AcqA, LockEvent::AcqB, LockEvent::RelAll];
    let held = |s: &LockState, _e: &LockEvent| {
        let mut h = Vec::new();
        if s.held_a {
            h.push(LockRes::A);
        }
        if s.held_b {
            h.push(LockRes::B);
        }
        h
    };
    let req_clean = |s: &LockState, e: &LockEvent| match e {
        LockEvent::AcqA if !s.held_a && !s.held_b => vec![LockRes::A],
        LockEvent::AcqB if !s.held_b => vec![LockRes::B],
        _ => vec![],
    };
    let req_cycle = |s: &LockState, e: &LockEvent| match e {
        LockEvent::AcqA if !s.held_a => vec![LockRes::A],
        LockEvent::AcqB if !s.held_b => vec![LockRes::B],
        _ => vec![],
    };

    // Clean order (A -> B only):
    let clean_report: LockOrderReport<LockRes> =
        check_lock_order::<LockMachine, _, _, _, _>(&init, &false, events, held, req_clean, 100);
    assert!(clean_report.is_ok());
    assert!(clean_report.is_exhaustive());

    // Cyclic order (A -> B and B -> A):
    let cycle_report: LockOrderReport<LockRes> =
        check_lock_order::<LockMachine, _, _, _, _>(&init, &true, events, held, req_cycle, 100);
    assert!(!cycle_report.is_ok());
    let cycle: &Cycle<LockRes> = cycle_report.cycle.as_ref().expect("cycle must be detected");
    assert!(cycle.path.len() >= 3);
}

// ============================================================================
// 5. Audit Regression & Edge-Case Tests (Fable + Astra 6.3)
// ============================================================================

/// Machine where `transition(_, &ev)` blindly sets state = `*ev`, so if the
/// shrinker ignores `events(&state)` it would shrink `[1, 2, 9]` to `[9]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct JumpState(u32);

impl HasPhase for JumpState {
    type Phase = u32;
    fn phase(&self) -> u32 {
        self.0
    }
}

struct GatedJumpMachine;

impl Machine for GatedJumpMachine {
    type State = JumpState;
    type Event = u32;
    type Effect = ();
    type Ctx = ();

    fn transition(_s: &Self::State, e: &Self::Event, _ctx: &()) -> Option<(Self::State, Vec<()>)> {
        Some((JumpState(*e), vec![]))
    }
}

#[test]
fn shrinker_never_returns_impossible_counterexample_trace() {
    let rules = RuleSet::<GatedJumpMachine>::new().invariant("not_nine", |&s| s.0 != 9);
    let events = |s: &JumpState| match s.0 {
        0 => vec![1],
        1 => vec![2],
        2 => vec![9],
        _ => vec![],
    };

    let seq_err = verify(
        &JumpState(0),
        &(),
        &rules,
        events,
        VerifyConfig::exhaustive(100),
    )
    .expect_err("must detect violation at state 9");
    assert_eq!(seq_err.trace, vec![1, 2, 9]);
    assert_eq!(seq_err.shrunk_from, None);

    let par_err = verify_parallel(
        &JumpState(0),
        &(),
        &rules,
        events,
        VerifyConfig::exhaustive(100),
    )
    .expect_err("parallel verify must detect violation at state 9");
    assert_eq!(par_err.trace, vec![1, 2, 9]);

    let keyed_err = verify_with_key(
        &JumpState(0),
        &(),
        &rules,
        events,
        VerifyConfig::exhaustive(100),
        |&s| s,
    )
    .expect_err("keyed verify must detect violation at state 9");
    assert_eq!(keyed_err.trace, vec![1, 2, 9]);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct KeyedState {
    bucket: u8,
    score: u64,
}

impl HasPhase for KeyedState {
    type Phase = u8;
    fn phase(&self) -> u8 {
        self.bucket
    }
}

struct KeyedAuditMachine;

impl Machine for KeyedAuditMachine {
    type State = KeyedState;
    type Event = u8;
    type Effect = ();
    type Ctx = ();

    fn transition(_s: &Self::State, e: &Self::Event, _ctx: &()) -> Option<(Self::State, Vec<()>)> {
        match *e {
            // Moves into bucket 1 with score 10 (first representative for key=1).
            1 => Some((
                KeyedState {
                    bucket: 1,
                    score: 10,
                },
                vec![],
            )),
            // Collides on bucket 1 with a much higher score 50!
            2 => Some((
                KeyedState {
                    bucket: 1,
                    score: 50,
                },
                vec![],
            )),
            _ => None,
        }
    }
}

#[test]
fn state_key_track_max_observes_colliding_keys() {
    let init = KeyedState {
        bucket: 0,
        score: 0,
    };
    let rules = RuleSet::<KeyedAuditMachine>::new().track_max("max_score", |s| s.score);
    let events = |s: &KeyedState| match s.bucket {
        0 => vec![1, 2],
        _ => vec![],
    };

    let report = verify_with_key(
        &init,
        &(),
        &rules,
        events,
        VerifyConfig::exhaustive(100),
        |s| s.bucket,
    )
    .expect("keyed BFS should pass");

    assert_eq!(report.maxima.get("max_score"), Some(&50));
}

#[test]
fn state_key_can_always_reach_warns_on_key_target_mismatch() {
    let init = KeyedState {
        bucket: 0,
        score: 0,
    };
    // Target depends on `score == 50`, which `state_key = |s| s.bucket` collapses
    // with `(bucket: 1, score: 10)`!
    let rules = RuleSet::<KeyedAuditMachine>::new()
        .can_always_reach("high_score_target", |s| s.score == 50);
    // Visit `(bucket: 1, score: 50)` first (target=true), then `(bucket: 1, score: 10)`
    // collides on `bucket == 1` with target=false.
    let events = |s: &KeyedState| match s.bucket {
        0 => vec![2, 1],
        _ => vec![],
    };

    let report = verify_with_key(
        &init,
        &(),
        &rules,
        events,
        VerifyConfig::exhaustive(100),
        |s| s.bucket,
    )
    .expect("keyed BFS finishes with a soundness warning");

    assert!(
        report
            .lints
            .iter()
            .any(|w| { w.rule == "high_score_target" && w.message.contains("state_key") }),
        "expected state_key mismatch warning for `high_score_target`, got: {:?}",
        report.lints
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ChainState(u32);

impl HasPhase for ChainState {
    type Phase = u32;
    fn phase(&self) -> u32 {
        self.0
    }
}

struct ChainMachine;

impl Machine for ChainMachine {
    type State = ChainState;
    type Event = u8;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &Self::State, e: &Self::Event, _ctx: &()) -> Option<(Self::State, Vec<()>)> {
        Some((ChainState(s.0 + u32::from(*e)), vec![]))
    }
}

#[test]
fn warn_dead_ends_detected_at_max_depth_boundary() {
    // 0 -> 1(stuck: zero enabled events, non-terminal) at max_depth: Some(1).
    let rules = RuleSet::<ChainMachine>::new().warn_dead_ends();
    let events = |s: &ChainState| match s.0 {
        0 => vec![1],
        _ => vec![],
    };
    let cfg = VerifyConfig::exhaustive(100).with_max_depth(1);

    let seq = verify(&ChainState(0), &(), &rules, events, cfg).expect("BFS should pass");
    assert_eq!(seq.dead_end_states, 1);
    assert!(seq.lints.iter().any(|w| w.rule == "warn_dead_ends"));

    let par = verify_parallel(&ChainState(0), &(), &rules, events, cfg)
        .expect("parallel BFS should pass");
    assert_eq!(par.dead_end_states, 1);
    assert!(par.lints.iter().any(|w| w.rule == "warn_dead_ends"));

    let keyed = verify_with_key(&ChainState(0), &(), &rules, events, cfg, |&s| s)
        .expect("keyed BFS should pass");
    assert_eq!(keyed.dead_end_states, 1);
    assert!(keyed.lints.iter().any(|w| w.rule == "warn_dead_ends"));
}

#[test]
fn warn_dead_ends_emits_skipped_warning_in_fuzz_mode() {
    let rules = RuleSet::<ChainMachine>::new().warn_dead_ends();
    let events = |s: &ChainState| if s.0 < 3 { vec![1] } else { vec![] };
    let cfg = VerifyConfig::fuzz(32, 8, 42);

    let seq = verify(&ChainState(0), &(), &rules, events, cfg).expect("fuzz should pass");
    assert!(
        seq.lints
            .iter()
            .any(|w| { w.rule == "warn_dead_ends" && w.message.contains("skipped in fuzz mode") }),
        "expected fuzz skipped warning, got: {:?}",
        seq.lints
    );

    let par = verify_parallel(&ChainState(0), &(), &rules, events, cfg)
        .expect("parallel fuzz should pass");
    assert!(
        par.lints
            .iter()
            .any(|w| { w.rule == "warn_dead_ends" && w.message.contains("skipped in fuzz mode") }),
        "expected parallel fuzz skipped warning, got: {:?}",
        par.lints
    );
}

#[test]
fn mode_auto_merges_fuzz_counters_and_reports_unique_bfs_states() {
    let rules = RuleSet::<ChainMachine>::new()
        .count_transitions("steps", |_, _, _, _| true)
        .track_max("max_state", |&s| u64::from(s.0));
    // Unbounded chain so max_depth(2) does not saturate -> Mode::Auto falls back to fuzz.
    let events = |_: &ChainState| vec![1];

    let bfs_only = verify(
        &ChainState(0),
        &(),
        &rules,
        events,
        VerifyConfig::exhaustive(10_000).with_max_depth(2),
    )
    .expect("bounded BFS should pass");
    assert!(!bfs_only.exhaustive);
    assert_eq!(bfs_only.counters.get("steps"), Some(&2));
    assert_eq!(bfs_only.maxima.get("max_state"), Some(&2));

    let auto = verify(
        &ChainState(0),
        &(),
        &rules,
        events,
        VerifyConfig::from(spectre::verify::Mode::Auto).with_max_depth(2),
    )
    .expect("Mode::Auto should pass");
    assert!(!auto.exhaustive);
    assert!(
        auto.transitions_explored > bfs_only.transitions_explored,
        "Mode::Auto must have executed fuzz fallback"
    );
    // Every transition increments `steps`: the fuzz phase's increments must not be dropped.
    assert_eq!(
        auto.counters.get("steps"),
        Some(&(auto.transitions_explored as u64))
    );
    // Fuzz walks revisit states, so only the deduplicated BFS states are reported.
    assert_eq!(auto.states_explored, bfs_only.states_explored);
    // Maxima still merges fuzz maxima with `max` (fuzz reaches up to DEFAULT_FUZZ_MAX_STEPS = 64).
    assert!(
        auto.maxima.get("max_state").copied().unwrap_or(0)
            > bfs_only.maxima.get("max_state").copied().unwrap_or(0)
    );
}

#[test]
#[should_panic(expected = "duplicate counter name")]
fn count_transitions_rejects_duplicate_name() {
    let _ = RuleSet::<ChainMachine>::new()
        .count_transitions("dup", |_, _, _, _| true)
        .count_transitions("dup", |_, _, _, _| false);
}

#[test]
#[should_panic(expected = "duplicate metric name")]
fn track_max_rejects_duplicate_name() {
    let _ = RuleSet::<ChainMachine>::new()
        .track_max("dup", |&s| u64::from(s.0))
        .track_max("dup", |&s| u64::from(s.0) + 1);
}

#[test]
fn can_always_reach_initial_state_already_target_with_no_outgoing_events() {
    let rules = RuleSet::<ChainMachine>::new().can_always_reach("already_zero", |&s| s.0 == 0);
    let report = verify(
        &ChainState(0),
        &(),
        &rules,
        |_| vec![],
        VerifyConfig::exhaustive(10),
    )
    .expect("initial state already satisfying target must pass even with 0 outgoing events");
    assert!(report.exhaustive);
    assert_eq!(report.states_explored, 1);
}

#[test]
fn can_always_reach_possibility_vs_inevitability() {
    // State 0 can either self-loop forever (event 0 -> 0) OR step to target 1 (event 1 -> 1).
    // Under AG EF (`can_always_reach`), this MUST pass because reaching 1 remains possible
    // from every reachable state even though an infinite loop execution exists.
    let rules = RuleSet::<ChainMachine>::new().can_always_reach("reach_one", |&s| s.0 == 1);
    let events = |s: &ChainState| match s.0 {
        0 => vec![0, 1],
        _ => vec![],
    };
    let report = verify(
        &ChainState(0),
        &(),
        &rules,
        events,
        VerifyConfig::exhaustive(100),
    )
    .expect("AG EF must pass when target remains reachable despite optional self-loop");
    assert!(report.exhaustive);
}

#[test]
fn vacuity_and_dead_event_tracking_is_thread_safe_across_concurrent_runs() {
    use std::sync::Arc;
    use std::thread;

    // Shared immutable RuleSet with both `warn_vacuous_rules` and `warn_dead_events`.
    let rules = Arc::new(
        RuleSet::<ChainMachine>::new()
            .in_phase(5, "in_phase_5", |_| true)
            .warn_vacuous_rules()
            .warn_dead_events(),
    );

    let mut handles = Vec::new();
    for i in 0..8 {
        let rules = Arc::clone(&rules);
        handles.push(thread::spawn(move || {
            for _ in 0..25 {
                if i % 2 == 0 {
                    // Reaches phase 5 and uses active event `1` -> ZERO warnings.
                    let report = verify(
                        &ChainState(0),
                        &(),
                        &rules,
                        |s| if s.0 < 5 { vec![1] } else { vec![] },
                        VerifyConfig::exhaustive(100),
                    )
                    .expect("run reaching phase 5 must pass");
                    assert!(
                        report.lints.is_empty(),
                        "concurrent run reaching phase 5 must not see vacuous/dead warnings, got: {:?}",
                        report.lints
                    );
                } else {
                    // Stays at 0 with no-op event `0` -> MUST see BOTH vacuous_rule and dead_events.
                    let report = verify(
                        &ChainState(0),
                        &(),
                        &rules,
                        |_| vec![0],
                        VerifyConfig::exhaustive(100),
                    )
                    .expect("run staying at 0 must pass");
                    assert!(
                        report.lints.iter().any(|w| w.rule == "vacuous_rule"),
                        "concurrent run not reaching phase 5 must see vacuous_rule, got: {:?}",
                        report.lints
                    );
                    assert!(
                        report.lints.iter().any(|w| w.rule == "dead_events"),
                        "concurrent run with no-op event must see dead_events, got: {:?}",
                        report.lints
                    );
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }
}

#[test]
fn layer1_effect_requires_equals_layer0_post() {
    let layer1 = RuleSet::<EqMachine>::new().effect_requires(
        "bad_only_on_finish",
        |fx| *fx == EqEffect::Bad,
        |_prev, ev, _next| *ev == EqEvent::Finish,
    );
    let layer0 = RuleSet::<EqMachine>::new().post("bad_only_on_finish", |_prev, ev, _next, fx| {
        !fx.contains(&EqEffect::Bad) || *ev == EqEvent::Finish
    });

    assert_equivalent(
        "effect_requires(pass)",
        EqCtx::default(),
        &layer1,
        &layer0,
        true,
    );
    assert_equivalent(
        "effect_requires(fail)",
        EqCtx {
            emit_bad_in_active: true,
            ..EqCtx::default()
        },
        &layer1,
        &layer0,
        false,
    );
}
