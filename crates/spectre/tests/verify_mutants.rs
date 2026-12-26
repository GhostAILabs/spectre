#![cfg(feature = "verify")]

//! Targeted mutation-killing regression tests for `crates/spectre/src/core/verify`.

use std::collections::BTreeMap;

use spectre::verify::engine::{shrink_trace, shrink_trace_with_events, verify, verify_parallel};
use spectre::verify::{
    LintWarning, Proof, RuleSet, TraceStep, VerifyConfig, VerifyReport, ViolationKind,
};
use spectre::{HasPhase, Machine, VerifyResultExt};

// ---------------------------------------------------------------------------
// Shared compact test machines
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum SimplePhase {
    Init,
    Active,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct CounterState {
    val: i32,
    terminal: bool,
}

impl HasPhase for CounterState {
    type Phase = SimplePhase;

    fn phase(&self) -> SimplePhase {
        if self.terminal {
            SimplePhase::Done
        } else if self.val == 0 {
            SimplePhase::Init
        } else {
            SimplePhase::Active
        }
    }

    fn is_terminal(&self) -> bool {
        self.terminal
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CounterEvent {
    Inc,
    Noop,
    EmitOnly,
    EmitTwo,
    FailA,
    FailB,
    Blocked,
    Ignore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CounterEffect {
    Ping,
    Pong,
}

struct CounterMachine;

impl Machine for CounterMachine {
    type State = CounterState;
    type Event = CounterEvent;
    type Effect = CounterEffect;
    type Ctx = ();

    fn transition(
        s: &CounterState,
        e: &CounterEvent,
        _: &(),
    ) -> Option<(CounterState, Vec<CounterEffect>)> {
        match e {
            CounterEvent::Inc => Some((
                CounterState {
                    val: s.val + 1,
                    terminal: s.terminal,
                },
                vec![],
            )),
            CounterEvent::Noop => Some((*s, vec![])),
            CounterEvent::EmitOnly => Some((*s, vec![CounterEffect::Ping])),
            CounterEvent::EmitTwo => Some((
                CounterState {
                    val: s.val + 1,
                    terminal: s.terminal,
                },
                vec![CounterEffect::Ping, CounterEffect::Pong],
            )),
            CounterEvent::FailA => Some((
                CounterState {
                    val: -10,
                    terminal: false,
                },
                vec![],
            )),
            CounterEvent::FailB => Some((
                CounterState {
                    val: -20,
                    terminal: false,
                },
                vec![],
            )),
            CounterEvent::Blocked => Some((
                CounterState {
                    val: s.val + 100,
                    terminal: false,
                },
                vec![],
            )),
            CounterEvent::Ignore => None,
        }
    }
}

// ---------------------------------------------------------------------------
// 1. engine/mod.rs & proof.rs
// ---------------------------------------------------------------------------

#[test]
fn empty_seeds_preserve_assumptions_and_shrinking_sets_shrunk_from() {
    let rules = RuleSet::<CounterMachine>::new()
        .assume("no_blocked", |_, ev| *ev != CounterEvent::Blocked)
        .invariant("non_neg", |s| s.val >= 0);

    let report = verify(
        &[],
        &(),
        &rules,
        |_| vec![CounterEvent::Inc],
        VerifyConfig::exhaustive(10),
    )
    .expect("empty seeds returns Ok report");
    assert_eq!(report.states_explored, 0);
    assert_eq!(report.assumptions, vec!["no_blocked".to_owned()]);

    // Trigger a multi-step fuzz violation that shrinks so `shrunk_from` is populated.
    let init = CounterState {
        val: 0,
        terminal: false,
    };
    let rules_fail = RuleSet::<CounterMachine>::new().invariant("non_neg", |s| s.val >= 0);
    let err = verify(
        &[init],
        &(),
        &rules_fail,
        |s| {
            if s.val == 0 {
                vec![
                    CounterEvent::Noop,
                    CounterEvent::Noop,
                    CounterEvent::Noop,
                    CounterEvent::Noop,
                    CounterEvent::Inc,
                ]
            } else {
                vec![CounterEvent::Noop, CounterEvent::FailA]
            }
        },
        VerifyConfig::fuzz(20, 40, 7),
    )
    .expect_err("should fail");
    assert_eq!(err.trace, vec![CounterEvent::Inc, CounterEvent::FailA]);
    assert!(
        err.shrunk_from.is_some_and(|orig| orig > err.trace.len()),
        "expected shrunk_from > 2, got {:?}",
        err.shrunk_from
    );
}

#[test]
fn proof_and_replay_outcome_debug_and_partial_eq() {
    let init = CounterState {
        val: 0,
        terminal: false,
    };
    let rules = RuleSet::<CounterMachine>::new().invariant("ok", |_| true);
    let proof = Proof::new(init, |_| vec![CounterEvent::Inc], rules);
    let proof_dbg = format!("{proof:?}");
    assert!(proof_dbg.contains("Proof"));
    assert!(proof_dbg.contains("rules"));

    let out_a = proof
        .replay(&[CounterEvent::EmitOnly])
        .expect("replay should succeed");
    let out_b = proof
        .replay(&[CounterEvent::EmitOnly])
        .expect("replay should succeed");
    let out_diff_state = proof
        .replay(&[CounterEvent::Inc, CounterEvent::EmitOnly])
        .expect("replay should succeed");
    let out_diff_fx = proof
        .replay(&[CounterEvent::Noop])
        .expect("replay should succeed");
    assert_eq!(out_a, out_b);
    assert_ne!(out_a, out_diff_state);
    assert_ne!(out_a, out_diff_fx);
    assert!(format!("{out_a:?}").contains("ReplayOutcome"));
}

// ---------------------------------------------------------------------------
// 2. report.rs
// ---------------------------------------------------------------------------

#[test]
fn report_types_display_debug_partial_eq_from_and_formatting() {
    // ViolationKind Display
    assert_eq!(format!("{}", ViolationKind::Invariant), "invariant");
    assert_eq!(format!("{}", ViolationKind::PreCondition), "pre");
    assert_eq!(format!("{}", ViolationKind::PostCondition), "post");
    assert_eq!(format!("{}", ViolationKind::Reachability), "reachability");

    // TraceStep Debug & PartialEq across all 5 fields
    let s0 = CounterState {
        val: 0,
        terminal: false,
    };
    let s1 = CounterState {
        val: 1,
        terminal: false,
    };
    let base =
        TraceStep::<CounterMachine>::new(1, CounterEvent::Inc, s0, s1, vec![CounterEffect::Ping]);
    assert_eq!(base, base.clone());
    assert_ne!(
        base,
        TraceStep::new(2, CounterEvent::Inc, s0, s1, vec![CounterEffect::Ping])
    );
    assert_ne!(
        base,
        TraceStep::new(1, CounterEvent::Noop, s0, s1, vec![CounterEffect::Ping])
    );
    assert_ne!(
        base,
        TraceStep::new(1, CounterEvent::Inc, s1, s1, vec![CounterEffect::Ping])
    );
    assert_ne!(
        base,
        TraceStep::new(1, CounterEvent::Inc, s0, s0, vec![CounterEffect::Ping])
    );
    assert_ne!(
        base,
        TraceStep::new(1, CounterEvent::Inc, s0, s1, vec![CounterEffect::Pong])
    );
    assert!(format!("{base:?}").contains("TraceStep"));

    // 2-step PreCondition violation kills build_trace_steps `idx == last_idx` and `idx + 1`
    let pre_rules = RuleSet::<CounterMachine>::new().pre("block_at_1", |s, ev| {
        if s.val == 1 && *ev == CounterEvent::Blocked {
            Err("blocked at val 1")
        } else {
            Ok(())
        }
    });
    let pre_err = Proof::new(
        s0,
        |s| {
            if s.val == 0 {
                vec![CounterEvent::Inc]
            } else {
                vec![CounterEvent::Blocked]
            }
        },
        pre_rules,
    )
    .verify(10)
    .expect_err("expected pre-condition violation");
    assert_eq!(pre_err.steps.len(), 2);
    assert_eq!(pre_err.steps[0].step, 1);
    assert_eq!(pre_err.steps[0].next_state, s1);
    assert_eq!(pre_err.steps[1].step, 2);
    assert_eq!(pre_err.steps[1].prev_state, s1);
    assert_eq!(pre_err.steps[1].next_state, s1);

    // 1-step PreCondition violation kills `idx + 1` -> `idx * 1` in build_trace_steps and RuleSet::trajectory
    let pre_rules_1 = RuleSet::<CounterMachine>::new().pre("block_imm", |_, ev| {
        if *ev == CounterEvent::Blocked {
            Err("blocked immediately")
        } else {
            Ok(())
        }
    });
    let traj_err = pre_rules_1
        .check_trace(&s0, &[CounterEvent::Blocked], &())
        .expect_err("expected 1-step pre violation in check_trace");
    assert_eq!(traj_err.steps.len(), 1);
    assert_eq!(traj_err.steps[0].step, 1);
    assert_eq!(traj_err.steps[0].prev_state, s0);
    assert_eq!(traj_err.steps[0].next_state, s0);

    let pre_err_1 = Proof::new(s0, |_| vec![CounterEvent::Blocked], pre_rules_1)
        .verify(10)
        .expect_err("expected 1-step pre violation");
    assert_eq!(pre_err_1.steps[0].step, 1);

    // Violation Debug, PartialEq (same len reached_phases, different content), format_pretty with states_explored == 0
    let mut v1 = (*pre_err).clone();
    v1.states_explored = 0;
    v1.reached_phases = vec![SimplePhase::Init];
    let mut v2 = v1.clone();
    v2.reached_phases = vec![SimplePhase::Active];
    assert_ne!(v1, v2);
    assert!(format!("{v1:?}").contains("Violation"));
    let v1_pretty = v1.format_pretty();
    assert!(!v1_pretty.contains("0 states"));

    // format_violation_pretty fallback when steps is empty and trace has 2 events
    let mut v_no_steps = (*pre_err).clone();
    v_no_steps.steps.clear();
    let fallback_pretty = v_no_steps.format_pretty();
    assert!(fallback_pretty.contains("1. Inc\n"));
    assert!(fallback_pretty.contains("2. Blocked ->"));
    assert!(fallback_pretty.contains("<-- violated `block_at_1`"));

    // VerifyReport::from_result preserves reached_phases; VerifyReport::from works; format_pretty with states_explored == 0
    let rep_from_err = VerifyReport::from_result(Err(Box::new(v1.clone())));
    assert_eq!(rep_from_err.reached_phases, vec![SimplePhase::Init]);
    assert!(!rep_from_err.format_pretty().contains("0 states"));

    let mut rep_a = VerifyReport::<CounterMachine>::default();
    rep_a.states_explored = 2;
    rep_a.reached_phases = vec![SimplePhase::Init];
    rep_a.counters = BTreeMap::from([("a".to_owned(), 1), ("b".to_owned(), 2)]);
    rep_a.maxima = BTreeMap::from([("m1".to_owned(), 10), ("m2".to_owned(), 20)]);
    rep_a.lints = vec![
        LintWarning::new("l1", "msg1"),
        LintWarning::new("l2", "msg2"),
    ];
    let mut rep_b = rep_a.clone();
    rep_b.reached_phases = vec![SimplePhase::Done];
    assert_ne!(rep_a, rep_b);
    assert!(format!("{rep_a:?}").contains("VerifyReport"));

    let rep_from_ok = VerifyReport::from(Ok(rep_a.clone()));
    assert_eq!(rep_from_ok.states_explored, 2);

    let pretty = rep_a.format_pretty();
    assert!(pretty.contains("counters: a=1, b=2"));
    assert!(pretty.contains("maxima: m1=10, m2=20"));

    let json = rep_a.format_json();
    assert!(
        json.contains(r#""lints":[{"rule":"l1","message":"msg1"},{"rule":"l2","message":"msg2"}]"#)
    );

    // write_violation_json with 2 effects in a step
    let two_fx_rules = RuleSet::<CounterMachine>::new().post("fail_on_two", |_, _, _, fx| {
        if fx.len() == 2 {
            Err("two effects")
        } else {
            Ok(())
        }
    });
    let two_fx_err = Proof::new(s0, |_| vec![CounterEvent::EmitTwo], two_fx_rules)
        .verify(10)
        .expect_err("expected post violation");
    let v_json = two_fx_err.format_json();
    assert!(v_json.contains(r#""effects":["Ping","Pong"]"#));
}

// ---------------------------------------------------------------------------
// 3. rules/mod.rs
// ---------------------------------------------------------------------------

#[test]
fn ruleset_debug_on_exit_vacuity_and_assumptions_in_fuzz_and_shrink() {
    let s0 = CounterState {
        val: 0,
        terminal: false,
    };

    // Debug for RuleSet + OnExit vacuity when staying in a non-matching phase
    let rules = RuleSet::<CounterMachine>::new()
        .on_exit(SimplePhase::Done, "exit_done", |_, _, _, _| {
            Ok::<(), &str>(())
        })
        .warn_vacuous_rules();
    assert!(format!("{rules:?}").contains("RuleSet"));

    let rep = Proof::new(
        s0,
        |s| {
            if s.val < 2 {
                vec![CounterEvent::Inc]
            } else {
                vec![]
            }
        },
        rules,
    )
    .verify(10)
    .expect("should pass with vacuous lint");
    assert!(
        rep.lints
            .iter()
            .any(|l| l.rule == "vacuous_rule" && l.message.contains("exit_done")),
        "on_exit(Done) must be vacuous when never in Done; got {:?}",
        rep.lints
    );

    // Assumptions actively filter events in Fuzz mode via raw `verify` (bypasses `Proof::verify`
    // pre-filter, killing `has_assumptions -> false` and `delete !`)
    let fuzz_rules = RuleSet::<CounterMachine>::new()
        .assume("forbid_fail", |_, ev| *ev != CounterEvent::FailA)
        .invariant("non_neg", |s| s.val >= 0);
    let fuzz_rep = verify(
        &[s0],
        &(),
        &fuzz_rules,
        |_| vec![CounterEvent::Inc, CounterEvent::FailA],
        VerifyConfig::fuzz(10, 5, 1),
    )
    .expect("fuzz should pass with assumption");
    assert!(fuzz_rep.states_explored > 1);
    assert_eq!(
        fuzz_rep.max_branching, 1,
        "assumption must filter FailA before max_branching is recorded"
    );
}

// ---------------------------------------------------------------------------
// 4. engine/auto.rs
// ---------------------------------------------------------------------------

#[test]
fn merge_auto_handles_all_lint_classifications_and_branching() {
    let make_report = |max_branching: usize,
                       phases: Vec<SimplePhase>,
                       lints: Vec<LintWarning>|
     -> VerifyReport<CounterMachine> {
        let mut r = VerifyReport::default();
        r.states_explored = 5;
        r.transitions_explored = 10;
        r.max_branching = max_branching;
        r.phases_reached = phases.len();
        r.reached_phases = phases;
        r.lints = lints;
        r
    };

    // Case 1: vacuous_rule & empty_exploration in BFS only -> dropped when fuzz does not emit twin;
    //         vacuous_rule in BOTH -> kept once;
    //         empty_exploration in fuzz only -> dropped;
    //         HighBranching: fuzz_branches_wider == true picks fuzz twin;
    //         UngeneratedEvents: kept only if fuzz also has twin;
    //         DeadEvents: recomputed via event_activity (OR'ing active flags);
    //         Fake user rules with built-in names but non-matching messages -> treated as Other (kept!).
    let bfs = make_report(
        3,
        vec![SimplePhase::Init, SimplePhase::Active],
        vec![
            LintWarning::new(
                "vacuous_rule",
                "phase-scoped rule `only_bfs` was never triggered (0 hits)",
            ),
            LintWarning::new(
                "vacuous_rule",
                "phase-scoped rule `both_vac` was never triggered (0 hits)",
            ),
            LintWarning::new("vacuous_rule", "phase-scoped rule `fake_suffix` custom msg"),
            LintWarning::new("empty_exploration", "0 transitions explored — bfs"),
            LintWarning::new("empty_exploration", "custom user empty rule"),
            LintWarning::new("high_branching", "observed max branching factor 3 (bfs)"),
            LintWarning::new("high_branching", "custom user high branching"),
            LintWarning::new(
                "dead_events",
                "1 dead event(s) never mutated state or emitted effects: Noop",
            ),
            LintWarning::new("dead_events", "custom user dead events"),
            LintWarning::new(
                "dead_events",
                "event(s) never generated during verification: Ghost",
            ),
            LintWarning::new(
                "dead_events",
                "event(s) never generated during verification: StillMissing",
            ),
        ],
    );
    let fuzz = make_report(
        5,
        vec![SimplePhase::Active, SimplePhase::Done],
        vec![
            LintWarning::new(
                "vacuous_rule",
                "phase-scoped rule `both_vac` was never triggered (0 hits)",
            ),
            LintWarning::new(
                "vacuous_rule",
                "phase-scoped rule `only_fuzz` was never triggered (0 hits)",
            ),
            LintWarning::new("high_branching", "observed max branching factor 5 (fuzz)"),
            LintWarning::new(
                "dead_events",
                "event(s) never generated during verification: StillMissing",
            ),
        ],
    );

    let merged = bfs
        .merge_auto(Ok(fuzz), || {
            vec![
                ("Noop".to_owned(), false),
                ("Noop".to_owned(), false),
                ("ActiveInFuzz".to_owned(), false),
                ("ActiveInFuzz".to_owned(), true),
            ]
        })
        .expect("merge_auto should succeed");

    // Reached phases deduplicated: Init, Active, Done (len 3, no duplicate Active).
    assert_eq!(merged.reached_phases.len(), 3);
    assert_eq!(merged.phases_reached, 3);
    assert_eq!(merged.max_branching, 5);

    let has = |rule: &str, substr: &str| {
        merged
            .lints
            .iter()
            .any(|l| l.rule == rule && l.message.contains(substr))
    };
    assert!(!has("vacuous_rule", "only_bfs"));
    assert!(!has("vacuous_rule", "only_fuzz"));
    assert!(has("vacuous_rule", "both_vac"));
    assert!(has("vacuous_rule", "fake_suffix"));
    assert!(!has("empty_exploration", "0 transitions explored"));
    assert!(has("empty_exploration", "custom user empty rule"));
    assert!(has("high_branching", "factor 5 (fuzz)"));
    assert!(!has("high_branching", "factor 3 (bfs)"));
    assert!(has("high_branching", "custom user high branching"));
    assert!(has("dead_events", "custom user dead events"));
    assert!(!has("dead_events", "Ghost"));
    assert!(has("dead_events", "StillMissing"));
    assert!(has(
        "dead_events",
        "1 dead event(s) never mutated state or emitted effects: Noop"
    ));
    assert!(!has("dead_events", "ActiveInFuzz"));

    // Case 2: HighBranching when fuzz.max_branching == bfs.max_branching (keeps BFS lint)
    let bfs_eq = make_report(
        4,
        vec![SimplePhase::Init],
        vec![LintWarning::new(
            "high_branching",
            "observed max branching factor 4 (bfs)",
        )],
    );
    let fuzz_eq = make_report(
        4,
        vec![SimplePhase::Init],
        vec![LintWarning::new(
            "high_branching",
            "observed max branching factor 4 (fuzz)",
        )],
    );
    let merged_eq = bfs_eq.merge_auto(Ok(fuzz_eq), Vec::new).unwrap();
    assert!(
        merged_eq
            .lints
            .iter()
            .any(|l| l.message.contains("factor 4 (bfs)"))
    );
    assert!(
        !merged_eq
            .lints
            .iter()
            .any(|l| l.message.contains("factor 4 (fuzz)"))
    );

    // Case 3: HighBranching when fuzz.max_branching < bfs.max_branching (keeps BFS lint)
    let bfs_gt = make_report(
        6,
        vec![SimplePhase::Init],
        vec![LintWarning::new(
            "high_branching",
            "observed max branching factor 6 (bfs)",
        )],
    );
    let fuzz_lt = make_report(
        2,
        vec![SimplePhase::Init],
        vec![LintWarning::new(
            "high_branching",
            "observed max branching factor 2 (fuzz)",
        )],
    );
    let merged_gt = bfs_gt.merge_auto(Ok(fuzz_lt), Vec::new).unwrap();
    assert!(
        merged_gt
            .lints
            .iter()
            .any(|l| l.message.contains("factor 6 (bfs)"))
    );

    // Case 4: DeadEvents only in fuzz -> triggers event_activity recomputation; all active -> no dead_events emitted
    let bfs_clean = make_report(1, vec![SimplePhase::Init], vec![]);
    let fuzz_dead = make_report(
        1,
        vec![SimplePhase::Init],
        vec![LintWarning::new(
            "dead_events",
            "1 dead event(s) never mutated state or emitted effects: Noop",
        )],
    );
    let merged_clean = bfs_clean
        .merge_auto(Ok(fuzz_dead), || {
            vec![("Noop".to_owned(), true), ("Noop".to_owned(), false)]
        })
        .unwrap();
    assert!(!merged_clean.lints.iter().any(|l| l.rule == "dead_events"));

    // Case 5: DeadEvents only in fuzz with genuinely dead event -> recomputed lint emitted
    let bfs_clean2 = make_report(1, vec![SimplePhase::Init], vec![]);
    let fuzz_dead2 = make_report(
        1,
        vec![SimplePhase::Init],
        vec![LintWarning::new(
            "dead_events",
            "1 dead event(s) never mutated state or emitted effects: Noop",
        )],
    );
    let merged_dead2 = bfs_clean2
        .merge_auto(Ok(fuzz_dead2), || vec![("Noop".to_owned(), false)])
        .unwrap();
    assert!(
        merged_dead2
            .lints
            .iter()
            .any(|l| l.rule == "dead_events" && l.message.contains("Noop"))
    );
}

// ---------------------------------------------------------------------------
// 5. engine/bfs.rs
// ---------------------------------------------------------------------------

#[test]
fn bfs_seed_caps_max_depth_branching_zero_state_key_and_congruence() {
    let s0 = CounterState {
        val: 0,
        terminal: false,
    };
    let s1 = CounterState {
        val: 1,
        terminal: false,
    };
    let s2 = CounterState {
        val: 2,
        terminal: false,
    };

    // Multi-seed BFS with seeds.len() > max_states (both Set and Map/reachability + duplicate seeds)
    let rules_plain = RuleSet::<CounterMachine>::new();
    let rep_set = verify(
        &[s0, s1, s2],
        &(),
        &rules_plain,
        |_| vec![],
        VerifyConfig::exhaustive(2),
    )
    .expect("bounded multi-seed should pass");
    assert_eq!(rep_set.states_explored, 2);
    assert!(!rep_set.exhaustive);

    let rules_reach = RuleSet::<CounterMachine>::new().can_always_reach("reach_0", |s| s.val == 0);
    let rep_map = verify(
        &[s0, s0, s1, s2],
        &(),
        &rules_reach,
        |_| vec![],
        VerifyConfig::exhaustive(2),
    )
    .expect("bounded multi-seed with reachability should pass");
    assert_eq!(rep_map.states_explored, 2);
    assert!(!rep_map.exhaustive);

    // Keyed BFS with seeds.len() > max_states and visited.len() hitting max_states
    let keyed_seeds = Proof::new(s0, |_| vec![], RuleSet::<CounterMachine>::new())
        .state_key(|s| s.val)
        .verify_from_seeds(&[s0, s1, s2], 1)
        .expect("keyed multi-seed should pass");
    assert_eq!(keyed_seeds.states_explored, 1);
    assert!(!keyed_seeds.exhaustive);

    let keyed_next = Proof::new(
        s0,
        |s| {
            if s.val < 5 {
                vec![CounterEvent::Inc]
            } else {
                vec![]
            }
        },
        RuleSet::<CounterMachine>::new(),
    )
    .state_key(|s| s.val)
    .verify(2)
    .expect("keyed bounded should pass");
    assert_eq!(keyed_next.states_explored, 2);
    assert!(!keyed_next.exhaustive);

    // max_states == 0 with state_key preserves used_state_key == true
    let keyed_zero = Proof::new(s0, |_| vec![], RuleSet::<CounterMachine>::new())
        .state_key(|s| s.val)
        .verify(0)
        .expect("max_states = 0 returns Ok");
    assert!(keyed_zero.used_state_key);
    assert_eq!(keyed_zero.states_explored, 0);

    // max_depth boundary updates max_branching when depth-limit state has more events
    let depth_rep = Proof::new(
        s0,
        |s| {
            if s.val == 0 {
                vec![CounterEvent::Inc]
            } else {
                vec![
                    CounterEvent::Inc,
                    CounterEvent::Noop,
                    CounterEvent::EmitOnly,
                ]
            }
        },
        RuleSet::<CounterMachine>::new(),
    )
    .verify(VerifyConfig::exhaustive(10).with_max_depth(1))
    .expect("max_depth bounded should pass");
    assert_eq!(depth_rep.max_branching, 3);
    assert!(!depth_rep.exhaustive);

    // check_key_behavioral_congruence:
    // (a) Both colliding states (same phase Active) return Ok(None) on Ignore -> congruent (no mismatch lint)
    let cong_none = Proof::new(
        s1,
        |_| vec![CounterEvent::Ignore],
        RuleSet::<CounterMachine>::new(),
    )
    .state_key(|_| 0u8)
    .verify_from_seeds(&[s1, s2], 10)
    .expect("congruent Ignore should pass");
    assert!(
        !cong_none
            .lints
            .iter()
            .any(|l| l.rule == "state_key_soundness"),
        "expected no mismatch when both states return None; got {:?}",
        cong_none.lints
    );

    // (b) One state accepts event while colliding state returns None -> exact mismatch message
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    struct CongState(u8);
    impl HasPhase for CongState {
        type Phase = u8;
        fn phase(&self) -> u8 {
            0
        }
    }
    struct CongMachine;
    impl Machine for CongMachine {
        type State = CongState;
        type Event = u8;
        type Effect = ();
        type Ctx = ();

        fn transition(s: &CongState, e: &u8, _: &()) -> Option<(CongState, Vec<()>)> {
            match (s.0, *e) {
                (0, 1) => Some((CongState(0), vec![])),
                (1, 1) => None,
                _ => None,
            }
        }
    }
    let cong_acc_none = Proof::new(CongState(0), |_| vec![1], RuleSet::<CongMachine>::new())
        .state_key(|_| 0u8)
        .verify_from_seeds(&[CongState(0), CongState(1)], 10)
        .expect("should pass with soundness lint");
    assert!(
        cong_acc_none.lints.iter().any(|l| {
            l.rule == "state_key_soundness"
                && l.message
                    .contains("one state accepted the event while the other returned None")
        }),
        "expected accept-vs-None mismatch message, got {:?}",
        cong_acc_none.lints
    );

    // (c) rep_events is a strict subset of other_events (both return None on extra event) -> mismatch!
    let cong_subset = Proof::new(
        CongState(0),
        |s| if s.0 == 0 { vec![2] } else { vec![2, 3] },
        RuleSet::<CongMachine>::new(),
    )
    .state_key(|_| 0u8)
    .verify_from_seeds(&[CongState(0), CongState(1)], 10)
    .expect("should pass with soundness lint");
    assert!(
        cong_subset.lints.iter().any(|l| {
            l.rule == "state_key_soundness"
                && l.message
                    .contains("colliding states enable different event sets")
        }),
        "expected different event sets mismatch, got {:?}",
        cong_subset.lints
    );
}

// ---------------------------------------------------------------------------
// 6. engine/shrink.rs
// ---------------------------------------------------------------------------

#[test]
fn shrink_trace_and_shrink_trace_with_events_preserve_target_rule_and_enabled_events() {
    let s0 = CounterState {
        val: 0,
        terminal: false,
    };

    // 2-step trace [Noop, FailA] shrinks to [FailA] (kills `len / 2` -> `len % 2`)
    let rules_a = RuleSet::<CounterMachine>::new().invariant("non_neg", |s| s.val >= 0);
    let shrunk2 = shrink_trace(
        &rules_a,
        &s0,
        &[CounterEvent::Noop, CounterEvent::FailA],
        &(),
    )
    .expect("should shrink");
    assert_eq!(shrunk2.trace, vec![CounterEvent::FailA]);

    // Two rules with same ViolationKind (Invariant) where removing prefix switches rule:
    // val == 0 -> Inc -> val == 1 -> FailB triggers rule_b (val != -20),
    // while removing Inc and running FailA triggers rule_a (val != -10).
    let rules_two = RuleSet::<CounterMachine>::new()
        .invariant("rule_a", |s| s.val != -10)
        .invariant("rule_b", |s| s.val != -20);
    let shrunk_preserve = shrink_trace(
        &rules_two,
        &s0,
        &[CounterEvent::Inc, CounterEvent::Noop, CounterEvent::FailB],
        &(),
    )
    .expect("should shrink");
    assert_eq!(shrunk_preserve.rule, "rule_b");

    // Different ViolationKind with the SAME rule name:
    // On state val == 0, FailA triggers PreCondition("shared"); on state val == 1, FailA triggers Invariant("shared").
    let rules_same_name = RuleSet::<CounterMachine>::new()
        .pre("shared", |s, ev| {
            if s.val == 0 && *ev == CounterEvent::FailA {
                Err("pre blocked at 0")
            } else {
                Ok(())
            }
        })
        .invariant("shared", |s| s.val >= 0);
    let shrunk_kind = shrink_trace(
        &rules_same_name,
        &s0,
        &[CounterEvent::Inc, CounterEvent::Noop, CounterEvent::FailA],
        &(),
    )
    .expect("should shrink");
    assert_eq!(shrunk_kind.kind, ViolationKind::Invariant);
    assert_eq!(shrunk_kind.rule, "shared");
    assert_eq!(
        shrunk_kind.trace,
        vec![CounterEvent::Inc, CounterEvent::FailA]
    );

    // shrink_trace_with_events:
    // (a) Multiple enabled events at val == 0 (Noop, Inc), plus Blocked (PreCondition "shared" at val==1? No, Blocked fails pre)
    //     and FailA (Invariant "shared" at val==1) -> kills `ev_next_ref == target_next`, `cand_violation.kind/rule`, and `ev_violation.kind/rule`.
    let rules_kind_ev = RuleSet::<CounterMachine>::new()
        .pre("shared", |s, ev| {
            if (s.val == 0 && *ev == CounterEvent::FailA) || *ev == CounterEvent::Blocked {
                Err("pre blocked")
            } else {
                Ok(())
            }
        })
        .invariant("shared", |s| s.val >= 0);
    let shrunk_ev = shrink_trace_with_events(
        &rules_kind_ev,
        &s0,
        &[CounterEvent::Inc, CounterEvent::Noop, CounterEvent::FailA],
        &(),
        |s| {
            if s.val == 0 {
                vec![CounterEvent::Noop, CounterEvent::Inc]
            } else {
                vec![CounterEvent::Blocked, CounterEvent::FailA]
            }
        },
    )
    .expect("should shrink with events");
    assert_eq!(shrunk_ev.kind, ViolationKind::Invariant);
    assert_eq!(shrunk_ev.rule, "shared");
    assert_eq!(
        shrunk_ev.trace,
        vec![CounterEvent::Inc, CounterEvent::FailA]
    );

    // (b) Two different Invariant rules enabled on the failing state (FailA first, FailB second)
    let shrunk_ev_two = shrink_trace_with_events(
        &rules_two,
        &s0,
        &[CounterEvent::Noop, CounterEvent::Inc, CounterEvent::FailB],
        &(),
        |s| {
            if s.val == 0 {
                vec![CounterEvent::Noop, CounterEvent::Inc]
            } else {
                vec![CounterEvent::FailA, CounterEvent::FailB]
            }
        },
    )
    .expect("should shrink with events");
    assert_eq!(shrunk_ev_two.rule, "rule_b");
    assert_eq!(shrunk_ev_two.trace.last(), Some(&CounterEvent::FailB));

    // (c) Assumptions actively filter enabled events in shrink_trace_with_events
    let rules_assumed = RuleSet::<CounterMachine>::new()
        .assume("no_fail_a", |_, ev| *ev != CounterEvent::FailA)
        .invariant("non_neg", |s| s.val >= 0);
    let shrunk_assumed = shrink_trace_with_events(
        &rules_assumed,
        &s0,
        &[CounterEvent::Noop, CounterEvent::FailB],
        &(),
        |_| vec![CounterEvent::FailA, CounterEvent::FailB],
    )
    .expect("should shrink");
    assert_eq!(shrunk_assumed.trace, vec![CounterEvent::FailB]);
}

// ---------------------------------------------------------------------------
// 7. engine/fuzz.rs
// ---------------------------------------------------------------------------

struct OutOfBoundsSelectorMachine;

impl Machine for OutOfBoundsSelectorMachine {
    type State = CounterState;
    type Event = CounterEvent;
    type Effect = CounterEffect;
    type Ctx = ();

    fn transition(
        s: &CounterState,
        e: &CounterEvent,
        ctx: &(),
    ) -> Option<(CounterState, Vec<CounterEffect>)> {
        CounterMachine::transition(s, e, ctx)
    }

    fn select_fuzz_event(
        _state: &CounterState,
        _ctx: &(),
        _candidates: &[CounterEvent],
        _rng: u64,
    ) -> usize {
        usize::MAX
    }
}

#[test]
fn fuzz_selector_clamp_dead_events_terminal_stop_and_multi_seed_counts() {
    let s0 = CounterState {
        val: 0,
        terminal: false,
    };
    let s1 = CounterState {
        val: 1,
        terminal: false,
    };

    // select_fuzz_event returning usize::MAX must clamp to candidates.len() - 1 (kills `- -> +, /`)
    let rep_clamp = Proof::new(
        s0,
        |_| vec![CounterEvent::Inc, CounterEvent::Noop],
        RuleSet::<OutOfBoundsSelectorMachine>::new(),
    )
    .verify(VerifyConfig::fuzz(2, 3, 1))
    .expect("fuzz should pass");
    assert_eq!(rep_clamp.transitions_explored, 6);

    // Dead events in fuzz mode: Inc (state-only active), EmitOnly (effect-only active), Noop (dead)
    let rules_dead = RuleSet::<CounterMachine>::new().warn_dead_events();
    let rep_dead = Proof::new(
        s0,
        |_| {
            vec![
                CounterEvent::Inc,
                CounterEvent::EmitOnly,
                CounterEvent::Noop,
            ]
        },
        rules_dead,
    )
    .verify(VerifyConfig::fuzz(30, 8, 99))
    .expect("fuzz should pass with dead_events lint");
    let dead_lint = rep_dead
        .lints
        .iter()
        .find(|l| l.rule == "dead_events")
        .expect("expected dead_events lint");
    assert!(
        dead_lint.message.contains("Noop"),
        "got {}",
        dead_lint.message
    );
    assert!(
        !dead_lint.message.contains("Inc"),
        "got {}",
        dead_lint.message
    );
    assert!(
        !dead_lint.message.contains("EmitOnly"),
        "got {}",
        dead_lint.message
    );

    // Terminal state early-stop: with 75% break probability (`!= 0`), average steps on terminal self-loop << 100
    let term = CounterState {
        val: 0,
        terminal: true,
    };
    let rep_term = Proof::new(
        term,
        |_| vec![CounterEvent::Noop],
        RuleSet::<CounterMachine>::new(),
    )
    .verify(VerifyConfig::fuzz(40, 100, 12345))
    .expect("fuzz on terminal state should pass");
    // With 75% stop probability per step, expected transitions per iteration is ~1.33 (~53 total).
    // With mutated `== 0` (25% stop probability), expected transitions is ~4.0 (~160 total).
    assert!(
        rep_term.transitions_explored < 100,
        "expected ~53 transitions with 75% terminal stop, got {}",
        rep_term.transitions_explored
    );

    // Multi-seed fuzz states_explored == seeds.len() + local_states (kills `+ -> *`)
    let rep_multi = verify(
        &[s0, s1],
        &(),
        &RuleSet::<CounterMachine>::new(),
        |_| vec![CounterEvent::Inc],
        VerifyConfig::fuzz(2, 1, 7),
    )
    .expect("fuzz should pass");
    assert_eq!(rep_multi.states_explored, 4);
    let s2 = CounterState {
        val: 2,
        terminal: false,
    };
    let rep_multi3 = verify(
        &[s0, s1, s2],
        &(),
        &RuleSet::<CounterMachine>::new(),
        |_| vec![CounterEvent::Inc],
        VerifyConfig::fuzz(2, 1, 7),
    )
    .expect("fuzz should pass");
    assert_eq!(rep_multi3.states_explored, 5);
}

// ---------------------------------------------------------------------------
// 8. engine/parallel/{mod.rs, fuzz.rs, worker.rs}
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct WideState {
    level: u8,
    id: u16,
    terminal: bool,
}

impl HasPhase for WideState {
    type Phase = u8;

    fn phase(&self) -> u8 {
        self.level
    }

    fn is_terminal(&self) -> bool {
        self.terminal
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WideEvent {
    Fan(u16),
    Advance(u16),
    Noop,
    EmitOnly,
    Fail,
}

struct WideParallelMachine;

impl Machine for WideParallelMachine {
    type State = WideState;
    type Event = WideEvent;
    type Effect = u8;
    type Ctx = ();

    fn transition(s: &WideState, e: &WideEvent, _: &()) -> Option<(WideState, Vec<u8>)> {
        match *e {
            WideEvent::Fan(id) => Some((
                WideState {
                    level: 1,
                    id,
                    terminal: false,
                },
                vec![],
            )),
            WideEvent::Advance(id) => Some((
                WideState {
                    level: s.level + 1,
                    id,
                    terminal: id % 2 == 0,
                },
                vec![],
            )),
            WideEvent::Noop => Some((*s, vec![])),
            WideEvent::EmitOnly => Some((*s, vec![1])),
            WideEvent::Fail => Some((
                WideState {
                    level: 99,
                    id: s.id,
                    terminal: false,
                },
                vec![],
            )),
        }
    }
}

#[test]
fn parallel_bfs_inline_and_post_handoff_edge_cases() {
    let s0 = CounterState {
        val: 0,
        terminal: false,
    };
    let s1 = CounterState {
        val: 1,
        terminal: false,
    };
    let s2 = CounterState {
        val: 2,
        terminal: false,
    };

    // Multi-seed parallel BFS with seeds.len() > max_states (Set and Map + duplicate seeds)
    let rep_set = verify_parallel(
        &[s0, s1, s2],
        &(),
        &RuleSet::<CounterMachine>::new(),
        |_| vec![],
        VerifyConfig::exhaustive(2),
    )
    .expect("bounded parallel multi-seed should pass");
    assert_eq!(rep_set.states_explored, 2);
    assert!(!rep_set.exhaustive);

    let rules_reach = RuleSet::<CounterMachine>::new().can_always_reach("reach_0", |s| s.val == 0);
    let rep_map = verify_parallel(
        &[s0, s0, s1, s2],
        &(),
        &rules_reach,
        |_| vec![],
        VerifyConfig::exhaustive(2),
    )
    .expect("bounded parallel multi-seed with reachability should pass");
    assert_eq!(rep_map.states_explored, 2);
    assert!(!rep_map.exhaustive);

    // Inline prefix: max_depth branching update, max_states exact cap (`<` vs `<=`), and exact-fit cycle (`!set.contains`)
    let rep_depth = Proof::new(
        s0,
        |s| {
            if s.val == 0 {
                vec![CounterEvent::Inc]
            } else {
                vec![
                    CounterEvent::Inc,
                    CounterEvent::Noop,
                    CounterEvent::EmitOnly,
                ]
            }
        },
        RuleSet::<CounterMachine>::new(),
    )
    .verify_parallel(VerifyConfig::exhaustive(10).with_max_depth(1))
    .expect("parallel max_depth should pass");
    assert_eq!(rep_depth.max_branching, 3);

    let rep_cap = Proof::new(
        s0,
        |s| {
            if s.val < 5 {
                vec![CounterEvent::Inc]
            } else {
                vec![]
            }
        },
        RuleSet::<CounterMachine>::new(),
    )
    .verify_parallel(3)
    .expect("parallel bounded should pass");
    assert_eq!(rep_cap.states_explored, 3);
    assert!(!rep_cap.exhaustive);

    // 2-state cycle with max_states == 2 must still be exhaustive!
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    struct Bit(bool);
    impl HasPhase for Bit {
        type Phase = bool;
        fn phase(&self) -> bool {
            self.0
        }
    }
    struct BitMachine;
    impl Machine for BitMachine {
        type State = Bit;
        type Event = ();
        type Effect = ();
        type Ctx = ();
        fn transition(s: &Bit, _: &(), _: &()) -> Option<(Bit, Vec<()>)> {
            Some((Bit(!s.0), vec![]))
        }
    }
    let rep_cycle = Proof::new(Bit(false), |_| vec![()], RuleSet::<BitMachine>::new())
        .verify_parallel(2)
        .assert_ok();
    assert_eq!(rep_cycle.states_explored, 2);
    assert!(rep_cycle.exhaustive);

    // Post-handoff (>= 128 frontier) parallel BFS:
    // (a) violation inside parallel worker -> transitions_explored > 0
    let root = WideState {
        level: 0,
        id: 0,
        terminal: false,
    };
    let rules_fail = RuleSet::<WideParallelMachine>::new().invariant("no_99", |s| s.level != 99);
    let par_err = Proof::new(
        root,
        |s| match s.level {
            0 => (0..160).map(WideEvent::Fan).collect(),
            1 if s.id == 150 => vec![WideEvent::Fail],
            _ => vec![],
        },
        rules_fail,
    )
    .verify_parallel(1000)
    .expect_err("expected parallel worker violation");
    assert!(par_err.transitions_explored > 0);

    // (b) max_depth reached inside parallel workers:
    //     level 0 has 160 Fan events -> hands off at level 1 (depth 1).
    //     level 1 advances to level 2 (depth 2).
    //     At max_depth = 2, workers run check_worker_max_depth:
    //     - id == 0 has 200 events (> 160) -> updates max_branching to 200
    //     - odd ids (non-terminal) with id > 0 have 0 events -> increments dead_end_states
    //     - even ids (terminal) with id > 0 have 0 events -> NOT counted as dead_end_states
    let par_depth = Proof::new(
        root,
        |s| match s.level {
            0 => (0..160).map(WideEvent::Fan).collect(),
            1 => vec![WideEvent::Advance(s.id)],
            2 if s.id == 0 => (0..200).map(|_| WideEvent::Noop).collect(),
            _ => vec![],
        },
        RuleSet::<WideParallelMachine>::new(),
    )
    .verify_parallel(VerifyConfig::exhaustive(1000).with_max_depth(2))
    .expect("parallel max_depth should pass");
    assert_eq!(par_depth.max_branching, 200);
    // 160 level-2 states: ids 0..160. Even ids (0,2,..,158) are terminal; odd ids (1,3,..,159) are non-terminal dead ends = 80.
    assert_eq!(par_depth.dead_end_states, 80);
    assert!(!par_depth.exhaustive);

    // (c) dead_events inside parallel workers (expand_worker_frontier line 382)
    let rules_par_dead = RuleSet::<WideParallelMachine>::new().warn_dead_events();
    let par_dead = Proof::new(
        root,
        |s| match s.level {
            0 => (0..140).map(WideEvent::Fan).collect(),
            1 => vec![
                WideEvent::Advance(s.id),
                WideEvent::EmitOnly,
                WideEvent::Noop,
            ],
            _ => vec![],
        },
        rules_par_dead,
    )
    .verify_parallel(1000)
    .expect("parallel dead_events should pass with lint");
    let par_dead_lint = par_dead
        .lints
        .iter()
        .find(|l| l.rule == "dead_events")
        .expect("expected dead_events lint in parallel BFS");
    assert!(par_dead_lint.message.contains("Noop"));
    assert!(!par_dead_lint.message.contains("Advance"));
    assert!(!par_dead_lint.message.contains("EmitOnly"));

    // (d) max_states cap hit inside parallel worker deduplication (kills `max_states - cur` -> `+`)
    let par_cap = Proof::new(
        root,
        |s| match s.level {
            0 => (0..140).map(WideEvent::Fan).collect(),
            1 => vec![WideEvent::Advance(s.id)],
            _ => vec![],
        },
        RuleSet::<WideParallelMachine>::new(),
    )
    .verify_parallel(200)
    .expect("parallel bounded should pass");
    assert_eq!(par_cap.states_explored, 200);
    assert!(!par_cap.exhaustive);

    // (e) Reachability violation in both depth-1 prefix AND depth-2 shard picks depth-1 prefix
    // (kills worker.rs:549 `depth + 1` -> `depth - 1`; `depth * 1` ties at handoff_depth == 1)
    let rules_par_reach = RuleSet::<WideParallelMachine>::new()
        .can_always_reach("target_zero", |s| {
            s.level == 0 || (s.level == 1 && s.id == 0)
        });
    let par_reach_err = Proof::new(
        root,
        |s| match s.level {
            0 => (0..140).map(WideEvent::Fan).collect(),
            1 if s.id == 1 => vec![WideEvent::Advance(1)],
            _ => vec![],
        },
        rules_par_reach,
    )
    .verify_parallel(1000)
    .expect_err("expected reachability violation");
    assert_eq!(
        par_reach_err.trace.len(),
        1,
        "must pick shallowest failing depth-1 prefix node, got {:?}",
        par_reach_err.trace
    );
}

#[test]
fn parallel_fuzz_inline_and_multithreaded_paths() {
    let s0 = CounterState {
        val: 0,
        terminal: false,
    };
    let s1 = CounterState {
        val: 1,
        terminal: false,
    };
    let s2 = CounterState {
        val: 2,
        terminal: false,
    };

    // Inline path (iterations < 64): passing with 3 seeds & varying branching
    let inline_ok = verify_parallel(
        &[s0, s1, s2],
        &(),
        &RuleSet::<CounterMachine>::new(),
        |s| {
            if s.val == 0 {
                vec![CounterEvent::Inc]
            } else {
                vec![
                    CounterEvent::Inc,
                    CounterEvent::Noop,
                    CounterEvent::EmitOnly,
                ]
            }
        },
        VerifyConfig::fuzz(4, 3, 7),
    )
    .expect("inline parallel fuzz should pass");
    assert_eq!(
        inline_ok.states_explored,
        3 + inline_ok.transitions_explored
    );
    assert_eq!(inline_ok.max_branching, 3);

    // Inline path (iterations < 64): failing after several steps
    let rules_fail = RuleSet::<CounterMachine>::new().invariant("non_neg", |s| s.val >= 0);
    let inline_err = verify_parallel(
        &[s0, s1],
        &(),
        &rules_fail,
        |s| {
            if s.val < 3 {
                vec![CounterEvent::Inc]
            } else {
                vec![CounterEvent::FailA]
            }
        },
        VerifyConfig::fuzz(4, 5, 7),
    )
    .expect_err("expected inline parallel fuzz failure");
    assert!(inline_err.states_explored >= 4);
    assert!(inline_err.transitions_explored >= 2);

    // Multi-threaded path (iterations >= 64): passing with 3 seeds
    let mt_ok = verify_parallel(
        &[s0, s1, s2],
        &(),
        &RuleSet::<CounterMachine>::new(),
        |_| vec![CounterEvent::Inc],
        VerifyConfig::fuzz(64, 2, 11),
    )
    .expect("multi-threaded parallel fuzz should pass");
    assert_eq!(mt_ok.transitions_explored, 128);
    assert_eq!(mt_ok.states_explored, 3 + 128);

    // Multi-threaded path (iterations >= 64): failing after several steps
    let mt_err = verify_parallel(
        &[s0, s1],
        &(),
        &rules_fail,
        |s| {
            if s.val < 3 {
                vec![CounterEvent::Inc]
            } else {
                vec![CounterEvent::FailA]
            }
        },
        VerifyConfig::fuzz(64, 5, 11),
    )
    .expect_err("expected multi-threaded parallel fuzz failure");
    assert!(mt_err.states_explored > 2);
    assert!(mt_err.transitions_explored > 0);
}
