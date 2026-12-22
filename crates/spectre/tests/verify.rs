#![cfg(feature = "verify")]

use spectre::Machine;
use spectre::concurrency::{LockOrderGraph, check_lock_order};
use spectre::graph::PhaseGraph;
use spectre::verify::{
    Mode, Model, ParallelRuleSet, RuleSet, Runner, StepOutcome, VerifyConfig, VerifyReport,
    ViolationKind, ensure, shrink_trace, verify, verify_from_seeds, verify_parallel,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum VaultPhase {
    Locked,
    Unlocked,
    Alarm,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct VaultState {
    phase: VaultPhase,
    balance: u32,
    failed_attempts: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VaultEvent {
    Unlock,
    BadPin,
    Deposit(u32),
    Withdraw(u32),
    Lock,
    Noop,
}

struct VaultCtx {
    max_balance: u32,
    allow_bug: bool,
}

struct VaultMachine;

impl Machine for VaultMachine {
    type State = VaultState;
    type Event = VaultEvent;
    type Effect = ();
    type Ctx = VaultCtx;
    type Phase = VaultPhase;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        if state.phase == VaultPhase::Alarm {
            return (state.clone(), Vec::new());
        }

        let mut next = state.clone();
        match (state.phase, event) {
            (VaultPhase::Locked, VaultEvent::Unlock) => {
                next.phase = VaultPhase::Unlocked;
                next.failed_attempts = 0;
            }
            (VaultPhase::Locked, VaultEvent::BadPin) => {
                next.failed_attempts = next.failed_attempts.saturating_add(1);
                if next.failed_attempts >= 3 {
                    next.phase = VaultPhase::Alarm;
                }
            }
            (VaultPhase::Unlocked, VaultEvent::Deposit(amt)) => {
                if ctx.allow_bug {
                    next.balance = next.balance.saturating_add(*amt);
                } else {
                    next.balance = next.balance.saturating_add(*amt).min(ctx.max_balance);
                }
            }
            (VaultPhase::Unlocked, VaultEvent::Withdraw(amt)) => {
                next.balance = next.balance.saturating_sub(*amt);
            }
            (VaultPhase::Unlocked, VaultEvent::Lock) => {
                next.phase = VaultPhase::Locked;
            }
            _ => {}
        }

        (next, Vec::new())
    }

    fn phase(state: &Self::State) -> Self::Phase {
        state.phase
    }

    fn is_terminal(state: &Self::State) -> bool {
        state.phase == VaultPhase::Alarm
    }
}

fn vault_rules(ctx: &VaultCtx) -> RuleSet<VaultMachine> {
    let max_balance = ctx.max_balance;
    RuleSet::<VaultMachine>::new()
        .invariant("balance_bounded", move |s| {
            ensure(
                s.balance <= 10,
                format!("balance {} exceeded 10", s.balance),
            )
        })
        .pre("positive_max_balance", move |_s, _ev| {
            ensure(max_balance > 0, "max_balance must be positive")
        })
        .post("alarm_is_terminal", |old, _ev, next, effects| {
            ensure(
                !VaultMachine::is_terminal(old) || (next == old && effects.is_empty()),
                "terminal alarm state changed",
            )
        })
}

fn vault_events(_state: &VaultState) -> Vec<VaultEvent> {
    vec![
        VaultEvent::Noop,
        VaultEvent::Unlock,
        VaultEvent::BadPin,
        VaultEvent::Deposit(4),
        VaultEvent::Deposit(7),
        VaultEvent::Withdraw(3),
        VaultEvent::Lock,
    ]
}

fn init_vault() -> VaultState {
    VaultState {
        phase: VaultPhase::Locked,
        balance: 0,
        failed_attempts: 0,
    }
}

#[test]
fn bfs_exhausts_valid_machine() {
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };
    let report = verify(
        &init_vault(),
        &ctx,
        &vault_rules(&ctx),
        vault_events,
        VerifyConfig::exhaustive(5_000),
    )
    .expect("valid vault must pass BFS");

    assert!(report.exhaustive);
    assert_eq!(report.phases_covered, 3);
    assert!(report.states_explored > 10);
    assert!(report.transitions_checked > 50);
}

#[test]
fn bfs_finds_shortest_counterexample() {
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    let violation = verify(
        &init_vault(),
        &ctx,
        &vault_rules(&ctx),
        vault_events,
        VerifyConfig::exhaustive(5_000),
    )
    .expect_err("buggy vault must fail BFS");

    assert_eq!(violation.kind, ViolationKind::Invariant);
    assert_eq!(violation.rule, "balance_bounded");
    // Shortest path: Unlock -> Deposit(4 or 7) -> Deposit(7) = 3 steps
    assert_eq!(violation.trace.len(), 3);
}

#[test]
fn fuzz_is_deterministic_and_finds_bug() {
    let valid_ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };
    let cfg = VerifyConfig::from(Mode::Fuzz {
        iterations: 300,
        max_steps: 20,
        rng_seed: 42,
    });
    let r1 = verify(
        &init_vault(),
        &valid_ctx,
        &vault_rules(&valid_ctx),
        vault_events,
        cfg,
    )
    .unwrap();
    let r2 = verify(
        &init_vault(),
        &valid_ctx,
        &vault_rules(&valid_ctx),
        vault_events,
        cfg,
    )
    .unwrap();
    assert_eq!(r1, r2);
    assert_eq!(r1.phases_covered, 3);
    assert!(!r1.exhaustive);

    let buggy_ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    let v1 = verify(
        &init_vault(),
        &buggy_ctx,
        &vault_rules(&buggy_ctx),
        vault_events,
        cfg,
    )
    .unwrap_err();
    let v2 = verify(
        &init_vault(),
        &buggy_ctx,
        &vault_rules(&buggy_ctx),
        vault_events,
        cfg,
    )
    .unwrap_err();
    assert_eq!(v1.rule, "balance_bounded");
    assert_eq!(v1.trace, v2.trace);
}

#[test]
fn shrink_trace_removes_redundant_events() {
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    let noisy_trace = vec![
        VaultEvent::Noop,
        VaultEvent::BadPin,
        VaultEvent::Noop,
        VaultEvent::Unlock,
        VaultEvent::Noop,
        VaultEvent::Deposit(7),
        VaultEvent::Withdraw(3),
        VaultEvent::Noop,
        VaultEvent::Deposit(4),
        VaultEvent::Noop,
        VaultEvent::Deposit(7),
        VaultEvent::Lock,
    ];

    let shrunk = shrink_trace(&vault_rules(&ctx), &init_vault(), &noisy_trace, &ctx)
        .expect("noisy trace should violate invariant");

    assert_eq!(shrunk.rule, "balance_bounded");
    assert_eq!(
        shrunk.trace,
        vec![
            VaultEvent::Unlock,
            VaultEvent::Deposit(4),
            VaultEvent::Deposit(7),
        ]
    );
}

#[test]
fn verify_auto_falls_back_to_fuzz_and_shrinks() {
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    // Cap BFS depth to 1 so Mode::Auto cannot saturate and automatically falls back to fuzzing.
    let cfg = VerifyConfig::default().with_max_depth(1);
    let violation = verify(&init_vault(), &ctx, &vault_rules(&ctx), vault_events, cfg)
        .expect_err("verify should find bug in Auto fuzz fallback and shrink it");

    assert_eq!(violation.rule, "balance_bounded");
    assert_eq!(violation.trace.len(), 3);
}

#[test]
fn unified_verify_mode_config() {
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };

    // Default config (Mode::Auto) exhausts bounded state space via BFS
    let report = verify(
        &init_vault(),
        &ctx,
        &vault_rules(&ctx),
        vault_events,
        VerifyConfig::default(),
    )
    .expect("valid vault must pass verify");
    assert!(report.exhaustive);
    assert_eq!(report.phases_covered, 3);

    // Mode::Exhaustive with tiny cap stops without fuzzing
    let capped_bfs = verify(
        &init_vault(),
        &ctx,
        &vault_rules(&ctx),
        vault_events,
        VerifyConfig::exhaustive(2).with_max_depth(1),
    )
    .expect("capped exhaustive config should return without fuzzing");
    assert!(!capped_bfs.exhaustive);
    assert_eq!(capped_bfs.states_explored, 2);

    // Mode::Auto with max_depth=1 does not saturate BFS and seamlessly falls back to fuzzing
    let auto_fallback = verify(
        &init_vault(),
        &ctx,
        &vault_rules(&ctx),
        vault_events,
        VerifyConfig::default().with_max_depth(1),
    )
    .expect("auto fallback should pass valid vault");
    assert!(!auto_fallback.exhaustive);
    assert!(auto_fallback.states_explored > 2);

    // Mode::Fuzz runs seeded fuzzing deterministically
    let cfg = VerifyConfig::fuzz(150, 20, 0x1234_5678);
    let r1 = verify(&init_vault(), &ctx, &vault_rules(&ctx), vault_events, cfg).unwrap();
    let r2 = verify(&init_vault(), &ctx, &vault_rules(&ctx), vault_events, cfg).unwrap();
    assert_eq!(r1, r2);
    assert!(!r1.exhaustive);
    assert!(r1.states_explored > 2);
}

#[test]
fn verify_from_seeds_explores_multiple_initial_states_and_shrinks() {
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    let seeds = vec![
        init_vault(),
        VaultState {
            phase: VaultPhase::Unlocked,
            balance: 8,
            failed_attempts: 0,
        },
    ];

    // From the second seed (Unlocked, balance=8), Deposit(4) immediately violates balance_bounded in 1 step
    let violation = verify_from_seeds(
        &seeds,
        &ctx,
        &vault_rules(&ctx),
        vault_events,
        VerifyConfig::default(),
    )
    .expect_err("multi-seed verify should catch 1-step violation from second seed");
    assert_eq!(violation.rule, "balance_bounded");
    assert_eq!(violation.trace.len(), 1);
    assert!(matches!(
        violation.trace[0],
        VaultEvent::Deposit(4) | VaultEvent::Deposit(7)
    ));
}

#[test]
fn report_display_format_trace_and_render_failure() {
    let valid_ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };
    let ok_res = verify(
        &init_vault(),
        &valid_ctx,
        &vault_rules(&valid_ctx),
        vault_events,
        VerifyConfig::default(),
    );
    assert!(VerifyReport::render_failure(&ok_res, &init_vault(), &valid_ctx).is_none());
    let pass_text = ok_res.expect("valid vault passes").to_string();
    assert!(pass_text.starts_with("PASS (exhaustive): "));
    assert!(pass_text.contains("states,"));
    assert!(pass_text.contains("transitions,"));
    assert!(pass_text.contains("3 phases"));

    let buggy_ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    let err_res = verify(
        &init_vault(),
        &buggy_ctx,
        &vault_rules(&buggy_ctx),
        vault_events,
        VerifyConfig::default(),
    );
    let rendered = VerifyReport::render_failure(&err_res, &init_vault(), &buggy_ctx)
        .expect("failing verification must render failure trace");
    let violation = err_res.expect_err("buggy vault must fail");

    // Display formatting on Violation
    let display = violation.to_string();
    assert!(
        display.starts_with("FAIL [invariant] balance_bounded: balance "),
        "unexpected Display output:\n{display}"
    );
    assert!(display.contains("trace (3 steps):"));
    assert!(display.contains("1. Unlock"));
    assert!(display.contains("2. Deposit("));
    assert!(display.contains("3. Deposit("));

    // format_trace and render_failure must match identically
    let formatted = violation.format_trace(&init_vault(), &buggy_ctx);
    assert_eq!(rendered, formatted);
    let lines: Vec<&str> = formatted.lines().collect();
    assert!(
        lines[0].starts_with("FAIL [invariant] balance_bounded: balance "),
        "line 0: {}",
        lines[0]
    );
    assert_eq!(lines[1], "  init: Locked");
    assert!(
        lines[2].starts_with("  1. Unlock  =>  Locked -> Unlocked  effects: []"),
        "line 2: {}",
        lines[2]
    );
    assert!(!lines[2].contains("<-- violated here"));
    assert!(
        lines[3].contains("Unlocked -> Unlocked  effects: []"),
        "line 3: {}",
        lines[3]
    );
    assert!(!lines[3].contains("<-- violated here"));
    assert!(
        lines[4].ends_with("effects: []  <-- violated here"),
        "line 4: {}",
        lines[4]
    );

    // Pre-condition failure renders blocked step without crashing
    let bad_pre_ctx = VaultCtx {
        max_balance: 0,
        allow_bug: false,
    };
    let pre_err = verify(
        &init_vault(),
        &bad_pre_ctx,
        &vault_rules(&bad_pre_ctx),
        vault_events,
        VerifyConfig::default(),
    )
    .expect_err("zero max_balance must violate pre-condition");
    let pre_trace = pre_err.format_trace(&init_vault(), &bad_pre_ctx);
    assert!(pre_trace.starts_with("FAIL [pre_condition] positive_max_balance:"));
    assert!(pre_trace.contains("Locked -> (blocked)  effects: []  <-- violated here"));
}

#[test]
fn export_phase_graph_mermaid_dot_and_latex() {
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };
    let graph = PhaseGraph::from_machine::<VaultMachine, _>(&init_vault(), &ctx, vault_events);

    assert_eq!(graph.initial, VaultPhase::Locked);
    assert_eq!(graph.phases.len(), 3);
    assert!(graph.phases.contains(&VaultPhase::Locked));
    assert!(graph.phases.contains(&VaultPhase::Unlocked));
    assert!(graph.phases.contains(&VaultPhase::Alarm));
    assert_eq!(graph.terminals.len(), 1);
    assert!(graph.terminals.contains(&VaultPhase::Alarm));

    // Expected transitions (pure no-ops omitted, payload variants collapsed to concise names)
    assert!(
        graph
            .edges
            .get(&(VaultPhase::Locked, VaultPhase::Unlocked))
            .is_some_and(|labels| labels.contains("Unlock"))
    );
    assert!(
        graph
            .edges
            .get(&(VaultPhase::Locked, VaultPhase::Alarm))
            .is_some_and(|labels| labels.contains("BadPin"))
    );
    assert!(
        graph
            .edges
            .get(&(VaultPhase::Unlocked, VaultPhase::Locked))
            .is_some_and(|labels| labels.contains("Lock"))
    );
    assert!(
        graph
            .edges
            .get(&(VaultPhase::Unlocked, VaultPhase::Unlocked))
            .is_some_and(|labels| labels.contains("Deposit") && labels.contains("Withdraw"))
    );
    // Alarm is terminal and only no-ops, so no outgoing edges from Alarm
    assert!(
        !graph
            .edges
            .keys()
            .any(|(from, _)| *from == VaultPhase::Alarm)
    );

    // Mermaid stateDiagram-v2
    let mermaid = graph.to_mermaid();
    assert!(mermaid.starts_with("stateDiagram-v2\n"), "{mermaid}");
    assert!(mermaid.contains("    [*] --> Locked\n"), "{mermaid}");
    assert!(
        mermaid.contains("    Locked --> Unlocked: Unlock\n"),
        "{mermaid}"
    );
    assert!(
        mermaid.contains("    Locked --> Alarm: BadPin\n"),
        "{mermaid}"
    );
    assert!(
        mermaid.contains("    Unlocked --> Locked: Lock\n"),
        "{mermaid}"
    );
    assert!(
        mermaid.contains("    Unlocked --> Unlocked: Deposit, Withdraw\n"),
        "{mermaid}"
    );
    assert!(mermaid.contains("    Alarm --> [*]\n"), "{mermaid}");

    // Graphviz DOT
    let dot = graph.to_dot();
    assert!(dot.starts_with("digraph PhaseGraph {\n"), "{dot}");
    assert!(dot.contains("__start -> \"Locked\";"), "{dot}");
    assert!(dot.contains("\"Alarm\" [shape=doublecircle];"), "{dot}");
    assert!(
        dot.contains("\"Locked\" -> \"Unlocked\" [label=\"Unlock\"];"),
        "{dot}"
    );
    assert!(
        dot.contains("\"Unlocked\" -> \"Unlocked\" [label=\"Deposit, Withdraw\"];"),
        "{dot}"
    );
    assert!(dot.ends_with("}\n"), "{dot}");

    // LaTeX / TikZ
    let latex = graph.to_latex();
    assert!(
        latex.contains("\\usetikzlibrary{automata,positioning}"),
        "{latex}"
    );
    assert!(latex.contains("\\begin{tikzpicture}"), "{latex}");
    assert!(
        latex.contains("\\node[state, initial] (n0) {Locked};"),
        "{latex}"
    );
    assert!(
        latex.contains("\\node[state] (n1) [right=of n0] {Unlocked};"),
        "{latex}"
    );
    assert!(
        latex.contains("\\node[state, accepting] (n2) [right=of n1] {Alarm};"),
        "{latex}"
    );
    assert!(latex.contains("\\path[->]\n"), "{latex}");
    assert!(latex.contains("edge [bend left] node {Unlock}"), "{latex}");
    assert!(latex.contains("edge [bend left] node {Lock}"), "{latex}");
    assert!(
        latex.contains("edge [loop above] node {Deposit, Withdraw} ()"),
        "{latex}"
    );
    assert!(latex.ends_with("\\end{tikzpicture}\n"), "{latex}");

    // Edge case: max_states == 0 still captures initial phase
    let empty_graph =
        PhaseGraph::from_machine_bounded::<VaultMachine, _>(&init_vault(), &ctx, vault_events, 0);
    assert_eq!(empty_graph.initial, VaultPhase::Locked);
    assert_eq!(empty_graph.phases.len(), 1);
    assert!(empty_graph.edges.is_empty());
    assert!(!empty_graph.to_latex().contains("\\path[->]"));
}

#[test]
fn concurrency_check_lock_order_top_level() {
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };
    let graph: LockOrderGraph<&str> = check_lock_order::<VaultMachine, _, _, _, _>(
        &init_vault(),
        &ctx,
        vault_events,
        |s, _ev| match s.phase {
            VaultPhase::Unlocked => vec!["vault"],
            _ => vec![],
        },
        |_s, ev| match ev {
            VaultEvent::Deposit(_) | VaultEvent::Withdraw(_) => vec!["ledger"],
            _ => vec![],
        },
        1_000,
    )
    .expect("vault -> ledger lock order must be acyclic");
    assert_eq!(
        graph.edges().collect::<Vec<_>>(),
        vec![(&"vault", &"ledger")]
    );
}

fn vault_parallel_rules(ctx: &VaultCtx) -> ParallelRuleSet<VaultMachine> {
    let max_balance = ctx.max_balance;
    ParallelRuleSet::<VaultMachine>::new()
        .invariant("balance_bounded", move |s| {
            ensure(
                s.balance <= 10,
                format!("balance {} exceeded 10", s.balance),
            )
        })
        .pre("positive_max_balance", move |_s, _ev| {
            ensure(max_balance > 0, "max_balance must be positive")
        })
        .post("alarm_is_terminal", |old, _ev, next, effects| {
            ensure(
                !VaultMachine::is_terminal(old) || (next == old && effects.is_empty()),
                "terminal alarm state changed",
            )
        })
}

struct WideGrid;

impl Machine for WideGrid {
    type State = [u8; 3];
    type Event = usize;
    type Effect = ();
    type Ctx = u8;
    type Phase = [u8; 3];

    fn transition(state: &Self::State, axis: &usize, side: &u8) -> (Self::State, Vec<()>) {
        let mut next = *state;
        next[*axis] = (next[*axis] + 1) % side;
        (next, Vec::new())
    }

    fn phase(state: &Self::State) -> Self::Phase {
        *state
    }
}

#[test]
fn parallel_bfs_matches_single_threaded_counts() {
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };
    let seq = verify(
        &init_vault(),
        &ctx,
        &vault_rules(&ctx),
        vault_events,
        VerifyConfig::exhaustive(5_000),
    )
    .expect("single-threaded vault BFS must pass");
    let par = verify_parallel(
        &init_vault(),
        &ctx,
        &vault_parallel_rules(&ctx),
        vault_events,
        VerifyConfig::exhaustive(5_000),
    )
    .expect("parallel vault BFS must pass");
    assert_eq!(par, seq);

    // Wide frontier (14^3 = 2,744 states) exercises multi-threaded chunk expansion.
    let side = 14u8;
    let seq_grid = verify::<WideGrid, _>(
        &[0, 0, 0],
        &side,
        &RuleSet::new(),
        |_| vec![0, 1, 2],
        VerifyConfig::exhaustive(3_000),
    )
    .expect("single-threaded grid BFS must pass");
    let par_grid = verify_parallel::<WideGrid, _>(
        &[0, 0, 0],
        &side,
        &ParallelRuleSet::new(),
        |_| vec![0, 1, 2],
        VerifyConfig::exhaustive(3_000),
    )
    .expect("parallel grid BFS must pass");
    assert_eq!(par_grid, seq_grid);
    assert!(par_grid.exhaustive);
    assert_eq!(par_grid.states_explored, 14 * 14 * 14);
    assert_eq!(par_grid.transitions_checked, 14 * 14 * 14 * 3);
    assert_eq!(par_grid.phases_covered, 14 * 14 * 14);

    // Bounded depth must also match single-threaded BFS.
    let bounded_cfg = VerifyConfig::exhaustive(3_000).with_max_depth(10);
    let seq_bounded = verify::<WideGrid, _>(
        &[0, 0, 0],
        &side,
        &RuleSet::new(),
        |_| vec![0, 1, 2],
        bounded_cfg,
    )
    .expect("single-threaded depth-bounded BFS must pass");
    let par_bounded = verify_parallel::<WideGrid, _>(
        &[0, 0, 0],
        &side,
        &ParallelRuleSet::new(),
        |_| vec![0, 1, 2],
        bounded_cfg,
    )
    .expect("parallel depth-bounded BFS must pass");
    assert_eq!(par_bounded, seq_bounded);
    assert!(!par_bounded.exhaustive);
}

#[test]
fn parallel_bfs_and_fuzz_catch_and_shrink_all_violation_kinds() {
    let bfs_cfg = VerifyConfig::exhaustive(5_000);
    let fuzz_cfg = VerifyConfig::fuzz(400, 24, 0x5EED);

    // 1. Invariant violation (BFS + Fuzz)
    let buggy_ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    let buggy_rules = vault_parallel_rules(&buggy_ctx);
    let bfs_inv = verify_parallel(
        &init_vault(),
        &buggy_ctx,
        &buggy_rules,
        vault_events,
        bfs_cfg,
    )
    .expect_err("parallel BFS must catch invariant violation");
    assert_eq!(bfs_inv.kind, ViolationKind::Invariant);
    assert_eq!(bfs_inv.rule, "balance_bounded");
    assert_eq!(bfs_inv.trace.len(), 3);

    let fuzz_inv = verify_parallel(
        &init_vault(),
        &buggy_ctx,
        &buggy_rules,
        vault_events,
        fuzz_cfg,
    )
    .expect_err("parallel fuzz must catch invariant violation");
    assert_eq!(fuzz_inv.kind, ViolationKind::Invariant);
    assert_eq!(fuzz_inv.rule, "balance_bounded");
    // Minimal failing traces are either Unlock+Deposit(4/7)+Deposit(7) (3 steps)
    // or Unlock+Deposit(4)*3 (4 steps), both irreducible under ddmin.
    assert!((3..=4).contains(&fuzz_inv.trace.len()));
    let replayed = buggy_rules
        .check_trace(&init_vault(), &fuzz_inv.trace, &buggy_ctx)
        .expect_err("shrunk fuzz trace must still violate invariant");
    assert_eq!(replayed.kind, ViolationKind::Invariant);
    assert_eq!(replayed.rule, "balance_bounded");

    // 2. Pre-condition violation (BFS + Fuzz)
    let zero_ctx = VaultCtx {
        max_balance: 0,
        allow_bug: false,
    };
    for cfg in [bfs_cfg, fuzz_cfg] {
        let violation = verify_parallel(
            &init_vault(),
            &zero_ctx,
            &vault_parallel_rules(&zero_ctx),
            vault_events,
            cfg,
        )
        .expect_err("parallel verifier must catch pre-condition violation");
        assert_eq!(violation.kind, ViolationKind::PreCondition);
        assert_eq!(violation.rule, "positive_max_balance");
        assert_eq!(violation.trace.len(), 1);
    }

    // 3. Post-condition violation (BFS + Fuzz)
    let valid_ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };
    let post_rules = ParallelRuleSet::<VaultMachine>::new().post(
        "no_large_deposit",
        |old, ev, next, _effects| {
            ensure(
                !(old.phase == VaultPhase::Unlocked
                    && *ev == VaultEvent::Deposit(7)
                    && next.balance >= 7),
                "deposit of 7 is forbidden",
            )
        },
    );
    for cfg in [bfs_cfg, fuzz_cfg] {
        let violation = verify_parallel(&init_vault(), &valid_ctx, &post_rules, vault_events, cfg)
            .expect_err("parallel verifier must catch post-condition violation");
        assert_eq!(violation.kind, ViolationKind::PostCondition);
        assert_eq!(violation.rule, "no_large_deposit");
        assert_eq!(
            violation.trace,
            vec![VaultEvent::Unlock, VaultEvent::Deposit(7)]
        );
    }

    // 4. Wide-frontier multi-threaded BFS violation catches and shrinks cleanly.
    let side = 14u8;
    let wide_rules = ParallelRuleSet::<WideGrid>::new().invariant("avoid_target", |s| {
        ensure(*s != [5, 5, 5], "reached forbidden coordinate [5, 5, 5]")
    });
    let violation = verify_parallel::<WideGrid, _>(
        &[0, 0, 0],
        &side,
        &wide_rules,
        |_| vec![0, 1, 2],
        VerifyConfig::exhaustive(3_000),
    )
    .expect_err("wide parallel BFS must catch forbidden coordinate");
    assert_eq!(violation.kind, ViolationKind::Invariant);
    assert_eq!(violation.rule, "avoid_target");
    assert_eq!(violation.trace.len(), 15);
    assert_eq!(*violation.state, [5, 5, 5]);
}

#[test]
fn verify_from_seeds_preserves_failing_seed_index() {
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };

    // Seed 0: safe terminal Alarm state (never violates balance <= 10).
    // Seed 1: safe Locked state with balance 0.
    // Seed 2: Unlocked state with balance 8; depositing 4 under allow_bug=true violates balance <= 10.
    let safe_alarm = VaultState {
        phase: VaultPhase::Alarm,
        balance: 0,
        failed_attempts: 0,
    };
    let safe_locked = VaultState {
        phase: VaultPhase::Locked,
        balance: 0,
        failed_attempts: 0,
    };
    let near_limit = VaultState {
        phase: VaultPhase::Unlocked,
        balance: 8,
        failed_attempts: 0,
    };

    // 1. Multi-step shrunk violation in BFS, Fuzz, and Parallel verifiers.
    let buggy_ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    // Only seed #2 can reach balance > 10 if we forbid unlocking from Locked by using a custom events fn.
    let events_for_seed_test = |s: &VaultState| match s.phase {
        VaultPhase::Unlocked => vec![VaultEvent::Deposit(4)],
        _ => Vec::new(),
    };
    let seeds = [safe_alarm.clone(), safe_locked.clone(), near_limit.clone()];

    for cfg in [
        VerifyConfig::exhaustive(500),
        VerifyConfig::fuzz(200, 10, 0x5EED),
    ] {
        let violation = verify_from_seeds(
            &seeds,
            &buggy_ctx,
            &vault_rules(&buggy_ctx),
            events_for_seed_test,
            cfg,
        )
        .expect_err("seed #2 must violate balance_bounded");
        assert_eq!(violation.seed_index, 2);
        assert_eq!(violation.trace, vec![VaultEvent::Deposit(4)]);
        assert!(
            violation.to_string().contains("seed #2"),
            "Display should include seed #2, got:\n{violation}"
        );
        let rendered = VerifyReport::render_failure(&Err(violation), &seeds[2], &buggy_ctx)
            .expect("render_failure must return Some for Err");
        assert!(
            rendered.contains("seed #2"),
            "render_failure should include seed #2, got:\n{rendered}"
        );
    }

    for cfg in [
        VerifyConfig::exhaustive(500),
        VerifyConfig::fuzz(200, 10, 0x5EED),
    ] {
        let violation = spectre::verify::verify_parallel_from_seeds(
            &seeds,
            &buggy_ctx,
            &vault_parallel_rules(&buggy_ctx),
            events_for_seed_test,
            cfg,
        )
        .expect_err("parallel verifier must preserve seed #2");
        assert_eq!(violation.seed_index, 2);
    }

    // 2. Initial-state invariant violation on seed #1.
    let bad_seed = VaultState {
        phase: VaultPhase::Locked,
        balance: 99,
        failed_attempts: 0,
    };
    let init_fail = verify_from_seeds(
        &[safe_alarm, bad_seed],
        &ctx,
        &vault_rules(&ctx),
        vault_events,
        VerifyConfig::exhaustive(100),
    )
    .expect_err("seed #1 violates invariant immediately");
    assert_eq!(init_fail.seed_index, 1);
    assert!(init_fail.trace.is_empty());

    // 3. Single-seed verify() defaults seed_index to 0 and omits `seed #` in output.
    let single_fail = verify(
        &init_vault(),
        &buggy_ctx,
        &vault_rules(&buggy_ctx),
        vault_events,
        VerifyConfig::exhaustive(500),
    )
    .expect_err("single-seed verify must fail");
    assert_eq!(single_fail.seed_index, 0);
    assert!(!single_fail.to_string().contains("seed #"));
}

#[test]
fn assert_verified_macro_passing_and_panicking_cases() {
    let valid_ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };
    let init = init_vault();
    let rules = vault_rules(&valid_ctx);

    // Passing forms return VerifyReport.
    let r1 = spectre::assert_verified!(verify(
        &init,
        &valid_ctx,
        &rules,
        vault_events,
        VerifyConfig::exhaustive(5_000),
    ));
    assert!(r1.exhaustive);

    let r2 = spectre::verify::assert_verified!(
        verify(
            &init,
            &valid_ctx,
            &rules,
            vault_events,
            VerifyConfig::exhaustive(5_000),
        ),
        exhaustive
    );
    assert_eq!(r1, r2);

    let r3 = spectre::assert_verified!(
        verify(
            &init,
            &valid_ctx,
            &rules,
            vault_events,
            VerifyConfig::exhaustive(5_000),
        ),
        &init,
        &valid_ctx,
        exhaustive
    );
    assert_eq!(r1, r3);

    // Truncated exploration passes non-exhaustive form, panics on `exhaustive` form.
    let bounded = verify(
        &init,
        &valid_ctx,
        &rules,
        vault_events,
        VerifyConfig::exhaustive(2),
    );
    let r_bounded = spectre::assert_verified!(bounded);
    assert!(!r_bounded.exhaustive);

    let truncated_panic = std::panic::catch_unwind(|| {
        spectre::assert_verified!(
            verify(
                &init,
                &valid_ctx,
                &vault_rules(&valid_ctx),
                vault_events,
                VerifyConfig::exhaustive(2),
            ),
            exhaustive
        );
    })
    .expect_err("truncated exploration must panic when `exhaustive` is required");
    let truncated_msg = truncated_panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .unwrap_or("");
    assert!(
        truncated_msg.contains("Spectre: exhaustive verification required"),
        "unexpected truncation panic message: {truncated_msg}"
    );

    // Failing exploration panics with Violation Display or rich render_failure replay.
    let buggy_ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    let basic_panic = std::panic::catch_unwind(|| {
        spectre::assert_verified!(verify(
            &init,
            &buggy_ctx,
            &vault_rules(&buggy_ctx),
            vault_events,
            VerifyConfig::exhaustive(500),
        ));
    })
    .expect_err("violation must panic");
    let basic_msg = basic_panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .unwrap_or("");
    assert!(
        basic_msg.contains("FAIL [invariant] balance_bounded:"),
        "unexpected basic panic message: {basic_msg}"
    );

    let replay_panic = std::panic::catch_unwind(|| {
        spectre::assert_verified!(
            verify(
                &init,
                &buggy_ctx,
                &vault_rules(&buggy_ctx),
                vault_events,
                VerifyConfig::exhaustive(500),
            ),
            &init,
            &buggy_ctx
        );
    })
    .expect_err("violation with init/ctx must panic with replay trace");
    let replay_msg = replay_panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .unwrap_or("");
    assert!(
        replay_msg.contains("FAIL [invariant] balance_bounded:")
            && replay_msg.contains("<-- violated here")
            && replay_msg.contains("effects:"),
        "unexpected replay panic message: {replay_msg}"
    );
}

#[test]
fn model_verify_seeds_graph_replay_and_runner() {
    let init = VaultState {
        phase: VaultPhase::Locked,
        balance: 0,
        failed_attempts: 0,
    };

    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };
    let rules = vault_rules(&ctx);
    let model = Model::new(ctx, vault_events, rules);

    // Model::verify and Model::verify_from_seeds
    let report = model
        .verify(&init, VerifyConfig::exhaustive(500))
        .expect("valid model should verify");
    assert!(report.exhaustive);
    assert_eq!(report.phases_covered, 3);

    let seeded = model
        .verify_from_seeds(
            &[
                init.clone(),
                VaultState {
                    phase: VaultPhase::Unlocked,
                    balance: 5,
                    failed_attempts: 0,
                },
            ],
            VerifyConfig::exhaustive(500),
        )
        .expect("valid seeds should verify");
    assert!(seeded.exhaustive);

    // Model::graph and Model::graph_bounded
    let graph = model.graph(&init);
    assert_eq!(graph.initial, VaultPhase::Locked);
    assert_eq!(graph.phases.len(), 3);
    assert!(graph.terminals.contains(&VaultPhase::Alarm));

    let bounded_graph = model.graph_bounded(&init, 1);
    assert_eq!(bounded_graph.initial, VaultPhase::Locked);

    // Model::replay (empty trace and multi-step trace)
    let empty_out = model.replay(&init, &[]).expect("empty replay should pass");
    assert_eq!(
        empty_out,
        StepOutcome {
            state: init.clone(),
            effects: Vec::new(),
        }
    );

    let trace = vec![
        VaultEvent::Unlock,
        VaultEvent::Deposit(7),
        VaultEvent::Withdraw(2),
    ];
    let replayed = model
        .replay(&init, &trace)
        .expect("valid trace should replay");
    assert_eq!(replayed.state.phase, VaultPhase::Unlocked);
    assert_eq!(replayed.state.balance, 5);

    // Runner: initial invariant check fails immediately on invalid init
    let bad_init = VaultState {
        phase: VaultPhase::Unlocked,
        balance: 99,
        failed_attempts: 0,
    };
    let init_err = model
        .runner(bad_init.clone())
        .err()
        .expect("runner must reject invalid initial state");
    assert_eq!(init_err.kind, ViolationKind::Invariant);
    assert!(init_err.trace.is_empty());

    // Runner::new directly also checks initial invariants
    let direct_ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };
    let direct_rules = vault_rules(&direct_ctx);
    assert!(Runner::new(bad_init, &direct_ctx, &direct_rules).is_err());

    // Runner stepping & state-unchanged-on-failed-step (invariant, pre, post)
    let buggy_ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    let buggy_rules = vault_rules(&buggy_ctx)
        .pre("no_zero_deposit", |_s, ev| {
            ensure(!matches!(ev, VaultEvent::Deposit(0)), "deposit must be > 0")
        })
        .post("no_alarm_from_unlocked", |prev, _ev, next, _fx| {
            ensure(
                !(prev.phase == VaultPhase::Unlocked && next.phase == VaultPhase::Alarm),
                "cannot jump directly to alarm",
            )
        });
    let buggy_model = Model::new(buggy_ctx, vault_events, buggy_rules);

    let mut runner = buggy_model
        .runner(init.clone())
        .expect("valid init should construct runner");
    assert_eq!(runner.state(), &init);
    assert_eq!(runner.phase(), VaultPhase::Locked);
    assert!(runner.trace().is_empty());

    let s1 = runner
        .step(VaultEvent::Unlock)
        .expect("unlock should succeed");
    assert_eq!(s1.state.phase, VaultPhase::Unlocked);
    assert_eq!(runner.phase(), VaultPhase::Unlocked);
    assert_eq!(runner.trace(), &[VaultEvent::Unlock]);

    let s2 = runner
        .step(VaultEvent::Deposit(6))
        .expect("deposit(6) should succeed");
    assert_eq!(s2.state.balance, 6);
    assert_eq!(
        runner.trace(),
        &[VaultEvent::Unlock, VaultEvent::Deposit(6)]
    );

    // Pre-condition violation leaves state & trace unchanged and includes failing event in trace
    let pre_err = runner
        .step(VaultEvent::Deposit(0))
        .expect_err("deposit(0) should fail pre-condition");
    assert_eq!(pre_err.kind, ViolationKind::PreCondition);
    assert_eq!(pre_err.rule, "no_zero_deposit");
    assert_eq!(
        pre_err.trace,
        vec![
            VaultEvent::Unlock,
            VaultEvent::Deposit(6),
            VaultEvent::Deposit(0),
        ]
    );
    assert_eq!(runner.state().balance, 6);
    assert_eq!(
        runner.trace(),
        &[VaultEvent::Unlock, VaultEvent::Deposit(6)]
    );

    // Invariant violation leaves state & trace unchanged and includes failing event in trace
    let inv_err = runner
        .step(VaultEvent::Deposit(6))
        .expect_err("deposit(6) again should exceed max_balance=10");
    assert_eq!(inv_err.kind, ViolationKind::Invariant);
    assert_eq!(inv_err.rule, "balance_bounded");
    assert_eq!(
        inv_err.trace,
        vec![
            VaultEvent::Unlock,
            VaultEvent::Deposit(6),
            VaultEvent::Deposit(6),
        ]
    );
    assert_eq!(runner.state().balance, 6);
    assert_eq!(
        runner.trace(),
        &[VaultEvent::Unlock, VaultEvent::Deposit(6)]
    );

    // Subsequent valid step still works cleanly from the preserved state
    let s3 = runner
        .step(VaultEvent::Withdraw(2))
        .expect("withdraw(2) should succeed after failed steps");
    assert_eq!(s3.state.balance, 4);
    assert_eq!(
        runner.trace(),
        &[
            VaultEvent::Unlock,
            VaultEvent::Deposit(6),
            VaultEvent::Withdraw(2),
        ]
    );

    // Model::replay returns the exact failing prefix trace
    let replay_err = buggy_model
        .replay(
            &init,
            &[
                VaultEvent::Unlock,
                VaultEvent::Deposit(6),
                VaultEvent::Deposit(6),
                VaultEvent::Lock,
            ],
        )
        .expect_err("buggy trace should fail during replay");
    assert_eq!(replay_err.kind, ViolationKind::Invariant);
    assert_eq!(
        replay_err.trace,
        vec![
            VaultEvent::Unlock,
            VaultEvent::Deposit(6),
            VaultEvent::Deposit(6),
        ]
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum HelperPhase {
    Draft,
    Active,
    Done,
    Corrupted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum HelperEvent {
    Activate,
    Finish,
    Regress,
    Corrupt,
    PokeTerminal,
}

#[derive(Debug, Clone, Copy, Default)]
struct HelperCtx {
    mutate_terminal: bool,
    emit_in_terminal: bool,
    allow_corrupted: bool,
    allow_regress: bool,
}

struct HelperMachine;

impl Machine for HelperMachine {
    type State = HelperPhase;
    type Event = HelperEvent;
    type Effect = &'static str;
    type Ctx = HelperCtx;
    type Phase = HelperPhase;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        match (*state, *event) {
            (HelperPhase::Draft, HelperEvent::Activate) => (HelperPhase::Active, Vec::new()),
            (HelperPhase::Active, HelperEvent::Finish) => (HelperPhase::Done, Vec::new()),
            (HelperPhase::Active, HelperEvent::Regress) if ctx.allow_regress => {
                (HelperPhase::Draft, Vec::new())
            }
            (HelperPhase::Active, HelperEvent::Corrupt) if ctx.allow_corrupted => {
                (HelperPhase::Corrupted, Vec::new())
            }
            (HelperPhase::Done, HelperEvent::PokeTerminal) if ctx.mutate_terminal => {
                (HelperPhase::Active, Vec::new())
            }
            (HelperPhase::Done, HelperEvent::PokeTerminal) if ctx.emit_in_terminal => {
                (HelperPhase::Done, vec!["unexpected"])
            }
            _ => (*state, Vec::new()),
        }
    }

    fn phase(state: &Self::State) -> Self::Phase {
        *state
    }

    fn is_terminal(state: &Self::State) -> bool {
        matches!(state, HelperPhase::Done)
    }
}

fn helper_events(_state: &HelperPhase) -> Vec<HelperEvent> {
    vec![
        HelperEvent::Activate,
        HelperEvent::Finish,
        HelperEvent::Regress,
        HelperEvent::Corrupt,
        HelperEvent::PokeTerminal,
    ]
}

#[test]
fn ruleset_and_parallel_property_helpers() {
    let rules = RuleSet::<HelperMachine>::new()
        .terminal_immutable()
        .forbid_phase("no_corrupted", HelperPhase::Corrupted)
        .allow_phase_transitions("monotonic", |old, next| old <= next);

    let par_rules = ParallelRuleSet::<HelperMachine>::new()
        .terminal_immutable()
        .forbid_phase("no_corrupted", HelperPhase::Corrupted)
        .allow_phase_transitions("monotonic", |old, next| old <= next);

    let cfg = VerifyConfig::exhaustive(100);
    let clean_ctx = HelperCtx::default();

    let seq_ok = verify(&HelperPhase::Draft, &clean_ctx, &rules, helper_events, cfg)
        .expect("clean machine should pass all built-in helpers");
    assert!(seq_ok.exhaustive);

    let par_ok = verify_parallel(
        &HelperPhase::Draft,
        &clean_ctx,
        &par_rules,
        helper_events,
        cfg,
    )
    .expect("clean machine should pass all parallel built-in helpers");
    assert!(par_ok.exhaustive);

    // terminal_immutable catches state mutation in terminal state
    let mutate_ctx = HelperCtx {
        mutate_terminal: true,
        ..HelperCtx::default()
    };
    let v_seq = verify(&HelperPhase::Draft, &mutate_ctx, &rules, helper_events, cfg)
        .expect_err("terminal mutation must fail");
    assert_eq!(v_seq.kind, ViolationKind::PostCondition);
    assert_eq!(v_seq.rule, "terminal_immutable");

    let v_par = verify_parallel(
        &HelperPhase::Draft,
        &mutate_ctx,
        &par_rules,
        helper_events,
        cfg,
    )
    .expect_err("parallel terminal mutation must fail");
    assert_eq!(v_par.kind, ViolationKind::PostCondition);
    assert_eq!(v_par.rule, "terminal_immutable");

    // terminal_immutable catches effect emission in terminal state
    let emit_ctx = HelperCtx {
        emit_in_terminal: true,
        ..HelperCtx::default()
    };
    let v_emit_seq = verify(&HelperPhase::Draft, &emit_ctx, &rules, helper_events, cfg)
        .expect_err("terminal effect emission must fail");
    assert_eq!(v_emit_seq.kind, ViolationKind::PostCondition);
    assert_eq!(v_emit_seq.rule, "terminal_immutable");

    let v_emit_par = verify_parallel(
        &HelperPhase::Draft,
        &emit_ctx,
        &par_rules,
        helper_events,
        cfg,
    )
    .expect_err("parallel terminal effect emission must fail");
    assert_eq!(v_emit_par.kind, ViolationKind::PostCondition);
    assert_eq!(v_emit_par.rule, "terminal_immutable");

    // forbid_phase catches reaching forbidden phase
    let corrupt_ctx = HelperCtx {
        allow_corrupted: true,
        ..HelperCtx::default()
    };
    let v_corrupt_seq = verify(
        &HelperPhase::Draft,
        &corrupt_ctx,
        &rules,
        helper_events,
        cfg,
    )
    .expect_err("forbidden phase must fail");
    assert_eq!(v_corrupt_seq.kind, ViolationKind::Invariant);
    assert_eq!(v_corrupt_seq.rule, "no_corrupted");

    let v_corrupt_par = verify_parallel(
        &HelperPhase::Draft,
        &corrupt_ctx,
        &par_rules,
        helper_events,
        cfg,
    )
    .expect_err("parallel forbidden phase must fail");
    assert_eq!(v_corrupt_par.kind, ViolationKind::Invariant);
    assert_eq!(v_corrupt_par.rule, "no_corrupted");

    // allow_phase_transitions catches disallowed transition
    let regress_ctx = HelperCtx {
        allow_regress: true,
        ..HelperCtx::default()
    };
    let v_regress_seq = verify(
        &HelperPhase::Draft,
        &regress_ctx,
        &rules,
        helper_events,
        cfg,
    )
    .expect_err("disallowed phase transition must fail");
    assert_eq!(v_regress_seq.kind, ViolationKind::PostCondition);
    assert_eq!(v_regress_seq.rule, "monotonic");

    let v_regress_par = verify_parallel(
        &HelperPhase::Draft,
        &regress_ctx,
        &par_rules,
        helper_events,
        cfg,
    )
    .expect_err("parallel disallowed phase transition must fail");
    assert_eq!(v_regress_par.kind, ViolationKind::PostCondition);
    assert_eq!(v_regress_par.rule, "monotonic");
}

#[test]
fn concurrency_check_lock_order_truncation_visibility() {
    let init = init_vault();
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };

    let held = |s: &VaultState, _e: &VaultEvent| match s.phase {
        VaultPhase::Locked => vec!["door"],
        VaultPhase::Unlocked => vec!["door", "ledger"],
        VaultPhase::Alarm => vec![],
    };
    let req = |_s: &VaultState, e: &VaultEvent| match e {
        VaultEvent::Deposit(_) | VaultEvent::Withdraw(_) => vec!["audit"],
        _ => vec![],
    };

    let full = check_lock_order::<VaultMachine, &str, _, _, _>(
        &init,
        &ctx,
        vault_events,
        held,
        req,
        5_000,
    )
    .expect("acyclic lock order should succeed");
    assert!(full.is_exhaustive());
    assert!(full.states_explored() > 2);

    // Exact saturation boundary is still exhaustive
    let exact = check_lock_order::<VaultMachine, &str, _, _, _>(
        &init,
        &ctx,
        vault_events,
        held,
        req,
        full.states_explored(),
    )
    .expect("exact max_states boundary should succeed");
    assert!(exact.is_exhaustive());
    assert_eq!(exact.states_explored(), full.states_explored());

    // Truncating below total reachable states marks graph non-exhaustive
    let truncated =
        check_lock_order::<VaultMachine, &str, _, _, _>(&init, &ctx, vault_events, held, req, 2)
            .expect("truncated check_lock_order should still return Ok graph");
    assert!(!truncated.is_exhaustive());
    assert_eq!(truncated.states_explored(), 2);

    // Zero budget explores 0 states and is non-exhaustive
    let empty =
        check_lock_order::<VaultMachine, &str, _, _, _>(&init, &ctx, vault_events, held, req, 0)
            .expect("zero max_states should return empty graph");
    assert!(!empty.is_exhaustive());
    assert_eq!(empty.states_explored(), 0);
}
