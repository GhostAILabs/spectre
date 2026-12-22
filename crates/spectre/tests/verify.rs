#![cfg(feature = "verify")]

use spectre::Machine;
use spectre::graph::PhaseGraph;
use spectre::verify::{
    Mode, ParallelRuleSet, RuleSet, VerifyConfig, VerifyReport, ViolationKind, ensure,
    shrink_trace, verify, verify_from_seeds, verify_parallel,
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
