#![cfg(feature = "verify")]

use spectre::verify::rules::ensure;
use spectre::verify::{Model, RuleSet, Runner, StepOutcome, VerifyConfig, ViolationKind};
use spectre::{HasPhase, Machine};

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

impl HasPhase for VaultState {
    type Phase = VaultPhase;

    fn phase(&self) -> Self::Phase {
        self.phase
    }

    fn is_terminal(&self) -> bool {
        self.phase == VaultPhase::Alarm
    }
}

impl Machine for VaultMachine {
    type State = VaultState;
    type Event = VaultEvent;
    type Effect = ();
    type Ctx = VaultCtx;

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
                !old.is_terminal() || (next == old && effects.is_empty()),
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
    let model = Model::with_ctx(init.clone(), ctx, vault_events, rules);

    // Model::check, Model::verify, Model::verify_parallel, and Model::verify_from_seeds
    let checked = model.check(500);
    assert!(checked.exhaustive);
    assert_eq!(checked.phases_covered, 3);

    let report = model
        .verify(VerifyConfig::exhaustive(500))
        .expect("valid model should verify");
    assert!(report.exhaustive);
    assert_eq!(report.phases_covered, 3);

    let par_report = model
        .verify_parallel(VerifyConfig::exhaustive(500))
        .expect("valid model should verify in parallel");
    assert_eq!(par_report, report);

    let alt_report = model
        .verify_from_seeds(
            &[VaultState {
                phase: VaultPhase::Unlocked,
                balance: 5,
                failed_attempts: 0,
            }],
            VerifyConfig::exhaustive(500),
        )
        .expect("alternate init should verify");
    assert!(alt_report.exhaustive);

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
    let graph = model.graph();
    assert_eq!(graph.initial, VaultPhase::Locked);
    assert_eq!(graph.phases.len(), 3);
    assert!(graph.terminals.contains(&VaultPhase::Alarm));

    let bounded_graph = model.graph_bounded(1);
    assert_eq!(bounded_graph.initial, VaultPhase::Locked);

    // Model::replay (empty trace and multi-step trace)
    let empty_out = model.replay(&[]).expect("empty replay should pass");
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
    let replayed = model.replay(&trace).expect("valid trace should replay");
    assert_eq!(replayed.state.phase, VaultPhase::Unlocked);
    assert_eq!(replayed.state.balance, 5);

    // Runner: initial invariant check fails immediately on invalid init
    let bad_init = VaultState {
        phase: VaultPhase::Unlocked,
        balance: 99,
        failed_attempts: 0,
    };
    let init_err = model
        .runner_from(bad_init.clone())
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
    let buggy_model = Model::with_ctx(init.clone(), buggy_ctx, vault_events, buggy_rules);

    let mut runner = buggy_model
        .runner()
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
        .replay(&[
            VaultEvent::Unlock,
            VaultEvent::Deposit(6),
            VaultEvent::Deposit(6),
            VaultEvent::Lock,
        ])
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

#[test]
#[should_panic(expected = "Model::check failed with violation")]
fn model_check_panics_on_violation() {
    let init = VaultState {
        phase: VaultPhase::Locked,
        balance: 0,
        failed_attempts: 0,
    };
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    let rules = vault_rules(&ctx);
    let _ = Model::with_ctx(init, ctx, vault_events, rules).check(500);
}

#[test]
#[should_panic(expected = "did not exhaust state space")]
fn model_check_panics_on_non_exhaustive_truncation() {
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
    let _ = Model::with_ctx(init, ctx, vault_events, rules).check(2);
}

#[test]
#[should_panic(expected = "lint warning")]
fn model_check_panics_on_lint_warning() {
    let init = VaultState {
        phase: VaultPhase::Locked,
        balance: 0,
        failed_attempts: 0,
    };
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };
    let rules = vault_rules(&ctx).lint("always_warn", |_| Err("synthetic lint".to_owned()));
    let _ = Model::with_ctx(init, ctx, vault_events, rules).check(500);
}

#[cfg(feature = "derive")]
#[test]
fn derive_phase_supports_graph_to_mermaid() {
    use spectre::Phase;

    #[derive(Debug, Clone, PartialEq, Eq, Hash, Phase)]
    enum Ticket {
        Open,
        InProgress {
            owner: u8,
        },
        #[terminal]
        Closed,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum TicketEvent {
        Assign(u8),
        Close,
    }

    struct TicketMachine;

    impl Machine for TicketMachine {
        type State = Ticket;
        type Event = TicketEvent;
        type Effect = ();
        type Ctx = ();

        fn transition(state: &Ticket, event: &TicketEvent, _ctx: &()) -> (Ticket, Vec<()>) {
            match (state, event) {
                (Ticket::Open, TicketEvent::Assign(owner)) => {
                    (Ticket::InProgress { owner: *owner }, Vec::new())
                }
                (Ticket::InProgress { .. }, TicketEvent::Close) => (Ticket::Closed, Vec::new()),
                _ => (state.clone(), Vec::new()),
            }
        }
    }

    let model = Model::<TicketMachine, _>::new(
        Ticket::Open,
        |_| vec![TicketEvent::Assign(1), TicketEvent::Close],
        RuleSet::new(),
    );
    let mermaid = model.graph().to_mermaid();
    assert!(mermaid.starts_with("stateDiagram-v2\n"));
    assert!(mermaid.contains("[*] --> Open"));
    assert!(mermaid.contains("Open --> InProgress"));
    assert!(mermaid.contains("InProgress --> Closed"));
    assert!(mermaid.contains("Closed --> [*]"));
}
