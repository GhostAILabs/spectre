#![cfg(feature = "verify")]

use spectre::verify::rules::ensure;
use spectre::verify::{ReplayOutcome, RuleSet, Runner, Verifier, VerifyResultExt, ViolationKind};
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
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        if state.phase == VaultPhase::Alarm {
            return None;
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

        Some((next, Vec::new()))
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
    let model = Verifier::with_ctx(init.clone(), ctx, vault_events, rules);

    // Verifier::verify + VerifyResultExt::assert_ok and Verifier::verify_from_seeds
    let checked = model.verify(500).assert_ok();
    assert!(checked.exhaustive);
    assert_eq!(checked.phases_covered, 3);

    let report = model.verify(500).expect("valid model should verify");
    assert!(report.exhaustive);
    assert_eq!(report.phases_covered, 3);

    let alt_report = model
        .verify_from_seeds(
            &[VaultState {
                phase: VaultPhase::Unlocked,
                balance: 5,
                failed_attempts: 0,
            }],
            500,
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
            500,
        )
        .expect("valid seeds should verify");
    assert!(seeded.exhaustive);

    // Verifier::graph and Verifier::graph_bounded
    let graph = model.graph();
    assert_eq!(graph.initial, VaultPhase::Locked);
    assert_eq!(graph.phases.len(), 3);
    assert!(graph.terminals.contains(&VaultPhase::Alarm));

    let bounded_graph = model.graph_bounded(1);
    assert_eq!(bounded_graph.initial, VaultPhase::Locked);

    // Verifier::replay (empty trace and multi-step trace)
    let empty_out = model.replay(&[]).expect("empty replay should pass");
    assert_eq!(
        empty_out,
        ReplayOutcome {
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
        .expect_err("runner must reject invalid initial state");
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
    let buggy_model = Verifier::with_ctx(init.clone(), buggy_ctx, vault_events, buggy_rules);

    let mut runner = buggy_model
        .runner()
        .expect("valid init should construct runner");
    assert_eq!(runner.state(), &init);
    assert_eq!(runner.phase(), VaultPhase::Locked);
    assert!(runner.trace().is_empty());

    let s1 = runner
        .step(VaultEvent::Unlock)
        .expect("unlock should succeed");
    assert!(s1.accepted);
    assert_eq!(runner.state().phase, VaultPhase::Unlocked);
    assert_eq!(runner.phase(), VaultPhase::Unlocked);
    assert_eq!(runner.trace(), &[VaultEvent::Unlock]);

    let s2 = runner
        .step(VaultEvent::Deposit(6))
        .expect("deposit(6) should succeed");
    assert!(s2.accepted);
    assert_eq!(runner.state().balance, 6);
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
    assert!(s3.accepted);
    assert_eq!(runner.state().balance, 4);
    assert_eq!(
        runner.trace(),
        &[
            VaultEvent::Unlock,
            VaultEvent::Deposit(6),
            VaultEvent::Withdraw(2),
        ]
    );

    // Verifier::replay returns the exact failing prefix trace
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
#[should_panic(expected = "verification failed with violation")]
fn verify_assert_ok_panics_on_violation() {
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
    let _ = Verifier::with_ctx(init, ctx, vault_events, rules)
        .verify(500)
        .assert_ok();
}

#[test]
#[should_panic(expected = "did not exhaust state space")]
fn verify_assert_ok_panics_on_non_exhaustive_truncation() {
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
    let _ = Verifier::with_ctx(init, ctx, vault_events, rules)
        .verify(2)
        .assert_ok();
}

#[test]
#[should_panic(expected = "lint warning")]
fn verify_assert_ok_panics_on_lint_warning() {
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
    let _ = Verifier::with_ctx(init, ctx, vault_events, rules)
        .verify(500)
        .assert_ok();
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

        fn transition(state: &Ticket, event: &TicketEvent, _ctx: &()) -> Option<(Ticket, Vec<()>)> {
            match (state, event) {
                (Ticket::Open, TicketEvent::Assign(owner)) => {
                    Some((Ticket::InProgress { owner: *owner }, Vec::new()))
                }
                (Ticket::InProgress { .. }, TicketEvent::Close) => {
                    Some((Ticket::Closed, Vec::new()))
                }
                _ => None,
            }
        }
    }

    let model = Verifier::<TicketMachine, _>::new(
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

#[test]
fn runner_bounded_history_and_transactional_preview_commit() {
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
    let model = Verifier::with_ctx(init.clone(), ctx, vault_events, rules);

    // Zero history limit keeps trace empty for long-running production daemons.
    let mut no_hist = model.runner().expect("valid init").with_history_limit(0);
    no_hist.step(VaultEvent::Unlock).expect("unlock");
    no_hist.step(VaultEvent::Deposit(4)).expect("deposit");
    assert_eq!(no_hist.state().balance, 4);
    assert!(no_hist.trace().is_empty());

    // Bounded history limit retains only the most recent N events.
    let mut bounded = model.runner().expect("valid init").with_history_limit(2);
    bounded.step(VaultEvent::Unlock).expect("unlock");
    bounded.step(VaultEvent::Deposit(2)).expect("deposit 2");
    bounded.step(VaultEvent::Deposit(3)).expect("deposit 3");
    assert_eq!(bounded.state().balance, 5);
    assert_eq!(
        bounded.trace(),
        &[VaultEvent::Deposit(2), VaultEvent::Deposit(3)]
    );

    // Transactional preview -> commit / rollback + validate.
    let mut tx = model.runner().expect("valid init");
    let prev = tx.state().clone();
    let p1 = tx.preview(&VaultEvent::Unlock).expect("preview unlock");
    assert_eq!(p1.next.phase, VaultPhase::Unlocked);
    assert!(p1.effects.is_empty());
    assert_eq!(p1.event, VaultEvent::Unlock);
    assert_eq!(p1.revision, 0);
    // Preview must not mutate state or history.
    assert_eq!(tx.state(), &prev);
    assert!(tx.trace().is_empty());

    // Commit advances state and records the committed event in trace.
    tx.commit(p1);
    assert_eq!(tx.state().phase, VaultPhase::Unlocked);
    assert_eq!(tx.trace(), &[VaultEvent::Unlock]);

    // Preview catches invariant violations without mutating state, and carries the full replayable trace.
    let saved = tx.state().clone();
    let p2 = tx.preview(&VaultEvent::Deposit(6)).expect("deposit 6");
    assert_eq!(p2.revision, 1);
    tx.commit(p2);
    assert_eq!(tx.trace(), &[VaultEvent::Unlock, VaultEvent::Deposit(6)]);
    let err = tx
        .preview(&VaultEvent::Deposit(6))
        .expect_err("deposit 6 again violates max_balance=10");
    assert_eq!(err.kind, ViolationKind::Invariant);
    assert_eq!(
        err.trace,
        vec![
            VaultEvent::Unlock,
            VaultEvent::Deposit(6),
            VaultEvent::Deposit(6)
        ]
    );
    assert_eq!(tx.state().balance, 6);
    // Replay the violation trace from init to prove it reproduces the exact failure.
    let replayed_err = model
        .replay(&err.trace)
        .expect_err("replaying preview+commit violation trace from init must fail");
    assert_eq!(replayed_err.kind, err.kind);
    assert_eq!(replayed_err.rule, err.rule);
    assert_eq!(replayed_err.trace, err.trace);

    // Stale preview must be rejected by commit, and rollback must clear trace history
    // so subsequent traces and violations never contain undone events.
    let stale = tx.preview(&VaultEvent::Lock).expect("preview lock");
    tx.rollback(saved.clone());
    assert_eq!(tx.state().balance, 0);
    assert!(
        tx.trace().is_empty(),
        "rollback must clear trace history so undone events are never retained"
    );
    let stale_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tx.commit(stale);
    }));
    assert!(stale_result.is_err(), "committing stale preview must panic");

    // Steps and violations after rollback must produce a clean trace replayable from `saved`.
    tx.step(VaultEvent::Deposit(4))
        .expect("deposit 4 after rollback");
    assert_eq!(tx.trace(), &[VaultEvent::Deposit(4)]);
    let post_rb_err = tx
        .preview(&VaultEvent::Deposit(7))
        .expect_err("4 + 7 exceeds max_balance=10");
    assert_eq!(post_rb_err.kind, ViolationKind::Invariant);
    assert_eq!(
        post_rb_err.trace,
        vec![VaultEvent::Deposit(4), VaultEvent::Deposit(7)]
    );
    let replayed_post_rb = model
        .replay_from(&saved, &post_rb_err.trace)
        .expect_err("post-rollback violation trace must replay cleanly from rolled-back state");
    assert_eq!(replayed_post_rb.kind, post_rb_err.kind);
    assert_eq!(replayed_post_rb.rule, post_rb_err.rule);
    assert_eq!(replayed_post_rb.trace, post_rb_err.trace);

    // history_limit is respected by commit.
    let mut bounded_tx = model.runner().expect("valid init").with_history_limit(1);
    let bp1 = bounded_tx.preview(&VaultEvent::Unlock).expect("unlock");
    bounded_tx.commit(bp1);
    let bp2 = bounded_tx
        .preview(&VaultEvent::Deposit(2))
        .expect("deposit 2");
    bounded_tx.commit(bp2);
    assert_eq!(bounded_tx.trace(), &[VaultEvent::Deposit(2)]);

    // Validate checks invariants on arbitrary states.
    tx.validate(tx.state()).expect("current state is valid");
    let invalid = VaultState {
        phase: VaultPhase::Unlocked,
        balance: 99,
        failed_attempts: 0,
    };
    let val_err = tx
        .validate(&invalid)
        .expect_err("balance 99 should violate invariant");
    assert_eq!(val_err.kind, ViolationKind::Invariant);
}

#[test]
fn transition_none_skips_state_key_and_invariants_but_checks_post_rules() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    enum GatePhase {
        Idle,
        Open,
        Closed,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    struct GateState {
        phase: GatePhase,
        count: u8,
    }

    impl HasPhase for GateState {
        type Phase = GatePhase;

        fn phase(&self) -> GatePhase {
            self.phase
        }

        fn is_terminal(&self) -> bool {
            self.phase == GatePhase::Closed
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum GateEvent {
        Open,
        Tick,
        Close,
        NeverAllowed,
    }

    struct GateMachine;

    impl Machine for GateMachine {
        type State = GateState;
        type Event = GateEvent;
        type Effect = ();
        type Ctx = ();

        fn transition(
            state: &GateState,
            event: &GateEvent,
            _ctx: &(),
        ) -> Option<(GateState, Vec<()>)> {
            match (state.phase, event) {
                (GatePhase::Idle, GateEvent::Open) => Some((
                    GateState {
                        phase: GatePhase::Open,
                        count: state.count,
                    },
                    Vec::new(),
                )),
                (GatePhase::Open, GateEvent::Tick) if state.count < 2 => Some((
                    GateState {
                        phase: GatePhase::Open,
                        count: state.count + 1,
                    },
                    Vec::new(),
                )),
                (GatePhase::Open, GateEvent::Close) => Some((
                    GateState {
                        phase: GatePhase::Closed,
                        count: state.count,
                    },
                    Vec::new(),
                )),
                // All other events (including NeverAllowed) are rejected cleanly.
                _ => None,
            }
        }
    }

    let inv_calls = Arc::new(AtomicUsize::new(0));
    let key_calls = Arc::new(AtomicUsize::new(0));

    let inv_counter = Arc::clone(&inv_calls);
    let key_counter = Arc::clone(&key_calls);

    let rules = RuleSet::<GateMachine>::new()
        .invariant("count_bounded", move |s| {
            inv_counter.fetch_add(1, Ordering::Relaxed);
            s.count <= 2
        })
        .warn_dead_events();

    let all_events = |_: &GateState| {
        vec![
            GateEvent::Open,
            GateEvent::Tick,
            GateEvent::Close,
            GateEvent::NeverAllowed,
        ]
    };

    let init = GateState {
        phase: GatePhase::Idle,
        count: 0,
    };

    // Reachable states:
    //   Idle(0)
    //   Open(0) --Tick--> Open(1) --Tick--> Open(2)
    //   Closed(0), Closed(1), Closed(2)
    // Total reachable states = 7.
    // Enabled transitions:
    //   Idle(0) --Open--> Open(0)                 (1)
    //   Open(0) --Tick--> Open(1), --Close--> C0  (2)
    //   Open(1) --Tick--> Open(2), --Close--> C1  (2)
    //   Open(2) --Close--> C2                     (1)
    // Total enabled transitions = 6 (out of 7 * 4 = 28 candidate event evaluations).
    let report = Verifier::new(init.clone(), all_events, rules)
        .state_key(move |s: &GateState| {
            key_counter.fetch_add(1, Ordering::Relaxed);
            (s.phase, s.count)
        })
        .verify(100)
        .expect("verification should succeed");

    assert!(report.exhaustive);
    assert_eq!(report.states_explored, 7);
    assert_eq!(report.transitions_checked, 6);
    // Invariants run once on the initial seed + once per enabled transition (1 + 6 = 7),
    // never on the 22 rejected `None` transitions.
    assert_eq!(inv_calls.load(Ordering::Relaxed), 7);
    // state_key runs once on the initial seed + once per enabled transition (1 + 6 = 7),
    // never on the 22 rejected `None` transitions.
    assert_eq!(key_calls.load(Ordering::Relaxed), 7);
    // `NeverAllowed` always returned `None` and must be reported as a dead event.
    assert!(
        report
            .lints
            .iter()
            .any(|w| w.rule == "dead_events" && w.message.contains("NeverAllowed")),
        "expected dead_events lint for NeverAllowed, got: {:?}",
        report.lints
    );

    // Soundness check: a post-condition requiring a transition on `NeverAllowed`
    // MUST fail when `transition()` returns `None` (returning `None` must never
    // silently bypass `post` rules).
    let strict_rules =
        RuleSet::<GateMachine>::new().post("must_handle_never_allowed", |prev, ev, next, _fx| {
            if *ev == GateEvent::NeverAllowed {
                ensure(next != prev, "NeverAllowed was silently rejected with None")
            } else {
                Ok(())
            }
        });
    let err = Verifier::new(init, all_events, strict_rules)
        .verify(100)
        .expect_err("returning None must still evaluate post-conditions and fail");
    assert_eq!(err.kind, ViolationKind::PostCondition);
    assert_eq!(err.rule, "must_handle_never_allowed");
    assert_eq!(err.trace, vec![GateEvent::NeverAllowed]);
}

#[test]
#[should_panic(expected = "empty_exploration")]
fn empty_events_generator_fails_assert_ok_with_empty_exploration() {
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
    Verifier::with_ctx(init, ctx, |_| Vec::new(), rules)
        .verify(100)
        .assert_ok();
}

#[test]
fn terminal_only_initial_state_does_not_trigger_empty_exploration() {
    let terminal_init = VaultState {
        phase: VaultPhase::Alarm,
        balance: 0,
        failed_attempts: 3,
    };
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };
    let report = Verifier::with_ctx(
        terminal_init,
        ctx,
        |_| Vec::new(),
        RuleSet::<VaultMachine>::new(),
    )
    .verify(100)
    .assert_ok();
    assert_eq!(report.states_explored, 1);
    assert_eq!(report.transitions_checked, 0);
    assert!(!report.has_lints());
}

#[test]
#[should_panic(expected = "different Runner")]
fn runner_commit_rejects_preview_from_different_runner() {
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
    let model = Verifier::with_ctx(init, ctx, vault_events, rules);

    let r1 = model.runner().expect("r1 init valid");
    let mut r2 = model.runner().expect("r2 init valid");

    // Both runners are at revision 0, but r1's Preview must NOT be committable on r2.
    let preview_from_r1 = r1.preview(&VaultEvent::Unlock).expect("preview valid");
    r2.commit(preview_from_r1);
}
