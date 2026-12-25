#![cfg(feature = "verify")]

use spectre::verify::rules::ensure;
use spectre::verify::{Proof, RuleSet, VerifyResultExt, ViolationKind};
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
fn model_verify_seeds_graph_and_replay() {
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
    let model = Proof::with_ctx(init.clone(), ctx, vault_events, rules);

    // Proof::verify + VerifyResultExt::assert_ok and Proof::verify_from_seeds
    let checked = model.verify(500).assert_ok();
    assert!(checked.exhaustive);
    assert_eq!(checked.phases_reached, 3);

    let report = model.verify(500).expect("valid model should verify");
    assert!(report.exhaustive);
    assert_eq!(report.phases_reached, 3);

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

    // Proof::graph and Proof::graph_bounded
    let graph = model.graph();
    assert_eq!(graph.initial, VaultPhase::Locked);
    assert_eq!(graph.phases.len(), 3);
    assert!(graph.terminals.contains(&VaultPhase::Alarm));

    let bounded_graph = model.graph_bounded(1);
    assert_eq!(bounded_graph.initial, VaultPhase::Locked);

    // Proof::replay (empty trace and multi-step trace)
    let empty_out = model.replay(&[]).expect("empty replay should pass");
    assert_eq!(empty_out.state, init);
    assert!(empty_out.effects.is_empty());

    let trace = vec![
        VaultEvent::Unlock,
        VaultEvent::Deposit(7),
        VaultEvent::Withdraw(2),
    ];
    let replayed = model.replay(&trace).expect("valid trace should replay");
    assert_eq!(replayed.state.phase, VaultPhase::Unlocked);
    assert_eq!(replayed.state.balance, 5);

    // replay_from: initial invariant check fails immediately on invalid init
    let bad_init = VaultState {
        phase: VaultPhase::Unlocked,
        balance: 99,
        failed_attempts: 0,
    };
    let init_err = model
        .replay_from(&bad_init, &[])
        .expect_err("replay_from must reject invalid initial state");
    assert_eq!(init_err.kind, ViolationKind::Invariant);
    assert!(init_err.trace.is_empty());

    // Replay catches pre-condition, invariant, and post-condition violations with exact prefix trace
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
    let buggy_model = Proof::with_ctx(init.clone(), buggy_ctx, vault_events, buggy_rules);

    let pre_err = buggy_model
        .replay(&[
            VaultEvent::Unlock,
            VaultEvent::Deposit(6),
            VaultEvent::Deposit(0),
            VaultEvent::Lock,
        ])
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

    // Proof::replay returns the exact failing prefix trace for invariant violations
    let replay_err = buggy_model
        .replay(&[
            VaultEvent::Unlock,
            VaultEvent::Deposit(6),
            VaultEvent::Deposit(6),
            VaultEvent::Lock,
        ])
        .expect_err("buggy trace should fail during replay");
    assert_eq!(replay_err.kind, ViolationKind::Invariant);
    assert_eq!(replay_err.rule, "balance_bounded");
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
fn replay_violation_reports_initial_state_and_full_trajectory() {
    let init = VaultState {
        phase: VaultPhase::Locked,
        balance: 0,
        failed_attempts: 0,
    };
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    let rules = vault_rules(&ctx).pre("no_zero_deposit", |_s, ev| {
        ensure(!matches!(ev, VaultEvent::Deposit(0)), "deposit must be > 0")
    });
    let proof = Proof::with_ctx(init.clone(), ctx, vault_events, rules);
    let overflow = [
        VaultEvent::Unlock,
        VaultEvent::Deposit(6),
        VaultEvent::Deposit(6),
        VaultEvent::Lock,
    ];

    let err = proof.replay(&overflow).unwrap_err();
    assert_eq!(err.rule, "balance_bounded");
    assert_ne!(*err.state, init, "violating state is not the initial state");
    assert_eq!(err.initial_state(), &init);
    assert_eq!(err.steps.len(), 3);
    assert_eq!(err.steps[0].prev_state, init);
    assert_eq!(err.steps[1].next_state.balance, 6);
    assert_eq!(err.steps[2].event, VaultEvent::Deposit(6));
    assert_eq!(err.steps[2].next_state, *err.state);
    assert!(err.format_pretty().contains("Locked"));

    // A blocked pre-condition keeps the pre-state on its final step.
    let pre = proof
        .replay(&[VaultEvent::Unlock, VaultEvent::Deposit(0)])
        .unwrap_err();
    assert_eq!(pre.kind, ViolationKind::PreCondition);
    assert_eq!(pre.initial_state(), &init);
    assert_eq!(pre.steps.len(), 2);
    assert_eq!(pre.steps[1].prev_state, pre.steps[1].next_state);

    // `replay_from` and a keyed proof's `replay` report the seed they actually started from.
    let seed = VaultState {
        balance: 2,
        ..init.clone()
    };
    let keyed = proof.state_key(|s: &VaultState| s.clone());
    assert_eq!(keyed.replay(&overflow).unwrap_err().initial_state(), &init);
    let from = keyed.replay_from(&seed, &overflow).unwrap_err();
    assert_eq!(from.initial_state(), &seed);
    assert_eq!(from.steps.len(), 3);
}

#[test]
fn replay_violation_honors_assumptions_in_steps() {
    let init = VaultState {
        phase: VaultPhase::Locked,
        balance: 0,
        failed_attempts: 0,
    };
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    // `Deposit(6)` would change the balance, but the assumption filters it out of the model.
    let rules = vault_rules(&ctx).assume("no_deposit_of_six", |_s, ev| {
        !matches!(ev, VaultEvent::Deposit(6))
    });
    let proof = Proof::with_ctx(init.clone(), ctx, vault_events, rules);
    let trace = [
        VaultEvent::Unlock,
        VaultEvent::Deposit(6),
        VaultEvent::Deposit(4),
        VaultEvent::Deposit(7),
    ];

    let err = proof.replay(&trace).unwrap_err();
    assert_eq!(err.rule, "balance_bounded");
    assert_eq!(err.trace, trace);
    assert_eq!(err.state.balance, 11, "6 was assumed away: 4 + 7");
    assert_eq!(err.initial_state(), &init);

    // One step per trace event; the assumed-away event does not advance state.
    assert_eq!(err.steps.len(), 4);
    assert_eq!(err.steps[1].event, VaultEvent::Deposit(6));
    assert_eq!(err.steps[1].prev_state, err.steps[0].next_state);
    assert_eq!(err.steps[1].next_state, err.steps[1].prev_state);
    assert_eq!(err.steps[1].next_state.balance, 0);
    assert_eq!(err.steps[2].prev_state.balance, 0);
    assert_eq!(err.steps[2].next_state.balance, 4);
    // The failing step reports the true state at failure.
    assert_eq!(err.steps[3].prev_state.balance, 4);
    assert_eq!(err.steps[3].next_state, *err.state);
    let numbers: Vec<usize> = err.steps.iter().map(|s| s.step).collect();
    assert_eq!(numbers, [1, 2, 3, 4]);
}

#[test]
fn check_trace_records_steps_and_initial_state_with_assumptions() {
    let init = VaultState {
        phase: VaultPhase::Locked,
        balance: 0,
        failed_attempts: 0,
    };
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    let rules = vault_rules(&ctx).assume("no_deposit_of_six", |_s, ev| {
        !matches!(ev, VaultEvent::Deposit(6))
    });
    let trace = [
        VaultEvent::Unlock,
        VaultEvent::Deposit(6),
        VaultEvent::Deposit(4),
        VaultEvent::Deposit(7),
        VaultEvent::Lock,
    ];

    let err = rules.check_trace(&init, &trace, &ctx).unwrap_err();
    assert_eq!(err.rule, "balance_bounded");
    assert_eq!(err.trace, trace[..4]);
    assert_eq!(err.state.balance, 11, "6 was assumed away: 4 + 7");
    // The starting state, not the violating one.
    assert_eq!(err.initial_state(), &init);
    assert_ne!(err.initial_state(), &*err.state);

    // One step per checked event; the assumed-away event leaves the state unchanged.
    let numbers: Vec<usize> = err.steps.iter().map(|s| s.step).collect();
    assert_eq!(numbers, [1, 2, 3, 4]);
    assert_eq!(err.steps[1].event, VaultEvent::Deposit(6));
    assert_eq!(err.steps[1].prev_state, err.steps[1].next_state);
    assert_eq!(err.steps[2].next_state.balance, 4);
    assert_eq!(err.steps[3].next_state, *err.state);

    // `Proof::replay_from` runs the same loop and reports the identical violation shape.
    let proof = Proof::with_ctx(init.clone(), ctx, vault_events, rules);
    let replayed = proof.replay(&trace).unwrap_err();
    assert_eq!(replayed.trace, err.trace);
    assert_eq!(replayed.steps.len(), err.steps.len());
    assert_eq!(replayed.initial_state(), err.initial_state());

    // A clean trace returns the final state, skipping the assumed-away event.
    let ok = [VaultEvent::Unlock, VaultEvent::Deposit(6), VaultEvent::Lock];
    let end = proof.replay(&ok).unwrap().state;
    assert_eq!((end.phase, end.balance), (VaultPhase::Locked, 0));
}

#[test]
fn graph_honors_assumptions_like_verify() {
    let init = VaultState {
        phase: VaultPhase::Locked,
        balance: 0,
        failed_attempts: 0,
    };
    let make = |assume_no_bad_pin: bool| {
        let ctx = VaultCtx {
            max_balance: 10,
            allow_bug: false,
        };
        let mut rules = vault_rules(&ctx);
        if assume_no_bad_pin {
            rules = rules.assume("no_bad_pin", |_s, ev| !matches!(ev, VaultEvent::BadPin));
        }
        Proof::with_ctx(init.clone(), ctx, vault_events, rules)
    };

    // Without the assumption, bad pins drive the vault into `Alarm`.
    let graph = make(false).graph();
    assert!(graph.phases.contains(&VaultPhase::Alarm));

    // With it, the graph matches what verification explores: no `Alarm`, no `BadPin` edge.
    let proof = make(true);
    let report = proof.verify(500).assert_ok();
    assert!(!report.reached_phases.contains(&VaultPhase::Alarm));
    let keyed = make(true).state_key(|s: &VaultState| s.clone());
    for graph in [proof.graph(), proof.graph_bounded(500), keyed.graph()] {
        assert_eq!(
            graph.phases.iter().copied().collect::<Vec<_>>(),
            [VaultPhase::Locked, VaultPhase::Unlocked]
        );
        assert!(graph.terminals.is_empty());
        assert!(
            graph
                .edges
                .values()
                .all(|labels| labels.iter().all(|label| !label.contains("BadPin")))
        );
    }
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
    let _ = Proof::with_ctx(init, ctx, vault_events, rules)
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
    let _ = Proof::with_ctx(init, ctx, vault_events, rules)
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
    let _ = Proof::with_ctx(init, ctx, vault_events, rules)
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

    let model = Proof::<TicketMachine, _>::new(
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
    let report = Proof::new(init.clone(), all_events, rules)
        .state_key(move |s: &GateState| {
            key_counter.fetch_add(1, Ordering::Relaxed);
            (s.phase, s.count)
        })
        .verify(100)
        .expect("verification should succeed");

    assert!(report.exhaustive);
    assert_eq!(report.states_explored, 7);
    assert_eq!(report.transitions_explored, 6);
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
    let err = Proof::new(init, all_events, strict_rules)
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
    Proof::with_ctx(init, ctx, |_| Vec::new(), rules)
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
    let report = Proof::with_ctx(
        terminal_init,
        ctx,
        |_| Vec::new(),
        RuleSet::<VaultMachine>::new(),
    )
    .verify(100)
    .assert_ok();
    assert_eq!(report.states_explored, 1);
    assert_eq!(report.transitions_explored, 0);
    assert!(!report.has_lints());
}
