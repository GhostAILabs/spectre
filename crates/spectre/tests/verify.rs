#![cfg(feature = "verify")]

use spectre::Machine;
use spectre::verify::{
    BfsConfig, FuzzConfig, FuzzOptions, HybridConfig, RuleSet, VerifyConfig, ViolationKind, ensure,
    shrink_trace, verify, verify_bfs, verify_from_seeds, verify_fuzz, verify_hybrid,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

fn vault_rules() -> RuleSet<VaultMachine> {
    RuleSet::<VaultMachine>::new()
        .invariant("balance_bounded", |s| {
            ensure(s.balance <= 10, "balance exceeded 10")
        })
        .pre("positive_max_balance", |_s, _ev, ctx| {
            ensure(ctx.max_balance > 0, "max_balance must be positive")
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
    let report = verify_bfs(
        &vault_rules(),
        init_vault(),
        vault_events,
        &ctx,
        BfsConfig::new(5_000),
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
    let violation = verify_bfs(
        &vault_rules(),
        init_vault(),
        vault_events,
        &ctx,
        BfsConfig::new(5_000),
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
    let cfg = FuzzConfig {
        seed: 42,
        iterations: 300,
        max_steps: 20,
    };
    let r1 = verify_fuzz(&vault_rules(), init_vault(), vault_events, &valid_ctx, cfg).unwrap();
    let r2 = verify_fuzz(&vault_rules(), init_vault(), vault_events, &valid_ctx, cfg).unwrap();
    assert_eq!(r1, r2);
    assert_eq!(r1.phases_covered, 3);
    assert!(!r1.exhaustive);

    let buggy_ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    let v1 = verify_fuzz(&vault_rules(), init_vault(), vault_events, &buggy_ctx, cfg).unwrap_err();
    let v2 = verify_fuzz(&vault_rules(), init_vault(), vault_events, &buggy_ctx, cfg).unwrap_err();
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

    let shrunk = shrink_trace(&vault_rules(), &init_vault(), &noisy_trace, &ctx)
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
fn hybrid_falls_back_to_fuzz_and_shrinks() {
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    let cfg = HybridConfig {
        bfs: BfsConfig::new(2),
        fuzz: FuzzConfig {
            seed: 99,
            iterations: 300,
            max_steps: 20,
        },
    };
    let violation = verify_hybrid(&vault_rules(), init_vault(), vault_events, &ctx, cfg)
        .expect_err("hybrid should find bug in fuzz phase and shrink it");

    assert_eq!(violation.rule, "balance_bounded");
    assert_eq!(violation.trace.len(), 3);
}

#[test]
fn unified_verify_exhaustive_and_fuzz_config() {
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };

    // Default config exhausts bounded state space via BFS
    let report = verify(
        &init_vault(),
        &ctx,
        &vault_rules(),
        vault_events,
        VerifyConfig::default(),
    )
    .expect("valid vault must pass verify");
    assert!(report.exhaustive);
    assert_eq!(report.phases_covered, 3);

    // Exhaustive-only config (`fuzz: None`) with tiny cap stops without fuzzing
    let capped_bfs = verify(
        &init_vault(),
        &ctx,
        &vault_rules(),
        vault_events,
        VerifyConfig::exhaustive(2).with_max_depth(1),
    )
    .expect("capped exhaustive config should return without fuzzing");
    assert!(!capped_bfs.exhaustive);
    assert_eq!(capped_bfs.states_explored, 2);

    // `.without_fuzz()` also disables fuzzing cleanly
    let without_fuzz = verify(
        &init_vault(),
        &ctx,
        &vault_rules(),
        vault_events,
        VerifyConfig::default().with_max_states(2).without_fuzz(),
    )
    .expect("without_fuzz config should return without fuzzing");
    assert!(!without_fuzz.exhaustive);
    assert_eq!(without_fuzz.states_explored, 2);

    // Small BFS cap with `Some(FuzzOptions { .. })` seamlessly runs seeded fuzzing deterministically
    let cfg = VerifyConfig::default()
        .with_max_states(2)
        .with_fuzz(FuzzOptions {
            iterations: 150,
            max_steps: 20,
            rng_seed: 0x1234_5678,
        });
    let r1 = verify(&init_vault(), &ctx, &vault_rules(), vault_events, cfg).unwrap();
    let r2 = verify(&init_vault(), &ctx, &vault_rules(), vault_events, cfg).unwrap();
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
        &vault_rules(),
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
