#![cfg(feature = "verify")]

use spectre::Machine;
use spectre::concurrency::{LockOrderGraph, check_lock_order};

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
