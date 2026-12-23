#![cfg(feature = "verify")]

use spectre::concurrency::{
    LockOrderGraph, LockOrderReport, check_lock_order, check_lock_order_report,
};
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

#[test]
fn concurrency_lock_order_report_unified_formatters() {
    let init = init_vault();
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };

    // 1. Passing exhaustive report via `check_lock_order_report`
    let pass_report = check_lock_order_report::<VaultMachine, &str, _, _, _>(
        &init,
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
    );
    assert!(pass_report.is_ok());
    assert!(pass_report.is_exhaustive());
    assert!(pass_report.states_explored() > 0);
    let expected_pretty = format!(
        "ok[lock-order]: acyclic (1 edges, {} states explored, exhaustive)",
        pass_report.states_explored()
    );
    assert_eq!(pass_report.format_pretty(), expected_pretty);
    assert_eq!(pass_report.to_string(), expected_pretty);
    assert_eq!(
        pass_report.format_compact(),
        format!(
            "PASS [lock-order] acyclic (1 edges, {} states, exhaustive)",
            pass_report.states_explored()
        )
    );
    assert_eq!(
        pass_report.format_json(),
        format!(
            "{{\"ok\":true,\"exhaustive\":true,\"states_explored\":{},\"edges\":[[\"\\\"vault\\\"\",\"\\\"ledger\\\"\"]],\"cycle\":null}}",
            pass_report.states_explored()
        )
    );

    // 2. Failing deadlock cycle report via `check_lock_order_report`
    let fail_report = check_lock_order_report::<VaultMachine, &str, _, _, _>(
        &init,
        &ctx,
        vault_events,
        |s, ev| match (s.phase, ev) {
            (VaultPhase::Unlocked, VaultEvent::Deposit(_)) => vec!["vault"],
            (VaultPhase::Unlocked, VaultEvent::Withdraw(_)) => vec!["ledger"],
            _ => vec![],
        },
        |s, ev| match (s.phase, ev) {
            (VaultPhase::Unlocked, VaultEvent::Deposit(_)) => vec!["ledger"],
            (VaultPhase::Unlocked, VaultEvent::Withdraw(_)) => vec!["vault"],
            _ => vec![],
        },
        1_000,
    );
    assert!(!fail_report.is_ok());
    assert!(fail_report.is_exhaustive());
    let fail_pretty = fail_report.format_pretty();
    assert_eq!(fail_report.to_string(), fail_pretty);
    assert_eq!(
        fail_pretty,
        format!(
            "error[lock-order]: deadlock cycle detected\n  = cycle: \"ledger\" -> \"vault\" -> \"ledger\"\n  = note: {} states explored (exhaustive)",
            fail_report.states_explored()
        )
    );
    assert_eq!(
        fail_report.format_compact(),
        "FAIL [lock-order] deadlock cycle: \"ledger\" -> \"vault\" -> \"ledger\""
    );
    let fail_json = fail_report.format_json();
    assert!(fail_json.starts_with(&format!(
        "{{\"ok\":false,\"exhaustive\":true,\"states_explored\":{},\"edges\":[",
        fail_report.states_explored()
    )));
    assert!(
        fail_json
            .ends_with(",\"cycle\":[\"\\\"ledger\\\"\",\"\\\"vault\\\"\",\"\\\"ledger\\\"\"]}")
    );

    // 3. `LockOrderReport::from_result` round-trips `Result<LockOrderGraph, Cycle>`
    let res = check_lock_order::<VaultMachine, &str, _, _, _>(
        &init,
        &ctx,
        vault_events,
        |s, ev| match (s.phase, ev) {
            (VaultPhase::Unlocked, VaultEvent::Deposit(_)) => vec!["vault"],
            (VaultPhase::Unlocked, VaultEvent::Withdraw(_)) => vec!["ledger"],
            _ => vec![],
        },
        |s, ev| match (s.phase, ev) {
            (VaultPhase::Unlocked, VaultEvent::Deposit(_)) => vec!["ledger"],
            (VaultPhase::Unlocked, VaultEvent::Withdraw(_)) => vec!["vault"],
            _ => vec![],
        },
        1_000,
    );
    let from_err = LockOrderReport::from_result(res);
    assert!(!from_err.is_ok());
    assert_eq!(
        from_err.format_pretty(),
        "error[lock-order]: deadlock cycle detected\n  = cycle: \"ledger\" -> \"vault\" -> \"ledger\""
    );
    assert_eq!(
        from_err.format_json(),
        "{\"ok\":false,\"exhaustive\":false,\"states_explored\":0,\"edges\":[],\"cycle\":[\"\\\"ledger\\\"\",\"\\\"vault\\\"\",\"\\\"ledger\\\"\"]}"
    );
}
