use auth_rbac::{AuthCtx, AuthEvent, AuthMachine, AuthState, verify_auth_bfs, verify_auth_hybrid};
use spectre_core::Machine;
use spectre_verify::{VerifyReport, Violation};

fn run(label: &str, ctx: &AuthCtx, user: &str, action: &str) {
    use AuthEvent::{Login, Logout, RequestAdmin, RunAdminAction, VerifyMfa};
    println!("=== {label} ===");
    let evs = [
        Login { user: user.into() },
        VerifyMfa,
        RequestAdmin,
        RunAdminAction {
            action: action.into(),
        },
        Logout,
    ];
    let mut s = AuthState::new(ctx);
    for ev in &evs {
        let (n, fx) = AuthMachine::transition(&s, ev, ctx);
        println!(
            "  {ev:?} -> {:?} {:?} mfa={}",
            n.phase(),
            n.role,
            n.mfa_verified()
        );
        fx.iter().for_each(|e| println!("    effect: {e:?}"));
        s = n;
    }
    println!();
}

fn show(label: &str, res: Result<VerifyReport, Violation<AuthMachine>>) {
    let r = res.unwrap_or_else(|v| {
        eprintln!("FAIL: {v}");
        std::process::exit(1);
    });
    println!(
        "=== {label} ===\nPASS: {} states, {} transitions, {} phases, exhaustive={}",
        r.states_explored, r.transitions_checked, r.phases_covered, r.exhaustive
    );
}

fn main() {
    let ctx = AuthCtx {
        max_failed_attempts: 3,
        admin_allowlist: vec!["alice".into()],
    };
    run(
        "Member login + rejected escalation (bob)",
        &ctx,
        "bob",
        "drop-db",
    );
    run(
        "Valid admin MFA elevation (alice)",
        &ctx,
        "alice",
        "rotate-keys",
    );
    show("Exhaustive BFS Verification", verify_auth_bfs());
    show(
        "Hybrid Verification (BFS + Fuzz)",
        verify_auth_hybrid(0x5EED_0002),
    );
}
