use auth_rbac::{AuthCtx, AuthEvent, AuthMachine, AuthState, verify_auth_bfs, verify_auth_hybrid};
use spectre_core::Machine;

fn run_scenario(label: &str, ctx: &AuthCtx, events: &[AuthEvent]) {
    println!("=== {label} ===");
    let mut state = AuthState::new(ctx);
    for event in events {
        let (next, effects) = AuthMachine::transition(&state, event, ctx);
        println!(
            "  {event:?} -> phase={:?} role={:?} mfa={}",
            next.phase, next.role, next.mfa_verified
        );
        for effect in effects {
            println!("    effect: {effect:?}");
        }
        state = next;
    }
    println!();
}

fn main() {
    let ctx = AuthCtx {
        max_failed_attempts: 3,
        admin_allowlist: vec!["alice".into()],
    };

    run_scenario(
        "Member login + rejected escalation attempt (bob)",
        &ctx,
        &[
            AuthEvent::Login { user: "bob".into() },
            AuthEvent::VerifyMfa,
            AuthEvent::RequestAdmin,
            AuthEvent::RunAdminAction {
                action: "drop-db".into(),
            },
            AuthEvent::Logout,
        ],
    );

    run_scenario(
        "Valid admin MFA elevation (alice)",
        &ctx,
        &[
            AuthEvent::Login {
                user: "alice".into(),
            },
            AuthEvent::VerifyMfa,
            AuthEvent::RequestAdmin,
            AuthEvent::RunAdminAction {
                action: "rotate-keys".into(),
            },
            AuthEvent::Logout,
        ],
    );

    println!("=== Exhaustive BFS Verification ===");
    match verify_auth_bfs() {
        Ok(report) => {
            println!(
                "PASS: {} states, {} transitions, {} phases, exhaustive={}",
                report.states_explored,
                report.transitions_checked,
                report.phases_covered,
                report.exhaustive
            );
        }
        Err(violation) => {
            eprintln!("FAIL: {violation}");
            std::process::exit(1);
        }
    }

    println!("=== Hybrid Verification (BFS + Seeded Fuzz) ===");
    match verify_auth_hybrid(0x5EED_0002) {
        Ok(report) => {
            println!(
                "PASS: {} states, {} transitions, {} phases, exhaustive={}",
                report.states_explored,
                report.transitions_checked,
                report.phases_covered,
                report.exhaustive
            );
        }
        Err(violation) => {
            eprintln!("FAIL: {violation}");
            std::process::exit(1);
        }
    }
}
