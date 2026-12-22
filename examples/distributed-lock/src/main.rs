use distributed_lock::{
    LockCtx, LockEvent, LockMachine, LockState, verify_lock_bfs, verify_lock_hybrid,
};
use spectre_core::Machine;
use spectre_verify::{VerifyReport, Violation};

fn print_report(label: &str, res: Result<VerifyReport, Violation<LockMachine>>) {
    match res {
        Ok(r) => println!(
            "=== {label} ===\nPASS: {} states, {} transitions, {} phases, exhaustive={}",
            r.states_explored, r.transitions_checked, r.phases_covered, r.exhaustive
        ),
        Err(v) => {
            eprintln!("FAIL ({label}): {v}");
            std::process::exit(1);
        }
    }
}

fn main() {
    println!("=== Distributed Lock / Fencing Token Demo ===");
    let ctx = LockCtx { lease_ttl: 2 };
    let mut state = LockState::new();
    for event in [
        LockEvent::Acquire { owner: 1 },
        LockEvent::Write { owner: 1, token: 1 },
        LockEvent::Tick,
        LockEvent::Tick,
        LockEvent::Write { owner: 1, token: 1 },
        LockEvent::Acquire { owner: 2 },
        LockEvent::Write { owner: 1, token: 1 },
        LockEvent::Write { owner: 2, token: 2 },
        LockEvent::Release { owner: 2, token: 2 },
    ] {
        let (next, effects) = LockMachine::transition(&state, &event, &ctx);
        println!(
            "  {event:?} -> now={} token={} {:?} fx={effects:?}",
            next.now, next.last_token, next.status
        );
        state = next;
    }
    println!();
    print_report("Exhaustive BFS Verification", verify_lock_bfs());
    print_report("Hybrid Verification", verify_lock_hybrid(0x5EED_2002));
}
