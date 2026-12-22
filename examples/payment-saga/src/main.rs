use payment_saga::{
    PaymentCtx, PaymentEvent, PaymentMachine, PaymentState, verify_payment_bfs,
    verify_payment_hybrid,
};
use spectre_core::Machine;
use spectre_verify::{VerifyReport, Violation};

fn print_report(label: &str, res: Result<VerifyReport, Violation<PaymentMachine>>) {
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
    println!("=== Payment & Refund Saga Demo ===");
    let mut state = PaymentState::new(100);
    for event in [
        PaymentEvent::Submit,
        PaymentEvent::Submit,
        PaymentEvent::ChargeSucceeded,
        PaymentEvent::ChargeSucceeded,
        PaymentEvent::RequestRefund { cents: 40 },
        PaymentEvent::RefundSucceeded,
        PaymentEvent::RequestRefund { cents: 80 },
        PaymentEvent::RequestRefund { cents: 60 },
        PaymentEvent::RefundSucceeded,
    ] {
        let (next, effects) = PaymentMachine::transition(&state, &event, &PaymentCtx);
        println!(
            "  {event:?} -> {:?} (captured={}, refunded={}, charges={}) fx={effects:?}",
            next.phase(),
            next.captured_cents,
            next.refunded_cents,
            next.charges_emitted
        );
        state = next;
    }
    println!();
    print_report("Exhaustive BFS Verification", verify_payment_bfs());
    print_report("Hybrid Verification", verify_payment_hybrid(0x5EED_1001));
}
