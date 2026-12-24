#![cfg(feature = "verify")]

//! Cross-language conformance suite (Rust reference).
//!
//! Mirrors `bindings/python/tests/test_conformance.py` and
//! `bindings/typescript/tests/conformance.test.ts` with an identical 3-case
//! machine so core verification metrics and shrunk counterexample traces stay
//! locked across Rust, Python, and TypeScript.

use spectre::verify::engine::verify;
use spectre::verify::{RuleSet, VerifyConfig, ViolationKind};
use spectre::{HasPhase, Machine};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ConformancePhase {
    Init,
    Running,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ConformanceState {
    count: u32,
    done: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConformanceEvent {
    Inc,
    Finish,
}

struct ConformanceMachine;

const LIMIT: u32 = 5;

impl HasPhase for ConformanceState {
    type Phase = ConformancePhase;

    fn phase(&self) -> Self::Phase {
        if self.done {
            ConformancePhase::Done
        } else if self.count == 0 {
            ConformancePhase::Init
        } else {
            ConformancePhase::Running
        }
    }

    fn is_terminal(&self) -> bool {
        self.done
    }
}

impl Machine for ConformanceMachine {
    type State = ConformanceState;
    type Event = ConformanceEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        _ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        if state.done {
            return None;
        }
        match event {
            ConformanceEvent::Inc => {
                if state.count < LIMIT {
                    Some((
                        ConformanceState {
                            count: state.count + 1,
                            done: false,
                        },
                        Vec::new(),
                    ))
                } else {
                    Some((*state, Vec::new()))
                }
            }
            ConformanceEvent::Finish => Some((
                ConformanceState {
                    count: state.count,
                    done: true,
                },
                Vec::new(),
            )),
        }
    }
}

fn events(state: &ConformanceState) -> Vec<ConformanceEvent> {
    if state.done {
        Vec::new()
    } else {
        vec![ConformanceEvent::Inc, ConformanceEvent::Finish]
    }
}

const INIT: ConformanceState = ConformanceState {
    count: 0,
    done: false,
};

#[test]
fn conformance_case_a_exhaustive_pass() {
    let rules = RuleSet::<ConformanceMachine>::new().invariant("within_limit", |s| {
        if s.count <= LIMIT {
            Ok(())
        } else {
            Err("count exceeded limit")
        }
    });

    let report = verify(&[INIT], &(), &rules, events, VerifyConfig::exhaustive(100))
        .expect("case (a) must pass exhaustively");

    assert!(report.exhaustive);
    assert_eq!(report.states_explored, 12);
    assert_eq!(report.transitions_explored, 12);
    assert_eq!(report.phases_reached, 3);
}

#[test]
fn conformance_case_b_bounded_non_exhaustive_cap() {
    let rules = RuleSet::<ConformanceMachine>::new().invariant("within_limit", |s| {
        if s.count <= LIMIT {
            Ok(())
        } else {
            Err("count exceeded limit")
        }
    });

    let report = verify(&[INIT], &(), &rules, events, VerifyConfig::exhaustive(4))
        .expect("case (b) must pass within cap without violation");

    assert!(!report.exhaustive);
    assert_eq!(report.states_explored, 4);
    assert_eq!(report.transitions_explored, 6);
    assert_eq!(report.phases_reached, 3);
}

#[test]
fn conformance_case_c_invariant_violation_shrunk_counterexample() {
    let rules = RuleSet::<ConformanceMachine>::new().invariant("max_count", |s| {
        if s.count <= 2 {
            Ok(())
        } else {
            Err("count exceeded 2")
        }
    });

    let violation = verify(&[INIT], &(), &rules, events, VerifyConfig::exhaustive(100))
        .expect_err("case (c) must detect invariant violation");

    assert_eq!(violation.kind, ViolationKind::Invariant);
    assert_eq!(violation.rule, "max_count");
    assert_eq!(violation.trace.len(), 3);
    assert_eq!(
        violation.trace,
        vec![
            ConformanceEvent::Inc,
            ConformanceEvent::Inc,
            ConformanceEvent::Inc,
        ]
    );
}

#[test]
#[should_panic(expected = "VerifyConfig::exhaustive requires max_states > 0")]
fn verify_config_exhaustive_rejects_zero() {
    let _ = VerifyConfig::exhaustive(0);
}

#[test]
#[should_panic(expected = "VerifyConfig::fuzz requires iterations > 0")]
fn verify_config_fuzz_rejects_zero_iterations() {
    let _ = VerifyConfig::fuzz(0, 16, 1);
}

#[test]
#[should_panic(expected = "VerifyConfig::fuzz requires max_steps > 0")]
fn verify_config_fuzz_rejects_zero_max_steps() {
    let _ = VerifyConfig::fuzz(16, 0, 1);
}
