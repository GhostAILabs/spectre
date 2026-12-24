#![cfg(all(feature = "derive", feature = "verify"))]

//! Exact golden-output snapshot tests for `format_pretty()`, `format_compact()`,
//! and `format_json()` across passing reports, linted reports, and counterexamples.

use spectre::verify::{RuleSet, Verifier, VerifyConfig, VerifyReport};
use spectre::{Machine, Phase};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Phase)]
enum CounterState {
    Active(u8),
    #[terminal]
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CounterEvent {
    Inc,
    Finish,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CounterEffect {
    Tick,
}

struct CounterMachine;

impl Machine for CounterMachine {
    type State = CounterState;
    type Event = CounterEvent;
    type Effect = CounterEffect;
    type Ctx = u8; // max cap before allowing bug

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        cap: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        match (*state, *event) {
            (CounterState::Active(n), CounterEvent::Inc) if n < *cap => {
                Some((CounterState::Active(n + 1), vec![CounterEffect::Tick]))
            }
            (CounterState::Active(_), CounterEvent::Finish) => Some((CounterState::Done, vec![])),
            _ => None,
        }
    }
}

fn counter_events(_: &CounterState) -> Vec<CounterEvent> {
    vec![CounterEvent::Inc, CounterEvent::Finish]
}

#[test]
fn golden_pass_report_exact_snapshots() {
    let rules = RuleSet::<CounterMachine>::new()
        .invariant("within_cap", |s| match s {
            CounterState::Active(n) => *n <= 2,
            CounterState::Done => true,
        })
        .terminal_immutable();

    let model = Verifier::with_ctx(CounterState::Active(0), 2, counter_events, rules);
    let report = model.verify(100).expect("must pass exhaustively");

    assert_eq!(
        report.format_pretty(),
        "PASS (exhaustive): 4 states, 5 transitions, 2 phases"
    );
    assert_eq!(
        report.format_compact(),
        "PASS (exhaustive): 4 states, 5 transitions, 2 phases"
    );
    assert_eq!(
        report.format_json(),
        r#"{"ok":true,"exhaustive":true,"states_explored":4,"transitions_explored":5,"phases_covered":2,"dead_end_states":0,"max_branching":2,"lints":[],"violation":null}"#
    );
}

#[test]
fn golden_pass_with_lint_exact_snapshots() {
    let rules = RuleSet::<CounterMachine>::new()
        .require_phases(CounterStatePhase::ALL)
        .lint("min_states", |r| {
            if r.states_explored >= 10 {
                Ok(())
            } else {
                Err(format!("only {} states explored", r.states_explored))
            }
        });

    let model = Verifier::with_ctx(CounterState::Active(0), 1, counter_events, rules);
    let report = model.verify(100).expect("must pass with lint");

    assert_eq!(
        report.format_pretty(),
        "PASS (exhaustive): 3 states, 3 transitions, 2 phases\n  warning [lint] min_states: only 3 states explored"
    );
    assert_eq!(
        report.format_compact(),
        "PASS (exhaustive): 3 states, 3 transitions, 2 phases, 1 lint warning(s)"
    );
    assert_eq!(
        report.format_json(),
        r#"{"ok":true,"exhaustive":true,"states_explored":3,"transitions_explored":3,"phases_covered":2,"dead_end_states":0,"max_branching":2,"lints":[{"rule":"min_states","message":"only 3 states explored"}],"violation":null}"#
    );
}

#[test]
fn golden_invariant_violation_exact_snapshots() {
    let rules = RuleSet::<CounterMachine>::new().invariant("under_two", |s| match s {
        CounterState::Active(n) if *n >= 2 => Err("counter reached 2"),
        _ => Ok(()),
    });

    let model = Verifier::with_ctx(CounterState::Active(0), 3, counter_events, rules);
    let report = VerifyReport::from_result(model.verify(VerifyConfig::exhaustive(100)));

    assert_eq!(
        report.format_pretty(),
        concat!(
            "FAIL [invariant] under_two: counter reached 2\n",
            "  init: Active(0) [phase: Active]\n",
            "  1. Inc -> Active(1) [phase: Active]\n",
            "  2. Inc -> Active(2) [phase: Active]  <-- violated `under_two`\n",
            "  note: 2 states explored, bounded"
        )
    );
    assert_eq!(
        report.format_compact(),
        "FAIL [invariant] under_two: counter reached 2 (2 steps)"
    );
    assert_eq!(
        report.format_json(),
        r#"{"ok":false,"exhaustive":false,"states_explored":2,"transitions_explored":2,"phases_covered":2,"dead_end_states":0,"max_branching":0,"lints":[],"violation":{"kind":"invariant","rule":"under_two","message":"counter reached 2","seed_index":0,"initial_state":"Active(0)","violating_state":"Active(2)","shrunk_from":null,"fuzz_repro":null,"steps":[{"step":1,"event":"Inc","prev_state":"Active(0)","next_state":"Active(1)","effects":["Tick"]},{"step":2,"event":"Inc","prev_state":"Active(1)","next_state":"Active(2)","effects":["Tick"]}]}}"#
    );
}

#[test]
fn golden_post_condition_violation_exact_snapshots() {
    let rules = RuleSet::<CounterMachine>::new().post("no_ticks", |_prev, _ev, _next, fx| {
        if fx.is_empty() {
            Ok(())
        } else {
            Err("unexpected tick")
        }
    });

    let model = Verifier::with_ctx(CounterState::Active(0), 2, counter_events, rules);
    let report = VerifyReport::from_result(model.verify(VerifyConfig::exhaustive(100)));

    assert_eq!(
        report.format_pretty(),
        concat!(
            "FAIL [post_condition] no_ticks: unexpected tick\n",
            "  init: Active(0) [phase: Active]\n",
            "  1. Inc -> Active(1) [phase: Active]  <-- violated `no_ticks`\n",
            "    diff: prev = Active(0) -> next = Active(1)\n",
            "  note: 1 states explored, bounded"
        )
    );
    assert_eq!(
        report.format_compact(),
        "FAIL [post_condition] no_ticks: unexpected tick (1 step)"
    );
    assert_eq!(
        report.format_json(),
        r#"{"ok":false,"exhaustive":false,"states_explored":1,"transitions_explored":0,"phases_covered":1,"dead_end_states":0,"max_branching":0,"lints":[],"violation":{"kind":"post_condition","rule":"no_ticks","message":"unexpected tick","seed_index":0,"initial_state":"Active(0)","violating_state":"Active(1)","shrunk_from":null,"fuzz_repro":null,"steps":[{"step":1,"event":"Inc","prev_state":"Active(0)","next_state":"Active(1)","effects":["Tick"]}]}}"#
    );
}

#[test]
fn golden_fuzz_violation_with_repro_exact_snapshots() {
    let rules = RuleSet::<CounterMachine>::new().invariant("under_two", |s| match s {
        CounterState::Active(n) if *n >= 2 => Err("counter reached 2"),
        _ => Ok(()),
    });

    let model = Verifier::with_ctx(CounterState::Active(0), 3, counter_events, rules);
    let report = VerifyReport::from_result(model.verify(VerifyConfig::fuzz(100, 16, 0xCAFE)));

    assert_eq!(
        report.format_pretty(),
        concat!(
            "FAIL [invariant] under_two: counter reached 2\n",
            "  init: Active(0) [phase: Active]\n",
            "  1. Inc -> Active(1) [phase: Active]\n",
            "  2. Inc -> Active(2) [phase: Active]  <-- violated `under_two`\n",
            "  note: 6 states explored, bounded\n",
            "  reproduce: VerifyConfig::fuzz(100, 16, 0xcafe)"
        )
    );
    assert_eq!(
        report.format_compact(),
        "FAIL [invariant] under_two: counter reached 2 (2 steps, seed 0xcafe)"
    );
    assert_eq!(
        report.format_json(),
        r#"{"ok":false,"exhaustive":false,"states_explored":6,"transitions_explored":5,"phases_covered":2,"dead_end_states":0,"max_branching":0,"lints":[],"violation":{"kind":"invariant","rule":"under_two","message":"counter reached 2","seed_index":0,"initial_state":"Active(0)","violating_state":"Active(2)","shrunk_from":null,"fuzz_repro":{"iterations":100,"max_steps":16,"seed":"0xcafe"},"steps":[{"step":1,"event":"Inc","prev_state":"Active(0)","next_state":"Active(1)","effects":["Tick"]},{"step":2,"event":"Inc","prev_state":"Active(1)","next_state":"Active(2)","effects":["Tick"]}]}}"#
    );
}
