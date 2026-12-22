#![cfg(all(feature = "derive", feature = "verify"))]

//! Tests for `TraceStep<M>`, `rustc`-style / compact / JSON formatters,
//! `Phase::ALL`, `missing_phases`, and composable lint hooks (`lint`,
//! `require_phases`, `warn_dead_ends`).

use spectre::verify::{
    LintWarning, RuleSet, TraceStep, VerifyConfig, VerifyReport, ViolationKind, ensure, verify,
    verify_parallel,
};
use spectre::{HasPhase, Machine, Phase};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Phase)]
enum Job {
    Running(u8),
    Stalled,
    #[terminal]
    Done,
    #[terminal]
    Aborted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JobEvent {
    Retry,
    Stall,
    Finish,
    MutateAfterDone,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum JobEffect {
    Log(&'static str),
}

#[derive(Clone, Copy, Default)]
struct JobCtx {
    allow_retry_bug: bool,
    allow_terminal_bug: bool,
    allow_stall: bool,
    allow_abort: bool,
}

struct JobMachine;

impl Machine for JobMachine {
    type State = Job;
    type Event = JobEvent;
    type Effect = JobEffect;
    type Ctx = JobCtx;
    type Phase = JobPhase;

    fn phase(state: &Self::State) -> Self::Phase {
        state.phase()
    }

    fn is_terminal(state: &Self::State) -> bool {
        state.is_terminal()
    }

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        match (*state, *event) {
            (Job::Running(n), JobEvent::Retry) if n < 2 || ctx.allow_retry_bug => (
                Job::Running(n.saturating_add(1)),
                vec![JobEffect::Log("retry")],
            ),
            (Job::Running(_), JobEvent::Stall) if ctx.allow_stall => (Job::Stalled, vec![]),
            (Job::Running(_), JobEvent::Finish) => (Job::Done, vec![JobEffect::Log("done")]),
            (Job::Done, JobEvent::MutateAfterDone) if ctx.allow_terminal_bug => {
                (Job::Running(0), vec![JobEffect::Log("corrupt\"\\\n")])
            }
            (Job::Stalled, JobEvent::Finish) if ctx.allow_abort => (Job::Aborted, vec![]),
            _ => (*state, vec![]),
        }
    }
}

fn job_events(state: &Job) -> Vec<JobEvent> {
    match state {
        Job::Stalled => vec![JobEvent::Retry], // self-loop only -> dead-end
        _ => vec![
            JobEvent::Retry,
            JobEvent::Stall,
            JobEvent::Finish,
            JobEvent::MutateAfterDone,
        ],
    }
}

#[test]
fn phase_all_and_missing_phases_and_lint_hooks() {
    assert_eq!(
        JobPhase::ALL,
        &[
            JobPhase::Running,
            JobPhase::Stalled,
            JobPhase::Done,
            JobPhase::Aborted
        ]
    );

    // Neither Stalled nor Aborted is reachable when allow_stall=false, allow_abort=false.
    let ctx = JobCtx::default();
    let rules = RuleSet::<JobMachine>::new()
        .invariant("retry_limit", |s| {
            ensure(!matches!(s, Job::Running(3..)), "too many retries")
        })
        .terminal_immutable()
        .require_phases(JobPhase::ALL)
        .warn_dead_ends()
        .lint("min_states", |report| {
            if report.states_explored < 10 {
                Err(format!(
                    "only {} states explored (expected >= 10)",
                    report.states_explored
                ))
            } else {
                Ok(())
            }
        });

    let report = verify(
        &Job::Running(0),
        &ctx,
        &rules,
        job_events,
        VerifyConfig::exhaustive(100),
    )
    .expect("verification must pass");

    assert!(report.is_ok());
    assert!(report.exhaustive);
    assert!(report.has_lints());
    assert_eq!(report.dead_end_states, 0);

    let missing = report.missing_phases(JobPhase::ALL);
    assert_eq!(missing, vec![JobPhase::Stalled, JobPhase::Aborted]);

    assert_eq!(report.lints.len(), 2);
    assert_eq!(report.lints[0].rule, "require_phases");
    assert!(report.lints[0].message.contains("Stalled"));
    assert!(report.lints[0].message.contains("Aborted"));
    assert_eq!(
        report.lints[1],
        LintWarning {
            rule: "min_states".to_owned(),
            message: format!(
                "only {} states explored (expected >= 10)",
                report.states_explored
            ),
        }
    );

    // Display delegates to format_pretty() and includes warning lines
    let pretty = report.format_pretty();
    assert_eq!(report.to_string(), pretty);
    assert!(pretty.starts_with("PASS (exhaustive): "));
    assert!(pretty.contains("warning [lint] require_phases: phase(s) not reached:"));
    assert!(pretty.contains("warning [lint] min_states: only "));

    // Compact is single-line with lint count
    let compact = report.format_compact();
    assert!(!compact.contains('\n'));
    assert!(compact.contains("2 lint warning(s)"));

    // JSON output on PASS with lints
    let json = report.format_json();
    assert!(json.starts_with('{') && json.ends_with('}'));
    assert!(json.contains("\"ok\":true"));
    assert!(json.contains("\"exhaustive\":true"));
    assert!(json.contains("\"transitions_explored\":"));
    assert!(json.contains("\"violation\":null"));
    assert!(json.contains("\"rule\":\"require_phases\""));

    // Parallel verify produces identical lints & dead-end count
    let par_report = verify_parallel(
        &Job::Running(0),
        &ctx,
        &rules,
        job_events,
        VerifyConfig::exhaustive(100),
    )
    .expect("parallel verification must pass");
    assert_eq!(report, par_report);
}

#[test]
fn warn_dead_ends_detects_non_terminal_self_loop_and_zero_event_states() {
    let ctx = JobCtx {
        allow_stall: true,
        ..JobCtx::default()
    };
    let rules = RuleSet::<JobMachine>::new()
        .terminal_immutable()
        .warn_dead_ends();

    let report = verify(
        &Job::Running(0),
        &ctx,
        &rules,
        job_events,
        VerifyConfig::exhaustive(100),
    )
    .expect("verification must pass");

    // Job::Stalled is non-terminal and only has self-loop Retry; Job::Done is terminal so excluded.
    assert_eq!(report.dead_end_states, 1);
    assert!(report.has_lints());
    assert_eq!(report.lints[0].rule, "warn_dead_ends");
    assert!(report.lints[0].message.contains("1 non-terminal dead-end"));

    // Zero-event non-terminal state is also counted as a dead-end.
    let zero_ev_report = verify(
        &Job::Running(0),
        &ctx,
        &rules,
        |s| match s {
            Job::Stalled => vec![],
            _ => job_events(s),
        },
        VerifyConfig::exhaustive(100),
    )
    .expect("verification must pass");
    assert_eq!(zero_ev_report.dead_end_states, 1);
}

#[test]
fn format_pretty_compact_and_json_on_invariant_postcondition_and_fuzz_failures() {
    // 1. Invariant violation via fuzz -> populates steps, fuzz_repro, and shrunk_from (when shrunk)
    let retry_ctx = JobCtx {
        allow_retry_bug: true,
        ..JobCtx::default()
    };
    let inv_rules = RuleSet::<JobMachine>::new().invariant("retry_limit", |s| {
        ensure(!matches!(s, Job::Running(3..)), "too many retries")
    });

    let fuzz_res = verify(
        &Job::Running(0),
        &retry_ctx,
        &inv_rules,
        job_events,
        VerifyConfig::fuzz(200, 32, 0xDEAD_BEEF),
    );
    let violation = fuzz_res.as_ref().expect_err("must violate retry_limit");
    assert_eq!(violation.kind, ViolationKind::Invariant);
    assert_eq!(violation.steps.len(), 3);
    assert_eq!(
        violation.steps[0],
        TraceStep {
            step: 1,
            event: JobEvent::Retry,
            prev_state: Job::Running(0),
            next_state: Job::Running(1),
            effects: vec![JobEffect::Log("retry")],
        }
    );
    assert_eq!(violation.fuzz_repro, Some((200, 32, 0xDEAD_BEEF)));

    let fail_report = VerifyReport::from_result(fuzz_res);
    assert!(!fail_report.is_ok());

    let pretty = fail_report.format_pretty();
    assert_eq!(fail_report.to_string(), pretty);
    assert!(pretty.contains("FAIL [invariant] retry_limit: too many retries"));
    assert!(pretty.contains("init: Running(0) [phase: Running]"));
    assert!(pretty.contains("1. Retry -> Running(1) [phase: Running]"));
    assert!(pretty.contains("3. Retry -> Running(3) [phase: Running]  <-- violated `retry_limit`"));
    assert!(pretty.contains("reproduce: VerifyConfig::fuzz(200, 32, 0xdeadbeef)"));

    let compact = fail_report.format_compact();
    assert!(!compact.contains('\n'));
    assert!(compact.starts_with("FAIL [invariant] retry_limit: too many retries (3 steps"));
    assert!(compact.contains("seed 0xdeadbeef"));

    let json = fail_report.format_json();
    assert!(json.contains("\"ok\":false"));
    assert!(json.contains("\"kind\":\"invariant\""));
    assert!(json.contains("\"initial_state\":\"Running(0)\""));
    assert!(json.contains("\"violating_state\":\"Running(3)\""));
    assert!(
        json.contains(
            "\"fuzz_repro\":{\"iterations\":200,\"max_steps\":32,\"seed\":\"0xdeadbeef\"}"
        )
    );
    assert!(json.contains("\"step\":1,\"event\":\"Retry\""));

    // 2. Post-condition (terminal_immutable) violation -> includes `diff: prev = ... -> next = ...`
    //    and tests JSON escaping on quotes/backslashes/newlines inside effects.
    let term_ctx = JobCtx {
        allow_terminal_bug: true,
        ..JobCtx::default()
    };
    let term_rules = RuleSet::<JobMachine>::new().terminal_immutable();
    let term_res = verify(
        &Job::Running(0),
        &term_ctx,
        &term_rules,
        job_events,
        VerifyConfig::exhaustive(100),
    );
    let term_report = VerifyReport::from_result(term_res);
    let term_pretty = term_report.format_pretty();
    assert!(term_pretty.contains("FAIL [post_condition] terminal_immutable:"));
    assert!(term_pretty.contains("diff: prev = Done -> next = Running(0)"));

    let term_json = term_report.format_json();
    assert!(term_json.contains("\"kind\":\"post_condition\""));
    assert!(term_json.contains("\\\""));
    assert!(term_json.contains("\\n"));

    // 3. Explicit `shrunk_from` formatting check
    let mut shrunk_report = VerifyReport::from_result(verify(
        &Job::Running(0),
        &retry_ctx,
        &inv_rules,
        job_events,
        VerifyConfig::exhaustive(100),
    ));
    shrunk_report.states_explored = 4;
    shrunk_report.exhaustive = true;
    shrunk_report.violation.as_mut().unwrap().shrunk_from = Some(11);
    let shrunk_pretty = shrunk_report.format_pretty();
    assert!(
        shrunk_pretty.contains("note: shrunk from 11 steps to 3 (4 states explored, exhaustive)"),
        "unexpected pretty output:\n{shrunk_pretty}"
    );
    let shrunk_json = shrunk_report.format_json();
    assert!(shrunk_json.contains("\"shrunk_from\":11"));
}
