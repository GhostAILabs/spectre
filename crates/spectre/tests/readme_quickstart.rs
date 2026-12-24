#![cfg(all(feature = "verify", feature = "derive"))]

//! Compile- and run-tests the exact Rust quickstart snippet in the repository `README.md`
//! so documentation can never silently drift from the current API.

use spectre::verify::{RuleSet, Verifier, VerifyReport, VerifyResultExt};
use spectre::{Machine, Phase};

#[derive(Clone, Debug)]
enum Event {
    Retry,
    Finish,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Phase)]
enum Job {
    Running(u8),
    #[terminal]
    Done,
}

impl Machine for Job {
    type State = Job;
    type Event = Event;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &Job, e: &Event, _ctx: &()) -> Option<(Job, Vec<()>)> {
        match (*s, e) {
            (Job::Running(attempts), Event::Retry) if attempts < 2 => {
                Some((Job::Running(attempts + 1), vec![]))
            }
            (_, Event::Finish) => Some((Job::Done, vec![])),
            _ => None,
        }
    }
}

#[test]
fn readme_quickstart_compiles_and_passes() {
    let rules = RuleSet::<Job>::new()
        .invariant("retry_limit", |s| {
            if matches!(s, Job::Running(3..)) {
                Err("too many retries")
            } else {
                Ok(())
            }
        })
        .terminal_immutable();

    let verifier = Verifier::new(
        Job::Running(0),
        |_| vec![Event::Retry, Event::Finish],
        rules,
    );
    let report = verifier.verify(100).assert_ok();
    assert!(report.exhaustive);
    assert!(!report.used_state_key);
    assert_eq!(report.phases_covered, 2);

    // Ensure README.md stays synced with the zero-boilerplate API (no Machine::Phase boilerplate).
    let readme = include_str!("../../../README.md").replace("\r\n", "\n");
    assert!(
        !readme.contains("type Phase = JobPhase;"),
        "README.md still contains stale `type Phase = JobPhase;` boilerplate"
    );
    assert!(
        readme.contains(
            "let verifier = Verifier::new(Job::Running(0), |_| vec![Event::Retry, Event::Finish], rules);"
        ),
        "README.md quickstart drifted from Verifier::new(init, events, rules)"
    );
    assert!(
        readme.contains("verifier.verify(100).assert_ok();"),
        "README.md quickstart drifted from verifier.verify(100).assert_ok()"
    );
}

#[test]
fn readme_quickstart_buggy_guard_matches_documented_counterexample() {
    struct BuggyJob;

    impl Machine for BuggyJob {
        type State = Job;
        type Event = Event;
        type Effect = ();
        type Ctx = ();

        fn transition(s: &Job, e: &Event, _ctx: &()) -> Option<(Job, Vec<()>)> {
            match (*s, e) {
                (Job::Running(attempts), Event::Retry) if attempts <= 2 => {
                    Some((Job::Running(attempts + 1), vec![]))
                }
                (_, Event::Finish) => Some((Job::Done, vec![])),
                _ => None,
            }
        }
    }

    let rules = RuleSet::<BuggyJob>::new()
        .invariant("retry_limit", |s| {
            if matches!(s, Job::Running(3..)) {
                Err("too many retries")
            } else {
                Ok(())
            }
        })
        .terminal_immutable();

    let report = VerifyReport::from_result(
        Verifier::new(
            Job::Running(0),
            |_| vec![Event::Retry, Event::Finish],
            rules,
        )
        .verify(100),
    );
    assert!(!report.is_ok());
    let pretty = report.format_pretty();
    assert!(pretty.contains("FAIL [invariant] retry_limit: too many retries"));
    assert!(pretty.contains("3. Retry -> Running(3) [phase: Running]  <-- violated `retry_limit`"));
}
