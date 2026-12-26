#![cfg(feature = "verify")]

use spectre::verify::{Proof, RuleSet, VerifyConfig, VerifyReport, VerifyResultExt};
use spectre::{HasPhase, Machine};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Ledger {
    phase: &'static str,
    balance: i32,
    version: u32,
    active_tx: bool,
    log_id: u32,
}

impl HasPhase for Ledger {
    type Phase = &'static str;

    fn phase(&self) -> &'static str {
        self.phase
    }

    fn is_terminal(&self) -> bool {
        self.phase == "settled"
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ev {
    Start,
    Commit,
    Cancel,
    Noop,
}

struct LedgerMachine;

impl Machine for LedgerMachine {
    type State = Ledger;
    type Event = Ev;
    type Effect = &'static str;
    type Ctx = ();

    fn transition(s: &Ledger, e: &Ev, _: &()) -> Option<(Ledger, Vec<&'static str>)> {
        let mut next = s.clone();
        next.log_id = s.log_id.wrapping_add(1);
        match (s.phase, e) {
            ("idle", Ev::Start) if s.version < 2 => {
                next.phase = "pending";
                next.active_tx = true;
                next.version += 1;
                Some((next, vec!["started"]))
            }
            ("pending", Ev::Commit) => {
                next.phase = "settled";
                next.active_tx = false;
                next.balance += 10;
                next.version += 1;
                Some((next, vec!["committed"]))
            }
            ("pending", Ev::Cancel) if s.version < 2 => {
                next.phase = "idle";
                next.active_tx = false;
                Some((next, vec![]))
            }
            _ => None,
        }
    }
}

fn init_ledger() -> Ledger {
    Ledger {
        phase: "idle",
        balance: 0,
        version: 0,
        active_tx: false,
        log_id: 0,
    }
}

fn all_events(_: &Ledger) -> Vec<Ev> {
    vec![Ev::Start, Ev::Commit, Ev::Cancel, Ev::Noop]
}

fn make_rules_order_a() -> RuleSet<LedgerMachine> {
    RuleSet::<LedgerMachine>::new()
        .assume("single_writer", |_s, e| *e != Ev::Noop)
        .invariant("non_negative_balance", |s| s.balance >= 0)
        .invariant("no_double_spend", |s| s.balance <= 100)
        .can_always_reach("settled", |s| s.phase == "settled")
        .post("monotone_version", |prev, _, next, _| {
            next.version >= prev.version
        })
        .in_phase("idle", "no_active_tx", |s| !s.active_tx)
}

fn make_rules_order_b() -> RuleSet<LedgerMachine> {
    RuleSet::<LedgerMachine>::new()
        .in_phase("idle", "no_active_tx", |s| !s.active_tx)
        .post("monotone_version", |prev, _, next, _| {
            next.version >= prev.version
        })
        .can_always_reach("settled", |s| s.phase == "settled")
        .invariant("no_double_spend", |s| s.balance <= 100)
        .invariant("non_negative_balance", |s| s.balance >= 0)
        .assume("single_writer", |_s, e| *e != Ev::Noop)
}

#[test]
fn scope_summary_exact_format_and_deterministic_sorting() {
    let report_a = Proof::new(init_ledger(), all_events, make_rules_order_a())
        .state_key(|s| (s.phase, s.balance, s.version, s.active_tx))
        .verify(10_000)
        .assert_ok();

    let report_b = Proof::new(init_ledger(), all_events, make_rules_order_b())
        .state_key(|s| (s.phase, s.balance, s.version, s.active_tx))
        .verify(10_000)
        .assert_ok();

    let expected = "\
spectre proof-scope v1
bounds: max_states=10000 max_depth=none exhaustive=true
state_key: custom
events: dynamic
invariants: [no_double_spend, non_negative_balance]
reachability: [settled]
transitions: [monotone_version]
phase_rules: [idle:no_active_tx]
assumptions: [single_writer]";

    assert_eq!(report_a.scope_summary(), expected);
    assert_eq!(report_a.scope_summary(), report_b.scope_summary());
}

#[test]
fn scope_summary_identity_state_key_max_depth_and_parallel_parity() {
    let rules = RuleSet::<LedgerMachine>::new()
        .invariant("non_negative_balance", |s| s.balance >= 0)
        .pre("valid_version", |s, _| s.version <= 100)
        .on_enter("pending", "entered_pending", |_, _, s, _| s.active_tx)
        .on_exit("pending", "exited_pending", |_, _, s, _| !s.active_tx)
        .on_transition("idle", "pending", "start_step", |_, _, _, fx| {
            fx == ["started"]
        })
        .forbid_transition("settled", "idle")
        .no_effects_in("settled");

    let proof = Proof::new(init_ledger(), all_events, rules);
    let cfg = VerifyConfig::exhaustive(50).with_max_depth(3);
    let seq = proof.verify(cfg).unwrap();
    let par = proof.verify_parallel(cfg).unwrap();

    assert_eq!(seq.scope_summary(), par.scope_summary());
    let expected = format!(
        "\
spectre proof-scope v1
bounds: max_states=50 max_depth=3 exhaustive={}
state_key: identity
events: dynamic
invariants: [non_negative_balance]
reachability: []
transitions: [valid_version]
phase_rules: [enter(pending):entered_pending, exit(pending):exited_pending, idle->pending:start_step, settled->idle:forbid_transition, settled:no_effects_in]
assumptions: []",
        seq.exhaustive
    );
    assert_eq!(seq.scope_summary(), expected);
}

#[test]
fn scope_summary_fuzz_only_and_failed_report() {
    let proof = Proof::new(init_ledger(), all_events, make_rules_order_a());
    let fuzz_report = proof.verify(VerifyConfig::fuzz(10, 4, 42)).unwrap();
    assert!(
        fuzz_report
            .scope_summary()
            .contains("bounds: max_states=0 max_steps=4 exhaustive=false")
    );
    assert!(!fuzz_report.scope_summary().contains("max_depth="));

    let broken = Proof::new(
        init_ledger(),
        all_events,
        RuleSet::<LedgerMachine>::new()
            .assume("single_writer", |_s, e| *e != Ev::Noop)
            .invariant("never_settled", |s| s.phase != "settled"),
    )
    .state_key(|s| (s.phase, s.balance, s.version, s.active_tx));

    let failed = VerifyReport::from_result(broken.verify(100));
    assert!(!failed.is_ok());
    assert_eq!(
        failed.scope_summary(),
        "\
spectre proof-scope v1
bounds: max_states=100 max_depth=none exhaustive=false
state_key: custom
events: dynamic
invariants: [never_settled]
reachability: []
transitions: []
phase_rules: []
assumptions: [single_writer]"
    );
}

#[test]
fn scope_summary_finite_events_and_zero_states_state_key() {
    let finite_proof = Proof::with_finite_events(
        init_ledger(),
        [Ev::Start, Ev::Commit, Ev::Cancel, Ev::Noop],
        make_rules_order_a(),
    )
    .state_key(|s| (s.phase, s.balance, s.version, s.active_tx));

    let report = finite_proof.verify(10_000).assert_ok();
    assert_eq!(
        report.scope_summary(),
        "\
spectre proof-scope v1
bounds: max_states=10000 max_depth=none exhaustive=true
state_key: custom
events: [Cancel, Commit, Noop, Start]
invariants: [no_double_spend, non_negative_balance]
reachability: [settled]
transitions: [monotone_version]
phase_rules: [idle:no_active_tx]
assumptions: [single_writer]"
    );

    // With max_states == 0 (no fuzz), state_key must NEVER report custom.
    let zero_report = finite_proof.verify(0usize).unwrap();
    assert!(!zero_report.used_state_key);
    assert!(
        zero_report
            .scope_summary()
            .contains("bounds: max_states=0 max_depth=none exhaustive=false\nstate_key: identity")
    );
}

#[test]
fn scope_summary_edge_cases_fuzz_depth_state_key_reachability_and_escaping() {
    // 1. Keyed fuzz-only with max_depth set must report max_steps (not ignored max_depth) and state_key=identity.
    let keyed_fuzz = Proof::new(init_ledger(), all_events, make_rules_order_a())
        .state_key(|s| (s.phase, s.balance, s.version, s.active_tx))
        .verify(VerifyConfig::fuzz(5, 4, 7).with_max_depth(1))
        .unwrap();
    assert!(!keyed_fuzz.used_state_key);
    assert!(
        keyed_fuzz
            .scope_summary()
            .contains("bounds: max_states=0 max_steps=4 exhaustive=false\nstate_key: identity")
    );
    assert!(!keyed_fuzz.scope_summary().contains("max_depth="));

    // 2. Reachability failure ran exhaustive BFS, so scope_summary reports exhaustive=true.
    let unreachable = Proof::new(
        init_ledger(),
        all_events,
        RuleSet::<LedgerMachine>::new().can_always_reach("impossible", |s| s.balance > 999),
    );
    let reach_fail = VerifyReport::from_result(unreachable.verify(10_000));
    assert!(!reach_fail.is_ok());
    assert!(!reach_fail.exhaustive);
    assert!(
        reach_fail
            .scope_summary()
            .contains("bounds: max_states=10000 max_depth=none exhaustive=true")
    );

    // 3. Rule names containing commas, quotes, backslashes, brackets, whitespace, or newlines are quoted/escaped.
    let tricky_a = Proof::new(
        init_ledger(),
        all_events,
        RuleSet::<LedgerMachine>::new()
            .invariant("a, b", |_| true)
            .invariant(" padded ", |_| true)
            .invariant("x[0]\\\"y", |_| true)
            .invariant("line1\nline2", |_| true),
    )
    .verify(10_000)
    .assert_ok();
    let tricky_b = Proof::new(
        init_ledger(),
        all_events,
        RuleSet::<LedgerMachine>::new()
            .invariant("a", |_| true)
            .invariant("b", |_| true),
    )
    .verify(10_000)
    .assert_ok();
    assert_ne!(tricky_a.scope_summary(), tricky_b.scope_summary());
    assert!(
        tricky_a
            .scope_summary()
            .contains(r#"invariants: [" padded ", "a, b", "line1\nline2", "x[0]\\\"y"]"#)
    );

    // 4. Rust Debug \u{...} escapes in string/char event & phase labels unescape cleanly.
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    struct UnicodeState(&'static str);
    impl HasPhase for UnicodeState {
        type Phase = &'static str;
        fn phase(&self) -> &'static str {
            self.0
        }
        fn is_terminal(&self) -> bool {
            true
        }
    }
    struct UnicodeMachine;
    impl Machine for UnicodeMachine {
        type State = UnicodeState;
        type Event = &'static str;
        type Effect = &'static str;
        type Ctx = ();
        fn transition(
            _: &UnicodeState,
            _: &&'static str,
            _: &(),
        ) -> Option<(UnicodeState, Vec<&'static str>)> {
            None
        }
    }
    let uni_report = Proof::with_finite_events(
        UnicodeState("café"),
        ["café", "\u{1b}", "\u{2028}"],
        RuleSet::<UnicodeMachine>::new()
            .in_phase("café", "check", |_| true)
            .forbid_effect_in("café", "check", |_| false),
    )
    .verify(10)
    .assert_ok();
    let uni_summary = uni_report.scope_summary();
    assert!(
        uni_summary.contains(r#"events: ["\u{1b}", café, "\u{2028}"]"#),
        "unexpected unicode events summary:\n{uni_summary}"
    );
    assert!(
        uni_summary.contains("phase_rules: [café:check, forbid_effect(café):check]"),
        "unexpected phase_rules summary:\n{uni_summary}"
    );
}

#[test]
fn scope_summary_empty_seeds_violation_state_key_and_defensive_bounds() {
    let rules = RuleSet::<LedgerMachine>::new()
        .assume("single_writer", |_s, e| *e != Ev::Noop)
        .invariant("non_negative_balance", |s| s.balance >= 0);

    // Empty seeds must still preserve configured scope metadata (max_states, rules, identity key).
    let empty_report = Proof::new(init_ledger(), all_events, rules)
        .verify_from_seeds(&[], VerifyConfig::exhaustive(42))
        .unwrap();
    let empty_summary = empty_report.scope_summary();
    assert!(
        empty_summary
            .contains("bounds: max_states=42 max_depth=none exhaustive=false\nstate_key: identity"),
        "empty-seed scope summary lost bounds:\n{empty_summary}"
    );
    assert!(empty_summary.contains("invariants: [non_negative_balance]"));
    assert!(empty_summary.contains("assumptions: [single_writer]"));

    // Violation::used_state_key and VerifyReport::from_result must faithfully reflect keyed vs unkeyed runs.
    let failing_rules =
        RuleSet::<LedgerMachine>::new().invariant("never_settled", |s| s.phase != "settled");
    let keyed_err = Proof::new(init_ledger(), all_events, failing_rules)
        .state_key(|s| (s.phase, s.balance, s.version, s.active_tx))
        .verify(100)
        .unwrap_err();
    assert!(keyed_err.used_state_key());
    let failed_keyed = VerifyReport::from_result(Err(keyed_err));
    assert!(failed_keyed.used_state_key);

    let unkeyed_err = Proof::new(
        init_ledger(),
        all_events,
        RuleSet::<LedgerMachine>::new().invariant("never_settled", |s| s.phase != "settled"),
    )
    .verify(100)
    .unwrap_err();
    assert!(!unkeyed_err.used_state_key());
    let failed_unkeyed = VerifyReport::from_result(Err(unkeyed_err));
    assert!(!failed_unkeyed.used_state_key);

    // Defensive render guard: max_states == 0 must render identity even if used_state_key is set manually.
    let mut manual_zero = VerifyReport::<LedgerMachine>::default();
    manual_zero.used_state_key = true;
    assert!(manual_zero.scope_summary().contains("state_key: identity"));

    // scope_summary honors report.used_state_key || report.scope.used_state_key when max_states > 0.
    let mut manual_keyed = Proof::new(init_ledger(), all_events, RuleSet::<LedgerMachine>::new())
        .verify(10)
        .unwrap();
    assert!(!manual_keyed.used_state_key);
    manual_keyed.used_state_key = true;
    assert!(manual_keyed.scope_summary().contains("state_key: custom"));
}

#[test]
fn scope_summary_set_binding_scope() {
    let rules =
        RuleSet::<LedgerMachine>::new().invariant("non_negative_balance", |s| s.balance >= 0);

    let mut report = VerifyReport::<LedgerMachine>::default();
    report.used_state_key = true;
    report.set_binding_scope(
        &rules,
        10,
        Some(3),
        None,
        Some(vec!["B".to_string(), "A".to_string()]),
    );
    let summary = report.scope_summary();
    assert!(summary.contains("bounds: max_states=10 max_depth=3 exhaustive=false"));
    assert!(summary.contains("state_key: custom"));
    assert!(summary.contains("events: [A, B]"));
    assert!(summary.contains("invariants: [non_negative_balance]"));

    // max_states == 0 must force identity state_key even when report.used_state_key is true.
    report.set_binding_scope(&rules, 0, None, None, None);
    let zero_summary = report.scope_summary();
    assert!(zero_summary.contains("state_key: identity"));
    assert!(zero_summary.contains("events: dynamic"));

    // used_state_key == false with max_states > 0 must also report identity.
    report.used_state_key = false;
    report.set_binding_scope(&rules, 10, None, None, None);
    assert!(report.scope_summary().contains("state_key: identity"));
}

#[test]
fn scope_summary_debug_label_unescaping() {
    use core::fmt;

    #[derive(Clone, PartialEq, Eq)]
    struct RawDebugEvent(&'static str);

    impl fmt::Debug for RawDebugEvent {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    struct LabelState;

    impl HasPhase for LabelState {
        type Phase = &'static str;
        fn phase(&self) -> &'static str {
            "ok"
        }
        fn is_terminal(&self) -> bool {
            true
        }
    }

    struct LabelMachine;
    impl Machine for LabelMachine {
        type State = LabelState;
        type Event = RawDebugEvent;
        type Effect = ();
        type Ctx = ();
        fn transition(_: &LabelState, _: &RawDebugEvent, _: &()) -> Option<(LabelState, Vec<()>)> {
            None
        }
    }

    // Standard Rust string escapes (\n, \r, \t, \\, \", \', \0) unescape cleanly to their real chars,
    // while malformed \u{...} (>6 hex digits or non-hex) fall back to the raw Debug string.
    let report = Proof::with_finite_events(
        LabelState,
        [
            RawDebugEvent(r#""a\nb""#),
            RawDebugEvent(r#""a\rb""#),
            RawDebugEvent(r#""a\tb""#),
            RawDebugEvent(r#""a\\b""#),
            RawDebugEvent(r#""a\"b""#),
            RawDebugEvent(r#""a\'b""#),
            RawDebugEvent(r#""a\0b""#),
            RawDebugEvent(r#""\u{0000041}""#),
            RawDebugEvent(r#""\u{zzzz}""#),
        ],
        RuleSet::<LabelMachine>::new(),
    )
    .verify(10)
    .assert_ok();

    let summary = report.scope_summary();
    let events_line = summary
        .lines()
        .find(|line| line.starts_with("events: "))
        .expect("events line missing");

    // Unescaped single-quote label has no special chars so it renders unquoted as `a'b`.
    assert!(
        events_line.contains("a'b"),
        "expected unescaped a'b in {events_line}"
    );
    // Unescaped \n, \r, \t, \\, \", \0 render as single-escaped tokens (NOT double-escaped with outer quotes).
    assert!(
        events_line.contains(r#""a\nb""#),
        "expected a\\nb in {events_line}"
    );
    assert!(
        events_line.contains(r#""a\rb""#),
        "expected a\\rb in {events_line}"
    );
    assert!(
        events_line.contains(r#""a\tb""#),
        "expected a\\tb in {events_line}"
    );
    assert!(
        events_line.contains(r#""a\\b""#),
        "expected a\\\\b in {events_line}"
    );
    assert!(
        events_line.contains(r#""a\"b""#),
        "expected a\\\"b in {events_line}"
    );
    assert!(
        events_line.contains(r#""a\0b""#),
        "expected a\\0b in {events_line}"
    );
    // Malformed \u{0000041} (7 hex digits) must NOT unescape to "A"; it falls back to the raw quoted Debug string.
    assert!(
        !events_line.contains(", A,") && !events_line.contains("[A,"),
        "7-digit \\u escape must not unescape to A: {events_line}"
    );
    assert!(
        events_line.contains(r#"\"\\u{0000041}\""#),
        "expected raw fallback for 7-digit \\u escape in {events_line}"
    );
    assert!(
        events_line.contains(r#"\"\\u{zzzz}\""#),
        "expected raw fallback for non-hex \\u escape in {events_line}"
    );
}
