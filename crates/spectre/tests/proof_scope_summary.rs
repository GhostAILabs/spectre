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
