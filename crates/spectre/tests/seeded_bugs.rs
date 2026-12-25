#![cfg(feature = "verify")]

//! Cross-language seeded-bug test suite (Rust).
//!
//! Loads `conformance/seeded_bugs.json` and verifies that every known-broken
//! machine fails with the exact expected `ViolationKind`, rule name, minimum
//! counterexample trace length, and panicking `assert_ok()`.
//!
//! Also verifies `network_duplicate_delivery_bug` on `System` + `util::network::flaky()`.
//! Mirrors `bindings/python/tests/test_seeded_bugs.py` and
//! `bindings/typescript/tests/seeded_bugs.test.ts`.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

use spectre::system::{System, SystemContext};
use spectre::util::network as net_presets;
use spectre::verify::{Proof, RuleSet, VerifyReport, VerifyResultExt, Violation, ViolationKind};
use spectre::{HasPhase, Machine};

// ---------------------------------------------------------------------------
// Minimal zero-dependency JSON parser for `conformance/seeded_bugs.json`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum JsonValue {
    Int(i64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn as_object(&self) -> &BTreeMap<String, JsonValue> {
        match self {
            Self::Object(map) => map,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn as_array(&self) -> &[JsonValue] {
        match self {
            Self::Array(items) => items,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }

    fn as_usize(&self) -> usize {
        match self {
            Self::Int(n) => usize::try_from(*n).expect("negative integer for usize"),
            other => panic!("expected JSON int, got {other:?}"),
        }
    }

    fn field(&self, key: &str) -> &JsonValue {
        self.as_object()
            .get(key)
            .unwrap_or_else(|| panic!("missing JSON field `{key}`"))
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(input: &'a str) -> JsonValue {
        let mut parser = Self {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let value = parser.parse_value();
        parser.skip_ws();
        assert_eq!(parser.pos, parser.bytes.len(), "trailing bytes in JSON");
        value
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> u8 {
        self.bytes[self.pos]
    }

    fn expect(&mut self, byte: u8) {
        self.skip_ws();
        assert_eq!(self.peek(), byte, "unexpected byte at pos {}", self.pos);
        self.pos += 1;
    }

    fn parse_value(&mut self) -> JsonValue {
        self.skip_ws();
        match self.peek() {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => JsonValue::Str(self.parse_string()),
            b'-' | b'0'..=b'9' => self.parse_int(),
            other => panic!(
                "unexpected JSON byte `{}` at pos {}",
                other as char, self.pos
            ),
        }
    }

    fn parse_object(&mut self) -> JsonValue {
        self.expect(b'{');
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == b'}' {
            self.pos += 1;
            return JsonValue::Object(map);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string();
            self.expect(b':');
            let val = self.parse_value();
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    break;
                }
                other => panic!("expected ',' or '}}', got `{}`", other as char),
            }
        }
        JsonValue::Object(map)
    }

    fn parse_array(&mut self) -> JsonValue {
        self.expect(b'[');
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == b']' {
            self.pos += 1;
            return JsonValue::Array(items);
        }
        loop {
            items.push(self.parse_value());
            self.skip_ws();
            match self.peek() {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    break;
                }
                other => panic!("expected ',' or ']', got `{}`", other as char),
            }
        }
        JsonValue::Array(items)
    }

    fn parse_string(&mut self) -> String {
        self.expect(b'"');
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return out,
                b'\\' => {
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        other => panic!("unsupported JSON escape `\\{}`", other as char),
                    }
                }
                _ => out.push(b as char),
            }
        }
        panic!("unterminated JSON string");
    }

    fn parse_int(&mut self) -> JsonValue {
        let start = self.pos;
        if self.peek() == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).expect("valid utf8");
        JsonValue::Int(s.parse::<i64>().expect("valid i64"))
    }
}

struct SeededBugSpec {
    id: String,
    expected_kind: ViolationKind,
    expected_rule: String,
    min_trace_len: usize,
}

fn parse_violation_kind(kind: &str) -> ViolationKind {
    match kind {
        "invariant" => ViolationKind::Invariant,
        "pre" => ViolationKind::PreCondition,
        "post" => ViolationKind::PostCondition,
        "reachability" => ViolationKind::Reachability,
        other => panic!("unknown violation_kind in seeded_bugs.json: `{other}`"),
    }
}

fn load_catalog() -> Vec<SeededBugSpec> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/seeded_bugs.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let root = JsonParser::parse(&raw);
    let mut seen = BTreeSet::new();
    root.field("bugs")
        .as_array()
        .iter()
        .map(|entry| {
            let id = entry.field("id").as_str().to_owned();
            assert!(
                seen.insert(id.clone()),
                "duplicate seeded bug id `{id}` in conformance/seeded_bugs.json"
            );
            let expected = entry.field("expected");
            SeededBugSpec {
                id,
                expected_kind: parse_violation_kind(expected.field("violation_kind").as_str()),
                expected_rule: expected.field("rule").as_str().to_owned(),
                min_trace_len: expected.field("min_trace_len").as_usize(),
            }
        })
        .collect()
}

struct ObservedFailure {
    kind: ViolationKind,
    rule: String,
    trace_len: usize,
    assert_ok_panicked: bool,
}

fn expect_failure<M>(result: Result<VerifyReport<M>, Box<Violation<M>>>) -> ObservedFailure
where
    M: Machine,
    M::State: core::fmt::Debug,
    M::Event: core::fmt::Debug,
    M::Effect: core::fmt::Debug,
    <M::State as HasPhase>::Phase: core::fmt::Debug,
{
    let violation = result
        .as_ref()
        .expect_err("seeded bug must fail verification");
    let kind = violation.kind;
    let rule = violation.rule.clone();
    let trace_len = violation.trace.len();

    let assert_ok_panicked = catch_unwind(AssertUnwindSafe(move || {
        result.assert_ok();
    }))
    .is_err();

    ObservedFailure {
        kind,
        rule,
        trace_len,
        assert_ok_panicked,
    }
}

// ---------------------------------------------------------------------------
// 1. invariant_breach_direct
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct WalletState {
    balance: i32,
}

impl HasPhase for WalletState {
    type Phase = &'static str;
    fn phase(&self) -> &'static str {
        "open"
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WalletEvent {
    Withdraw6,
    Overdraw,
}

struct WalletMachine;
impl Machine for WalletMachine {
    type State = WalletState;
    type Event = WalletEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &WalletState, e: &WalletEvent, _: &()) -> Option<(WalletState, Vec<()>)> {
        match e {
            WalletEvent::Withdraw6 if s.balance >= 6 => Some((
                WalletState {
                    balance: s.balance - 6,
                },
                vec![],
            )),
            WalletEvent::Overdraw => Some((
                WalletState {
                    balance: s.balance - 15,
                },
                vec![],
            )),
            _ => None,
        }
    }
}

fn run_invariant_breach_direct() -> ObservedFailure {
    let rules =
        RuleSet::<WalletMachine>::new().invariant("non_negative_balance", |s| s.balance >= 0);
    let proof = Proof::new(
        WalletState { balance: 10 },
        |_| vec![WalletEvent::Withdraw6, WalletEvent::Overdraw],
        rules,
    );
    expect_failure(proof.verify(100))
}

// ---------------------------------------------------------------------------
// 2. invariant_breach_deep
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PipelineState {
    stage: u8,
    credits: i32,
}

impl HasPhase for PipelineState {
    type Phase = u8;
    fn phase(&self) -> u8 {
        self.stage
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PipelineEvent {
    Step1,
    Step2,
    Step3,
    FinalizeBug,
}

struct PipelineMachine;
impl Machine for PipelineMachine {
    type State = PipelineState;
    type Event = PipelineEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(
        s: &PipelineState,
        e: &PipelineEvent,
        _: &(),
    ) -> Option<(PipelineState, Vec<()>)> {
        match (s.stage, e) {
            (0, PipelineEvent::Step1) => Some((
                PipelineState {
                    stage: 1,
                    credits: s.credits - 1,
                },
                vec![],
            )),
            (1, PipelineEvent::Step2) => Some((
                PipelineState {
                    stage: 2,
                    credits: s.credits - 1,
                },
                vec![],
            )),
            (2, PipelineEvent::Step3) => Some((
                PipelineState {
                    stage: 3,
                    credits: s.credits - 1,
                },
                vec![],
            )),
            (3, PipelineEvent::FinalizeBug) => Some((
                PipelineState {
                    stage: 4,
                    credits: s.credits - 1,
                },
                vec![],
            )),
            _ => None,
        }
    }
}

fn run_invariant_breach_deep() -> ObservedFailure {
    let rules =
        RuleSet::<PipelineMachine>::new().invariant("credits_non_negative", |s| s.credits >= 0);
    let proof = Proof::new(
        PipelineState {
            stage: 0,
            credits: 3,
        },
        |s| match s.stage {
            0 => vec![PipelineEvent::Step1],
            1 => vec![PipelineEvent::Step2],
            2 => vec![PipelineEvent::Step3],
            3 => vec![PipelineEvent::FinalizeBug],
            _ => vec![],
        },
        rules,
    );
    expect_failure(proof.verify(100))
}

// ---------------------------------------------------------------------------
// 3. unreachable_target
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ArchivePhase {
    Init,
    Processing,
    Archived,
}

impl HasPhase for ArchivePhase {
    type Phase = Self;
    fn phase(&self) -> Self {
        *self
    }
    fn is_terminal(&self) -> bool {
        *self == Self::Archived
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArchiveEvent {
    Start,
    Reset,
}

struct ArchiveMachine;
impl Machine for ArchiveMachine {
    type State = ArchivePhase;
    type Event = ArchiveEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &ArchivePhase, e: &ArchiveEvent, _: &()) -> Option<(ArchivePhase, Vec<()>)> {
        match (s, e) {
            (ArchivePhase::Init, ArchiveEvent::Start) => Some((ArchivePhase::Processing, vec![])),
            (ArchivePhase::Processing, ArchiveEvent::Reset) => Some((ArchivePhase::Init, vec![])),
            _ => None,
        }
    }
}

fn run_unreachable_target() -> ObservedFailure {
    let rules = RuleSet::<ArchiveMachine>::new()
        .can_always_reach("target_archived", |s| *s == ArchivePhase::Archived);
    let proof = Proof::new(
        ArchivePhase::Init,
        |s| match s {
            ArchivePhase::Init => vec![ArchiveEvent::Start],
            ArchivePhase::Processing => vec![ArchiveEvent::Reset],
            ArchivePhase::Archived => vec![],
        },
        rules,
    );
    expect_failure(proof.verify(100))
}

// ---------------------------------------------------------------------------
// 4. deadlock_stuck_phase
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum JobPhase {
    Queued,
    Running,
    Stuck,
    Done,
}

impl HasPhase for JobPhase {
    type Phase = Self;
    fn phase(&self) -> Self {
        *self
    }
    fn is_terminal(&self) -> bool {
        *self == Self::Done
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JobEvent {
    Start,
    Complete,
    Timeout,
}

struct JobMachine;
impl Machine for JobMachine {
    type State = JobPhase;
    type Event = JobEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &JobPhase, e: &JobEvent, _: &()) -> Option<(JobPhase, Vec<()>)> {
        match (s, e) {
            (JobPhase::Queued, JobEvent::Start) => Some((JobPhase::Running, vec![])),
            (JobPhase::Running, JobEvent::Complete) => Some((JobPhase::Done, vec![])),
            (JobPhase::Running, JobEvent::Timeout) => Some((JobPhase::Stuck, vec![])),
            _ => None,
        }
    }
}

fn run_deadlock_stuck_phase() -> ObservedFailure {
    let rules = RuleSet::<JobMachine>::new().can_always_reach_terminal();
    let proof = Proof::new(
        JobPhase::Queued,
        |s| match s {
            JobPhase::Queued => vec![JobEvent::Start],
            JobPhase::Running => vec![JobEvent::Complete, JobEvent::Timeout],
            JobPhase::Stuck | JobPhase::Done => vec![],
        },
        rules,
    );
    expect_failure(proof.verify(100))
}

// ---------------------------------------------------------------------------
// 5. transition_rule_breach
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct VersionState {
    version: i32,
}

impl HasPhase for VersionState {
    type Phase = &'static str;
    fn phase(&self) -> &'static str {
        "active"
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VersionEvent {
    Bump,
    RollbackBug,
}

struct VersionMachine;
impl Machine for VersionMachine {
    type State = VersionState;
    type Event = VersionEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &VersionState, e: &VersionEvent, _: &()) -> Option<(VersionState, Vec<()>)> {
        match e {
            VersionEvent::Bump if s.version < 3 => Some((
                VersionState {
                    version: s.version + 1,
                },
                vec![],
            )),
            VersionEvent::RollbackBug if s.version >= 2 => Some((
                VersionState {
                    version: s.version - 1,
                },
                vec![],
            )),
            _ => None,
        }
    }
}

fn run_transition_rule_breach() -> ObservedFailure {
    let rules = RuleSet::<VersionMachine>::new()
        .post("version_monotonic", |prev, _ev, next, _fx| {
            next.version >= prev.version
        });
    let proof = Proof::new(
        VersionState { version: 1 },
        |s| {
            let mut evs = Vec::new();
            if s.version < 3 {
                evs.push(VersionEvent::Bump);
            }
            if s.version >= 2 {
                evs.push(VersionEvent::RollbackBug);
            }
            evs
        },
        rules,
    );
    expect_failure(proof.verify(100))
}

// ---------------------------------------------------------------------------
// 6. pre_condition_breach
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct SessionState {
    authed: bool,
}

impl HasPhase for SessionState {
    type Phase = &'static str;
    fn phase(&self) -> &'static str {
        if self.authed { "member" } else { "guest" }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionEvent {
    Login,
    DeleteAccount,
}

struct SessionMachine;
impl Machine for SessionMachine {
    type State = SessionState;
    type Event = SessionEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &SessionState, e: &SessionEvent, _: &()) -> Option<(SessionState, Vec<()>)> {
        match e {
            SessionEvent::Login if !s.authed => Some((SessionState { authed: true }, vec![])),
            SessionEvent::DeleteAccount => Some((SessionState { authed: false }, vec![])),
            _ => None,
        }
    }
}

fn run_pre_condition_breach() -> ObservedFailure {
    let rules = RuleSet::<SessionMachine>::new().pre("delete_requires_auth", |s, ev| {
        *ev != SessionEvent::DeleteAccount || s.authed
    });
    let proof = Proof::new(
        SessionState { authed: false },
        |s| {
            if s.authed {
                vec![SessionEvent::DeleteAccount]
            } else {
                vec![SessionEvent::Login, SessionEvent::DeleteAccount]
            }
        },
        rules,
    );
    expect_failure(proof.verify(100))
}

// ---------------------------------------------------------------------------
// 7. phase_rule_breach
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum OrderPhase {
    Draft,
    Paid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct OrderState {
    phase: OrderPhase,
    amount: i32,
}

impl HasPhase for OrderState {
    type Phase = OrderPhase;
    fn phase(&self) -> OrderPhase {
        self.phase
    }
    fn is_terminal(&self) -> bool {
        self.phase == OrderPhase::Paid
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OrderEvent {
    SetAmount,
    PayZeroBug,
}

struct OrderMachine;
impl Machine for OrderMachine {
    type State = OrderState;
    type Event = OrderEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &OrderState, e: &OrderEvent, _: &()) -> Option<(OrderState, Vec<()>)> {
        match (s.phase, e) {
            (OrderPhase::Draft, OrderEvent::SetAmount) => Some((
                OrderState {
                    phase: OrderPhase::Draft,
                    amount: 100,
                },
                vec![],
            )),
            (OrderPhase::Draft, OrderEvent::PayZeroBug) => Some((
                OrderState {
                    phase: OrderPhase::Paid,
                    amount: s.amount,
                },
                vec![],
            )),
            _ => None,
        }
    }
}

fn run_phase_rule_breach() -> ObservedFailure {
    let rules = RuleSet::<OrderMachine>::new().in_phase(
        OrderPhase::Paid,
        "paid_requires_positive_amount",
        |s| s.amount > 0,
    );
    let proof = Proof::new(
        OrderState {
            phase: OrderPhase::Draft,
            amount: 0,
        },
        |s| match s.phase {
            OrderPhase::Draft => vec![OrderEvent::SetAmount, OrderEvent::PayZeroBug],
            OrderPhase::Paid => vec![],
        },
        rules,
    );
    expect_failure(proof.verify(100))
}

// ---------------------------------------------------------------------------
// 8. bounded_starvation_failure
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum WorkerPhase {
    Idle,
    Retrying,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct WorkerState {
    phase: WorkerPhase,
    toggle: bool,
}

impl HasPhase for WorkerState {
    type Phase = WorkerPhase;
    fn phase(&self) -> WorkerPhase {
        self.phase
    }
    fn is_terminal(&self) -> bool {
        self.phase == WorkerPhase::Done
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WorkerEvent {
    Succeed,
    EnterRetryLoop,
    Spin,
}

struct WorkerMachine;
impl Machine for WorkerMachine {
    type State = WorkerState;
    type Event = WorkerEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &WorkerState, e: &WorkerEvent, _: &()) -> Option<(WorkerState, Vec<()>)> {
        match (s.phase, e) {
            (WorkerPhase::Idle, WorkerEvent::Succeed) => Some((
                WorkerState {
                    phase: WorkerPhase::Done,
                    toggle: s.toggle,
                },
                vec![],
            )),
            (WorkerPhase::Idle, WorkerEvent::EnterRetryLoop) => Some((
                WorkerState {
                    phase: WorkerPhase::Retrying,
                    toggle: false,
                },
                vec![],
            )),
            (WorkerPhase::Retrying, WorkerEvent::Spin) => Some((
                WorkerState {
                    phase: WorkerPhase::Retrying,
                    toggle: !s.toggle,
                },
                vec![],
            )),
            _ => None,
        }
    }
}

fn run_bounded_starvation_failure() -> ObservedFailure {
    let rules = RuleSet::<WorkerMachine>::new()
        .can_always_reach("progress_done", |s| s.phase == WorkerPhase::Done);
    let proof = Proof::new(
        WorkerState {
            phase: WorkerPhase::Idle,
            toggle: false,
        },
        |s| match s.phase {
            WorkerPhase::Idle => vec![WorkerEvent::Succeed, WorkerEvent::EnterRetryLoop],
            WorkerPhase::Retrying => vec![WorkerEvent::Spin],
            WorkerPhase::Done => vec![],
        },
        rules,
    );
    expect_failure(proof.verify(100))
}

// ---------------------------------------------------------------------------
// 9. custom_state_key_bug_still_caught
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct CacheState {
    count: u8,
    aux_tick: u8,
    corrupted: bool,
}

impl HasPhase for CacheState {
    type Phase = &'static str;
    fn phase(&self) -> &'static str {
        if self.corrupted {
            "corrupted"
        } else {
            "active"
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CacheEvent {
    Tick,
    Corrupt,
}

struct CacheMachine;
impl Machine for CacheMachine {
    type State = CacheState;
    type Event = CacheEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &CacheState, e: &CacheEvent, _: &()) -> Option<(CacheState, Vec<()>)> {
        match e {
            CacheEvent::Tick if s.count < 2 => Some((
                CacheState {
                    count: s.count + 1,
                    aux_tick: s.aux_tick.saturating_add(1),
                    corrupted: s.corrupted,
                },
                vec![],
            )),
            CacheEvent::Corrupt if s.count == 2 && !s.corrupted => Some((
                CacheState {
                    count: s.count,
                    aux_tick: s.aux_tick.saturating_add(1),
                    corrupted: true,
                },
                vec![],
            )),
            _ => None,
        }
    }
}

fn run_custom_state_key_bug_still_caught() -> ObservedFailure {
    let rules = RuleSet::<CacheMachine>::new().invariant("not_corrupted", |s| !s.corrupted);
    let proof = Proof::new(
        CacheState {
            count: 0,
            aux_tick: 0,
            corrupted: false,
        },
        |s| {
            let mut evs = Vec::new();
            if s.count < 2 {
                evs.push(CacheEvent::Tick);
            }
            if s.count == 2 && !s.corrupted {
                evs.push(CacheEvent::Corrupt);
            }
            evs
        },
        rules,
    )
    .state_key(|s| (s.count, s.corrupted));
    expect_failure(proof.verify(50))
}

// ---------------------------------------------------------------------------
// Catalog runner test — fails closed if any catalog ID is skipped or unknown
// ---------------------------------------------------------------------------

#[test]
fn seeded_bug_catalog_matches_and_fails_with_expected_violation_kinds() {
    let catalog = load_catalog();
    assert!(
        !catalog.is_empty(),
        "conformance/seeded_bugs.json must define at least one seeded bug"
    );

    let runners: BTreeMap<&str, fn() -> ObservedFailure> = BTreeMap::from([
        (
            "invariant_breach_direct",
            run_invariant_breach_direct as fn() -> ObservedFailure,
        ),
        (
            "invariant_breach_deep",
            run_invariant_breach_deep as fn() -> ObservedFailure,
        ),
        (
            "unreachable_target",
            run_unreachable_target as fn() -> ObservedFailure,
        ),
        (
            "deadlock_stuck_phase",
            run_deadlock_stuck_phase as fn() -> ObservedFailure,
        ),
        (
            "transition_rule_breach",
            run_transition_rule_breach as fn() -> ObservedFailure,
        ),
        (
            "pre_condition_breach",
            run_pre_condition_breach as fn() -> ObservedFailure,
        ),
        (
            "phase_rule_breach",
            run_phase_rule_breach as fn() -> ObservedFailure,
        ),
        (
            "bounded_starvation_failure",
            run_bounded_starvation_failure as fn() -> ObservedFailure,
        ),
        (
            "custom_state_key_bug_still_caught",
            run_custom_state_key_bug_still_caught as fn() -> ObservedFailure,
        ),
    ]);

    let catalog_ids: BTreeSet<&str> = catalog.iter().map(|b| b.id.as_str()).collect();
    let runner_ids: BTreeSet<&str> = runners.keys().copied().collect();
    assert_eq!(
        catalog_ids, runner_ids,
        "Rust seeded-bug runner IDs must exactly match conformance/seeded_bugs.json"
    );

    for bug in &catalog {
        let runner = runners[bug.id.as_str()];
        let observed = runner();
        assert_eq!(
            observed.kind, bug.expected_kind,
            "[{}] expected ViolationKind::{:?}, got {:?}",
            bug.id, bug.expected_kind, observed.kind
        );
        assert_eq!(
            observed.rule, bug.expected_rule,
            "[{}] expected rule `{}`, got `{}`",
            bug.id, bug.expected_rule, observed.rule
        );
        assert!(
            observed.trace_len >= bug.min_trace_len,
            "[{}] expected trace len >= {}, got {}",
            bug.id,
            bug.min_trace_len,
            observed.trace_len
        );
        assert!(
            observed.assert_ok_panicked,
            "[{}] assert_ok() must panic on a failed seeded bug",
            bug.id
        );
    }
}

// ---------------------------------------------------------------------------
// 10. Rust System seeded bug: network_duplicate_delivery_bug
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum BillingNode {
    Sender { sent: bool },
    Ledger { balance: i32 },
}

impl HasPhase for BillingNode {
    type Phase = &'static str;
    fn phase(&self) -> &'static str {
        match self {
            Self::Sender { sent: false } => "sender_idle",
            Self::Sender { sent: true } => "sender_sent",
            Self::Ledger { .. } => "ledger",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum BillingEvent {
    SendDebit,
    ApplyDebit(i32),
}

struct BillingMachine;
impl Machine for BillingMachine {
    type State = BillingNode;
    type Event = BillingEvent;
    type Effect = i32;
    type Ctx = ();

    fn transition(s: &BillingNode, e: &BillingEvent, _: &()) -> Option<(BillingNode, Vec<i32>)> {
        match (s, e) {
            (BillingNode::Sender { sent: false }, BillingEvent::SendDebit) => {
                Some((BillingNode::Sender { sent: true }, vec![10]))
            }
            // Non-idempotent receiver bug: blindly debits every delivered message.
            (BillingNode::Ledger { balance }, BillingEvent::ApplyDebit(amount)) => Some((
                BillingNode::Ledger {
                    balance: balance - amount,
                },
                vec![],
            )),
            _ => None,
        }
    }
}

fn billing_route(from: &str, amount: &i32) -> Vec<(String, BillingEvent)> {
    if from == "sender" {
        vec![("ledger".to_owned(), BillingEvent::ApplyDebit(*amount))]
    } else {
        vec![]
    }
}

#[test]
fn network_duplicate_delivery_bug() {
    let init = System::<BillingMachine>::init_state([
        ("sender", BillingNode::Sender { sent: false }),
        ("ledger", BillingNode::Ledger { balance: 10 }),
    ]);

    let make_rules =
        || {
            RuleSet::<System<BillingMachine>>::new().invariant("non_negative_balance", |sys| {
                match sys.nodes.get("ledger").map(|n| n.state) {
                    Some(BillingNode::Ledger { balance }) => balance >= 0,
                    _ => true,
                }
            })
        };

    // Baseline: passes exhaustively on a clean network (no duplicate delivery).
    let clean_ctx = SystemContext::<BillingMachine>::new((), net_presets::clean(), billing_route);
    let clean_report = System::proof(
        init.clone(),
        clean_ctx,
        [("sender", BillingEvent::SendDebit)],
        make_rules(),
    )
    .verify(200)
    .assert_ok();
    assert!(clean_report.exhaustive);

    // Seeded bug exposed: flaky() enables duplicate delivery, driving balance to -10.
    let flaky_ctx =
        SystemContext::<BillingMachine>::new((), net_presets::flaky().max_faults(1), billing_route);
    let result = System::proof(
        init,
        flaky_ctx,
        [("sender", BillingEvent::SendDebit)],
        make_rules(),
    )
    .verify(500);

    let violation = result
        .as_ref()
        .expect_err("non-idempotent receiver must fail under flaky() duplicate delivery");
    assert_eq!(violation.kind, ViolationKind::Invariant);
    assert_eq!(violation.rule, "non_negative_balance");
    assert!(
        !violation.trace.is_empty(),
        "expected non-empty counterexample trace for duplicate delivery bug"
    );

    let panicked = catch_unwind(AssertUnwindSafe(move || {
        result.assert_ok();
    }))
    .is_err();
    assert!(
        panicked,
        "assert_ok() must panic on duplicate delivery violation"
    );
}
