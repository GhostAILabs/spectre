#![cfg(feature = "verify")]

//! Cross-language conformance spec runner (Rust).
//!
//! Loads `conformance/spec.json` and verifies every shared test vector against
//! the Rust verification engine (`Machine` BFS + `assume` + `assert_ok`/`assert_ok_bounded`,
//! `System` + `Network`, and `SmtProof::for_machine` with `BuiltIn`).
//! Mirrors `bindings/python/tests/test_conformance_spec.py` and
//! `bindings/typescript/tests/conformance_spec.test.ts`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use spectre::system::{Network, System, SystemContext};
use spectre::verify::engine::verify;
use spectre::verify::{RuleSet, VerifyConfig, VerifyResultExt, ViolationKind};
use spectre::{HasPhase, Machine};

// ---------------------------------------------------------------------------
// Minimal zero-dependency JSON parser for `conformance/spec.json`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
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

    fn as_bool(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            other => panic!("expected JSON bool, got {other:?}"),
        }
    }

    fn as_usize(&self) -> usize {
        match self {
            Self::Int(n) => usize::try_from(*n).expect("negative integer for usize"),
            other => panic!("expected JSON int, got {other:?}"),
        }
    }

    fn as_u32(&self) -> u32 {
        match self {
            Self::Int(n) => u32::try_from(*n).expect("out-of-range integer for u32"),
            other => panic!("expected JSON int, got {other:?}"),
        }
    }

    #[cfg(all(feature = "smt", feature = "derive"))]
    fn as_u64(&self) -> u64 {
        match self {
            Self::Int(n) => u64::try_from(*n).expect("out-of-range integer for u64"),
            other => panic!("expected JSON int, got {other:?}"),
        }
    }

    fn as_f64(&self) -> f64 {
        match self {
            Self::Float(f) => *f,
            Self::Int(n) => *n as f64,
            other => panic!("expected JSON number, got {other:?}"),
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Self::Null)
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
            b't' => {
                assert!(self.bytes[self.pos..].starts_with(b"true"));
                self.pos += 4;
                JsonValue::Bool(true)
            }
            b'f' => {
                assert!(self.bytes[self.pos..].starts_with(b"false"));
                self.pos += 5;
                JsonValue::Bool(false)
            }
            b'n' => {
                assert!(self.bytes[self.pos..].starts_with(b"null"));
                self.pos += 4;
                JsonValue::Null
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => panic!(
                "unexpected JSON token `{}` at pos {}",
                other as char, self.pos
            ),
        }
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
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        other => panic!("unsupported escape `\\{}`", other as char),
                    }
                }
                _ => out.push(b as char),
            }
        }
        panic!("unterminated JSON string");
    }

    fn parse_number(&mut self) -> JsonValue {
        self.skip_ws();
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let mut is_float = false;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            is_float = true;
            self.pos += 1;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).expect("valid utf-8");
        if is_float {
            JsonValue::Float(slice.parse::<f64>().expect("valid float"))
        } else {
            JsonValue::Int(slice.parse::<i64>().expect("valid integer"))
        }
    }

    fn parse_array(&mut self) -> JsonValue {
        self.expect(b'[');
        self.skip_ws();
        let mut items = Vec::new();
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
                    return JsonValue::Array(items);
                }
                other => panic!("expected `,` or `]`, got `{}`", other as char),
            }
        }
    }

    fn parse_object(&mut self) -> JsonValue {
        self.expect(b'{');
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == b'}' {
            self.pos += 1;
            return JsonValue::Object(map);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string();
            self.expect(b':');
            let value = self.parse_value();
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return JsonValue::Object(map);
                }
                other => panic!("expected `,` or `}}`, got `{}`", other as char),
            }
        }
    }
}

fn load_spec() -> JsonValue {
    let spec_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("conformance/spec.json");
    let raw = std::fs::read_to_string(&spec_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", spec_path.display()));
    let root = JsonParser::parse(&raw);
    assert_eq!(root.field("schema_version").as_u32(), 1);
    root
}

fn load_unsupported_rust(root: &JsonValue) -> BTreeMap<String, String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("conformance/unsupported.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let parsed = JsonParser::parse(&raw);
    let declared = root.field("capabilities").as_object();
    let rust_map = parsed.field("rust").as_object();
    let mut out = BTreeMap::new();
    for (cap, reason) in rust_map {
        assert!(
            declared.contains_key(cap),
            "conformance/unsupported.json[rust] references unknown capability `{cap}`"
        );
        out.insert(cap.clone(), reason.as_str().to_string());
    }
    out
}

// ---------------------------------------------------------------------------
// 1. Shared Parameterized Counter Machine (`cases`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SpecPhase {
    Init,
    Running,
    Stuck,
    Done,
}

impl SpecPhase {
    fn from_str(name: &str) -> Self {
        match name {
            "init" => Self::Init,
            "running" => Self::Running,
            "stuck" => Self::Stuck,
            "done" => Self::Done,
            other => panic!("unknown spec phase `{other}`"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SpecState {
    phase: SpecPhase,
    count: u32,
}

impl HasPhase for SpecState {
    type Phase = SpecPhase;

    fn phase(&self) -> Self::Phase {
        self.phase
    }

    fn is_terminal(&self) -> bool {
        self.phase == SpecPhase::Done
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpecEvent {
    Inc,
    Finish,
    Ping,
    NoopReject,
    Stall,
    Reopen,
    JumpBad,
}

impl SpecEvent {
    fn as_str(self) -> &'static str {
        match self {
            Self::Inc => "inc",
            Self::Finish => "finish",
            Self::Ping => "ping",
            Self::NoopReject => "noop_reject",
            Self::Stall => "stall",
            Self::Reopen => "reopen",
            Self::JumpBad => "jump_bad",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct MachineParams {
    limit: u32,
    allow_stuck: bool,
    allow_ping: bool,
    allow_reject: bool,
    allow_corrupt_terminal: bool,
    allow_jump_bad: bool,
}

struct SpecMachine;

impl Machine for SpecMachine {
    type State = SpecState;
    type Event = SpecEvent;
    type Effect = &'static str;
    type Ctx = MachineParams;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        match event {
            SpecEvent::NoopReject => None,
            SpecEvent::Reopen => {
                if state.phase == SpecPhase::Done && ctx.allow_corrupt_terminal {
                    Some((
                        SpecState {
                            phase: SpecPhase::Running,
                            count: state.count,
                        },
                        Vec::new(),
                    ))
                } else {
                    None
                }
            }
            SpecEvent::Inc => match state.phase {
                SpecPhase::Init | SpecPhase::Running => Some((
                    SpecState {
                        phase: SpecPhase::Running,
                        count: (state.count + 1).min(ctx.limit),
                    },
                    Vec::new(),
                )),
                SpecPhase::Stuck | SpecPhase::Done => None,
            },
            SpecEvent::Finish => match state.phase {
                SpecPhase::Init | SpecPhase::Running => Some((
                    SpecState {
                        phase: SpecPhase::Done,
                        count: state.count,
                    },
                    Vec::new(),
                )),
                SpecPhase::Stuck | SpecPhase::Done => None,
            },
            SpecEvent::Ping => {
                if state.phase == SpecPhase::Running && ctx.allow_ping {
                    Some((*state, vec!["ping"]))
                } else {
                    None
                }
            }
            SpecEvent::Stall => {
                if state.phase == SpecPhase::Running && ctx.allow_stuck && state.count == 1 {
                    Some((
                        SpecState {
                            phase: SpecPhase::Stuck,
                            count: state.count,
                        },
                        Vec::new(),
                    ))
                } else {
                    None
                }
            }
            SpecEvent::JumpBad => match state.phase {
                SpecPhase::Init | SpecPhase::Running if ctx.allow_jump_bad => Some((
                    SpecState {
                        phase: SpecPhase::Running,
                        count: ctx.limit + 1,
                    },
                    Vec::new(),
                )),
                _ => None,
            },
        }
    }
}

fn spec_events(state: &SpecState, params: MachineParams) -> Vec<SpecEvent> {
    match state.phase {
        SpecPhase::Done => {
            if params.allow_corrupt_terminal {
                vec![SpecEvent::Reopen]
            } else {
                Vec::new()
            }
        }
        SpecPhase::Stuck => Vec::new(),
        SpecPhase::Init => {
            let mut evs = vec![SpecEvent::Inc, SpecEvent::Finish];
            if params.allow_reject {
                evs.push(SpecEvent::NoopReject);
            }
            evs
        }
        SpecPhase::Running => {
            let mut evs = vec![SpecEvent::Inc, SpecEvent::Finish];
            if params.allow_ping {
                evs.push(SpecEvent::Ping);
            }
            if params.allow_reject {
                evs.push(SpecEvent::NoopReject);
            }
            if params.allow_stuck && state.count == 1 {
                evs.push(SpecEvent::Stall);
            }
            if params.allow_jump_bad && state.count >= 2 {
                evs.push(SpecEvent::JumpBad);
            }
            evs
        }
    }
}

fn violation_kind_str(kind: ViolationKind) -> &'static str {
    match kind {
        ViolationKind::Invariant => "invariant",
        ViolationKind::PreCondition => "pre",
        ViolationKind::PostCondition => "post",
        ViolationKind::Reachability => "reachability",
        other => panic!("unexpected ViolationKind: {other:?}"),
    }
}

#[test]
fn shared_cross_language_conformance_spec() {
    let root = load_spec();
    let unsupported = load_unsupported_rust(&root);
    let declared = root.field("capabilities").as_object();
    let cases = root.field("cases").as_array();
    assert!(!cases.is_empty(), "conformance/spec.json must define cases");

    let init = SpecState {
        phase: SpecPhase::Init,
        count: 0,
    };

    for case in cases {
        let id = case.field("id").as_str();
        let cap = case.field("capability").as_str();
        assert!(
            declared.contains_key(cap),
            "case `{id}` references undeclared capability `{cap}`"
        );
        if unsupported.contains_key(cap) {
            continue;
        }
        let m = case.field("machine");
        let params = MachineParams {
            limit: m.field("limit").as_u32(),
            allow_stuck: m.field("allow_stuck").as_bool(),
            allow_ping: m.field("allow_ping").as_bool(),
            allow_reject: m.field("allow_reject").as_bool(),
            allow_corrupt_terminal: m.field("allow_corrupt_terminal").as_bool(),
            allow_jump_bad: m.field("allow_jump_bad").as_bool(),
        };

        let r = case.field("rules");
        let mut rules = RuleSet::<SpecMachine>::new();
        for assumption in r.field("assumptions").as_array() {
            match assumption.as_str() {
                "no_jump_bad" => {
                    rules = rules.assume("no_jump_bad", |_, ev| *ev != SpecEvent::JumpBad);
                }
                other => panic!("unknown assumption `{other}` in case `{id}`"),
            }
        }
        if !r.field("invariant_max_count").is_null() {
            let cap = r.field("invariant_max_count").as_u32();
            rules = rules.invariant("max_count", move |s| {
                if s.count <= cap {
                    Ok(())
                } else {
                    Err("count exceeded max_count")
                }
            });
        }
        if !r.field("allowed_phase_transitions").is_null() {
            let allowed: Vec<(SpecPhase, SpecPhase)> = r
                .field("allowed_phase_transitions")
                .as_array()
                .iter()
                .map(|pair| {
                    let arr = pair.as_array();
                    assert_eq!(arr.len(), 2);
                    (
                        SpecPhase::from_str(arr[0].as_str()),
                        SpecPhase::from_str(arr[1].as_str()),
                    )
                })
                .collect();
            rules = rules.allow_phase_transitions("allow_phase_transitions", move |from, to| {
                allowed.contains(&(from, to))
            });
        }
        if r.field("terminal_immutable").as_bool() {
            rules = rules.terminal_immutable();
        }
        if r.field("can_always_reach_terminal").as_bool() {
            rules = rules.can_always_reach_terminal();
        }

        let c = case.field("config");
        let mut cfg = VerifyConfig::exhaustive(c.field("max_states").as_usize());
        if !c.field("max_depth").is_null() {
            cfg = cfg.with_max_depth(c.field("max_depth").as_usize());
        }

        let exp = case.field("expected");
        let expected_ok = exp.field("ok").as_bool();
        let expected_exhaustive = exp.field("exhaustive").as_bool();
        let expected_assumptions: Vec<String> = exp
            .field("assumptions")
            .as_array()
            .iter()
            .map(|v| v.as_str().to_string())
            .collect();

        let result = verify(&[init], &params, &rules, |s| spec_events(s, params), cfg);

        if expected_ok {
            let report = result.unwrap_or_else(|v| panic!("case `{id}` unexpectedly failed: {v}"));
            assert_eq!(
                report.exhaustive, expected_exhaustive,
                "case `{id}`: exhaustive mismatch"
            );
            assert_eq!(
                report.assumptions, expected_assumptions,
                "case `{id}`: assumptions mismatch"
            );
            if !exp.field("states_explored").is_null() {
                assert_eq!(
                    report.states_explored,
                    exp.field("states_explored").as_usize(),
                    "case `{id}`: states_explored mismatch"
                );
            }
            if !exp.field("dead_end_states").is_null() {
                assert_eq!(
                    report.dead_end_states,
                    exp.field("dead_end_states").as_usize(),
                    "case `{id}`: dead_end_states mismatch"
                );
            }
            let assert_ok_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                Ok(report).assert_ok()
            }));
            if expected_exhaustive {
                assert!(
                    assert_ok_res.is_ok(),
                    "case `{id}`: default assert_ok() should pass on exhaustive ok report"
                );
            } else {
                assert!(
                    assert_ok_res.is_err(),
                    "case `{id}`: default assert_ok() must fail closed on non-exhaustive report"
                );
                // Bounded non-exhaustive run must pass assert_ok_bounded().
                let bounded = verify(&[init], &params, &rules, |s| spec_events(s, params), cfg)
                    .assert_ok_bounded();
                assert!(!bounded.exhaustive);
            }
        } else {
            let violation =
                result.expect_err(&format!("case `{id}` unexpectedly passed verification"));
            assert!(
                !expected_exhaustive,
                "case `{id}`: failing case cannot be exhaustive"
            );
            assert_eq!(
                violation_kind_str(violation.kind),
                exp.field("violation_kind").as_str(),
                "case `{id}`: violation_kind mismatch"
            );
            assert_eq!(
                violation.rule,
                exp.field("rule").as_str(),
                "case `{id}`: rule mismatch"
            );
            let expected_trace: Vec<&str> = exp
                .field("trace")
                .as_array()
                .iter()
                .map(JsonValue::as_str)
                .collect();
            let actual_trace: Vec<&str> = violation.trace.iter().map(|e| e.as_str()).collect();
            assert_eq!(actual_trace, expected_trace, "case `{id}`: trace mismatch");
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Shared `System` + `Network` Behavioral Vectors (`system_cases`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum OrderPayState {
    OrderIdle,
    OrderCharging,
    OrderPaid,
    Payment { charges: u8 },
}

impl HasPhase for OrderPayState {
    type Phase = &'static str;
    fn phase(&self) -> Self::Phase {
        match self {
            Self::OrderIdle => "idle",
            Self::OrderCharging => "charging",
            Self::OrderPaid => "paid",
            Self::Payment { charges: 0 } => "idle",
            Self::Payment { .. } => "charged",
        }
    }
    fn is_terminal(&self) -> bool {
        matches!(self, Self::OrderPaid | Self::Payment { charges: 1.. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum OrderPayEvent {
    Submit,
    Charge,
    ChargeOk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OrderPayEffect {
    SendCharge,
    SendChargeOk,
}

struct OrderPayNode;

impl Machine for OrderPayNode {
    type State = OrderPayState;
    type Event = OrderPayEvent;
    type Effect = OrderPayEffect;
    type Ctx = ();

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        _: &(),
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        match (state, event) {
            (OrderPayState::OrderIdle, OrderPayEvent::Submit) => Some((
                OrderPayState::OrderCharging,
                vec![OrderPayEffect::SendCharge],
            )),
            (OrderPayState::OrderCharging, OrderPayEvent::ChargeOk) => {
                Some((OrderPayState::OrderPaid, vec![]))
            }
            (OrderPayState::Payment { charges }, OrderPayEvent::Charge) if *charges < 3 => Some((
                OrderPayState::Payment {
                    charges: charges + 1,
                },
                vec![OrderPayEffect::SendChargeOk],
            )),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum FanInState {
    Sender { sent: bool },
    Sink { got_a: bool, got_b: bool },
}

impl HasPhase for FanInState {
    type Phase = &'static str;
    fn phase(&self) -> Self::Phase {
        match self {
            Self::Sender { sent: false } => "ready",
            Self::Sender { sent: true } => "sent",
            Self::Sink {
                got_a: true,
                got_b: true,
            } => "done",
            Self::Sink { .. } => "waiting",
        }
    }
    fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Sender { sent: true }
                | Self::Sink {
                    got_a: true,
                    got_b: true
                }
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum FanInEvent {
    Go,
    FromA,
    FromB,
}

struct FanInNode;

impl Machine for FanInNode {
    type State = FanInState;
    type Event = FanInEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        _: &(),
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        match (state, event) {
            (FanInState::Sender { sent: false }, FanInEvent::Go) => {
                Some((FanInState::Sender { sent: true }, vec![()]))
            }
            (FanInState::Sink { got_a, got_b }, FanInEvent::FromA) if !got_a => Some((
                FanInState::Sink {
                    got_a: true,
                    got_b: *got_b,
                },
                vec![],
            )),
            (FanInState::Sink { got_a, got_b }, FanInEvent::FromB) if !got_b => Some((
                FanInState::Sink {
                    got_a: *got_a,
                    got_b: true,
                },
                vec![],
            )),
            _ => None,
        }
    }
}

fn build_network(net_json: &JsonValue) -> Network {
    let mut net = Network::new()
        .drop(net_json.field("drop").as_f64())
        .duplicate(net_json.field("duplicate").as_f64())
        .reorder(net_json.field("reorder").as_bool())
        .max_in_flight(net_json.field("max_in_flight").as_usize());
    if !net_json.field("max_faults").is_null() {
        net = net.max_faults(net_json.field("max_faults").as_usize());
    }
    net
}

#[test]
fn shared_cross_language_system_conformance_spec() {
    let root = load_spec();
    let unsupported = load_unsupported_rust(&root);
    let declared = root.field("capabilities").as_object();
    let cases = root.field("system_cases").as_array();
    assert!(
        !cases.is_empty(),
        "conformance/spec.json must define system_cases"
    );

    let mut fifo_states: Option<usize> = None;
    let mut reorder_states: Option<usize> = None;

    for case in cases {
        let id = case.field("id").as_str();
        let cap = case.field("capability").as_str();
        assert!(
            declared.contains_key(cap),
            "system case `{id}` references undeclared capability `{cap}`"
        );
        if unsupported.contains_key(cap) {
            continue;
        }
        let topology = case.field("topology").as_str();
        let net = build_network(case.field("network"));
        let max_states = case.field("config").field("max_states").as_usize();
        let exp = case.field("expected");
        let expected_ok = exp.field("ok").as_bool();
        let expected_exhaustive = exp.field("exhaustive").as_bool();

        match topology {
            "order_payment" => {
                let init = System::<OrderPayNode>::init_state([
                    ("order", OrderPayState::OrderIdle),
                    ("payment", OrderPayState::Payment { charges: 0 }),
                ]);
                let ctx = SystemContext::<OrderPayNode>::new((), net, |_from, eff| match eff {
                    OrderPayEffect::SendCharge => {
                        vec![("payment".to_string(), OrderPayEvent::Charge)]
                    }
                    OrderPayEffect::SendChargeOk => {
                        vec![("order".to_string(), OrderPayEvent::ChargeOk)]
                    }
                });
                let rules =
                    RuleSet::<System<OrderPayNode>>::new().invariant("no_double_charge", |sys| {
                        match sys.node_state("payment") {
                            Some(OrderPayState::Payment { charges }) if *charges > 1 => {
                                Err(format!("payment charged {charges} times"))
                            }
                            _ => Ok(()),
                        }
                    });
                let res = System::proof(init, ctx, [("order", OrderPayEvent::Submit)], rules)
                    .verify(VerifyConfig::exhaustive(max_states));

                if expected_ok {
                    let report = res.unwrap_or_else(|v| panic!("system case `{id}` failed: {v}"));
                    assert_eq!(report.exhaustive, expected_exhaustive, "case `{id}`");
                    if !exp.field("states_explored").is_null() {
                        assert_eq!(
                            report.states_explored,
                            exp.field("states_explored").as_usize(),
                            "case `{id}`: states_explored mismatch"
                        );
                    }
                    Ok(report).assert_ok();
                } else {
                    let v = res.expect_err(&format!("system case `{id}` unexpectedly passed"));
                    assert_eq!(
                        violation_kind_str(v.kind),
                        exp.field("violation_kind").as_str(),
                        "case `{id}`: violation_kind mismatch"
                    );
                    assert_eq!(
                        v.rule,
                        exp.field("rule").as_str(),
                        "case `{id}`: rule mismatch"
                    );
                }
            }
            "fan_in_sink" => {
                let init = System::<FanInNode>::init_state([
                    ("a", FanInState::Sender { sent: false }),
                    ("b", FanInState::Sender { sent: false }),
                    (
                        "sink",
                        FanInState::Sink {
                            got_a: false,
                            got_b: false,
                        },
                    ),
                ]);
                let ctx = SystemContext::<FanInNode>::new((), net, |from, _eff| match from {
                    "a" => vec![("sink".to_string(), FanInEvent::FromA)],
                    "b" => vec![("sink".to_string(), FanInEvent::FromB)],
                    _ => vec![],
                });
                let report = System::proof(
                    init,
                    ctx,
                    [("a", FanInEvent::Go), ("b", FanInEvent::Go)],
                    RuleSet::<System<FanInNode>>::new(),
                )
                .verify(VerifyConfig::exhaustive(max_states))
                .assert_ok();

                assert!(expected_ok);
                assert_eq!(report.exhaustive, expected_exhaustive, "case `{id}`");
                if !exp.field("states_explored").is_null() {
                    assert_eq!(
                        report.states_explored,
                        exp.field("states_explored").as_usize(),
                        "case `{id}`: states_explored mismatch"
                    );
                }
                if id == "system_reorder_fifo_baseline" {
                    fifo_states = Some(report.states_explored);
                } else if id == "system_reorder_canonical_dedup" {
                    reorder_states = Some(report.states_explored);
                }
            }
            other => panic!("unknown system topology `{other}`"),
        }
    }

    if !unsupported.contains_key("system.reorder_dedup") {
        assert!(
            reorder_states.unwrap() < fifo_states.unwrap(),
            "reorder(true) must strictly reduce explored states vs reorder(false)"
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Shared `SmtProof::for_machine` (`BuiltIn`) Vectors (`smt_cases`)
// ---------------------------------------------------------------------------

#[cfg(all(feature = "smt", feature = "derive"))]
mod smt_spec {
    use super::*;
    use spectre::smt::backend::BuiltIn;
    use spectre::smt::{self, SmtEvent, SmtOutcome, SmtProof, SmtState, Step, Symbolic, U64};

    const SPEC_SMT_CAP: u64 = 1_000_000_000;

    #[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
    struct CounterState {
        count: U64,
    }

    impl HasPhase for CounterState {
        type Phase = ();
        fn phase(&self) {}
    }

    #[derive(Clone, Debug, SmtEvent)]
    enum CounterEvent {
        Inc,
        Dec,
    }

    struct SafeCounterMachine;

    impl Symbolic for SafeCounterMachine {
        fn step(s: &CounterState, e: &CounterEvent) -> Step<CounterState> {
            match e {
                CounterEvent::Inc => smt::when(
                    s.count.lt(SPEC_SMT_CAP),
                    CounterState {
                        count: &s.count + 1,
                    },
                ),
                CounterEvent::Dec => smt::when(
                    s.count.gt(0),
                    CounterState {
                        count: &s.count - 1,
                    },
                ),
            }
        }
    }

    impl Machine for SafeCounterMachine {
        type State = CounterState;
        type Event = CounterEvent;
        type Effect = ();
        type Ctx = ();
        fn transition(
            s: &CounterState,
            e: &CounterEvent,
            _: &(),
        ) -> Option<(CounterState, Vec<()>)> {
            smt::run(Self::step(s, e))
        }
    }

    struct BuggyCounterMachine;

    impl Symbolic for BuggyCounterMachine {
        fn step(s: &CounterState, e: &CounterEvent) -> Step<CounterState> {
            match e {
                CounterEvent::Inc => smt::when(
                    s.count.le(SPEC_SMT_CAP),
                    CounterState {
                        count: &s.count + 1,
                    },
                ),
                CounterEvent::Dec => smt::when(
                    s.count.gt(0),
                    CounterState {
                        count: &s.count - 1,
                    },
                ),
            }
        }
    }

    impl Machine for BuggyCounterMachine {
        type State = CounterState;
        type Event = CounterEvent;
        type Effect = ();
        type Ctx = ();
        fn transition(
            s: &CounterState,
            e: &CounterEvent,
            _: &(),
        ) -> Option<(CounterState, Vec<()>)> {
            smt::run(Self::step(s, e))
        }
    }

    fn outcome_status(outcome: &SmtOutcome) -> &'static str {
        match outcome {
            SmtOutcome::Proved { .. } => "proved",
            SmtOutcome::Counterexample { .. } => "counterexample",
            SmtOutcome::Vacuous { .. } => "vacuous",
            SmtOutcome::Unknown { .. } => "unknown",
            other => panic!("unexpected SmtOutcome: {other:?}"),
        }
    }

    #[test]
    fn shared_cross_language_smt_conformance_spec() {
        let root = load_spec();
        let unsupported = load_unsupported_rust(&root);
        let declared = root.field("capabilities").as_object();
        let cases = root.field("smt_cases").as_array();
        assert!(
            !cases.is_empty(),
            "conformance/spec.json must define smt_cases"
        );

        let init = CounterState { count: U64::new(0) };

        for case in cases {
            let id = case.field("id").as_str();
            let cap_id = case.field("capability").as_str();
            assert!(
                declared.contains_key(cap_id),
                "smt case `{id}` references undeclared capability `{cap_id}`"
            );
            if unsupported.contains_key(cap_id) {
                continue;
            }
            let m = case.field("machine");
            let cap = m.field("cap").as_u64();
            assert_eq!(cap, SPEC_SMT_CAP, "case `{id}`: unexpected cap");
            let off_by_one = m.field("off_by_one").as_bool();
            let assumptions: Vec<&str> = case
                .field("assumptions")
                .as_array()
                .iter()
                .map(JsonValue::as_str)
                .collect();

            let report = if off_by_one {
                let mut builder = SmtProof::for_machine::<BuggyCounterMachine>(&init);
                for name in &assumptions {
                    match *name {
                        "below_cap" => {
                            builder = builder.assume("below_cap", |s| s.count.lt(cap));
                        }
                        other => panic!("unknown SMT assumption `{other}` in case `{id}`"),
                    }
                }
                builder
                    .invariant("within_cap", |s| s.count.le(cap))
                    .verify::<BuiltIn>()
            } else {
                let mut builder = SmtProof::for_machine::<SafeCounterMachine>(&init);
                for name in &assumptions {
                    match *name {
                        "below_cap" => {
                            builder = builder.assume("below_cap", |s| s.count.lt(cap));
                        }
                        other => panic!("unknown SMT assumption `{other}` in case `{id}`"),
                    }
                }
                builder
                    .invariant("within_cap", |s| s.count.le(cap))
                    .verify::<BuiltIn>()
            };

            let exp = case.field("expected");
            let expected_ok = exp.field("ok").as_bool();
            let expected_status = exp.field("status").as_str();
            let min_obligations = exp.field("min_obligations_checked").as_usize();
            let expected_assumptions: Vec<String> = exp
                .field("assumptions")
                .as_array()
                .iter()
                .map(|v| v.as_str().to_string())
                .collect();

            assert_eq!(
                outcome_status(&report.outcome),
                expected_status,
                "case `{id}`: status mismatch"
            );
            assert!(
                report.obligations_checked >= min_obligations,
                "case `{id}`: expected >= {min_obligations} obligations, got {}",
                report.obligations_checked
            );
            assert_eq!(
                report.assumptions(),
                expected_assumptions.as_slice(),
                "case `{id}`: assumptions mismatch"
            );

            if expected_ok {
                assert!(report.is_proved(), "case `{id}`: expected proved");
                let _ = report.assert_ok();
            } else {
                assert!(
                    report.is_counterexample(),
                    "case `{id}`: expected counterexample"
                );
                if !exp.field("invariant").is_null() {
                    if let SmtOutcome::Counterexample { invariant, .. } = &report.outcome {
                        assert_eq!(
                            invariant.as_str(),
                            exp.field("invariant").as_str(),
                            "case `{id}`: invariant mismatch"
                        );
                    }
                }
                let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    report.assert_ok()
                }));
                assert!(
                    panic_res.is_err(),
                    "case `{id}`: assert_ok() must panic on counterexample"
                );
            }
        }
    }
}
