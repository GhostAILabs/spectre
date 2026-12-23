#![cfg(feature = "verify")]

//! Cross-language conformance spec runner (Rust).
//!
//! Loads `conformance/spec.json` and verifies every shared test vector against
//! the Rust verification engine. Mirrors `bindings/python/tests/test_conformance_spec.py`
//! and `bindings/typescript/tests/conformance_spec.test.ts`.

use std::collections::BTreeMap;
use std::path::PathBuf;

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
            b'-' | b'0'..=b'9' => JsonValue::Int(self.parse_int()),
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

    fn parse_int(&mut self) -> i64 {
        self.skip_ws();
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .expect("valid utf-8")
            .parse::<i64>()
            .expect("valid integer")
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

// ---------------------------------------------------------------------------
// Shared Parameterized Conformance Machine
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
        ViolationKind::Liveness => "liveness",
        other => panic!("unexpected ViolationKind: {other:?}"),
    }
}

#[test]
fn shared_cross_language_conformance_spec() {
    let spec_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("conformance/spec.json");
    let raw = std::fs::read_to_string(&spec_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", spec_path.display()));
    let root = JsonParser::parse(&raw);
    assert_eq!(root.field("schema_version").as_u32(), 1);

    let cases = root.field("cases").as_array();
    assert!(!cases.is_empty(), "conformance/spec.json must define cases");

    let init = SpecState {
        phase: SpecPhase::Init,
        count: 0,
    };

    for case in cases {
        let id = case.field("id").as_str();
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

        let result = verify(&[init], &params, &rules, |s| spec_events(s, params), cfg);

        if expected_ok {
            let report = result.unwrap_or_else(|v| panic!("case `{id}` unexpectedly failed: {v}"));
            assert_eq!(
                report.exhaustive, expected_exhaustive,
                "case `{id}`: exhaustive mismatch"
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
                    "case `{id}`: default assert_ok() must fail on non-exhaustive report"
                );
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
