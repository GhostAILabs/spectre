//! HTTP/1.1 echo server built with `Machine` + `Driver` = `Actor`.
//! Verifies header/body framing invariants to prevent CL+TE request smuggling,
//! missing `Host` headers, body overflows, and stuck connections.

use spectre::{Actor, Driver, HasPhase, Machine, Phase};
use std::future::IntoFuture;
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_BODY: usize = 1024;

// ---------------------------------------------------------------------------
// State, Event, Effect
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Phase)]
#[phase(name = HttpPhase)]
enum HttpState {
    RequestLine {
        buf: Vec<u8>,
    },
    Headers {
        buf: Vec<u8>,
        host: Option<String>,
        content_length: Option<usize>,
        transfer_encoding: Option<String>,
    },
    Body {
        content_length: usize,
        body: Vec<u8>,
    },
    #[terminal]
    Complete {
        body: Vec<u8>,
    },
    #[terminal]
    Error,
}

impl Default for HttpState {
    fn default() -> Self {
        Self::RequestLine { buf: Vec::new() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HttpEvent {
    Bytes(Vec<u8>),
    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HttpEffect {
    Respond { status: u16, body: Vec<u8> },
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn take_line(buf: &mut Vec<u8>) -> Option<String> {
    let pos = buf.windows(2).position(|w| w == b"\r\n")?;
    let line = String::from_utf8_lossy(&buf[..pos]).into_owned();
    buf.drain(..pos + 2);
    Some(line)
}

fn bad_request() -> Option<(HttpState, Vec<HttpEffect>)> {
    Some((
        HttpState::Error,
        vec![HttpEffect::Respond {
            status: 400,
            body: b"bad request".to_vec(),
        }],
    ))
}

fn ok_response(body: Vec<u8>) -> Vec<HttpEffect> {
    vec![HttpEffect::Respond { status: 200, body }]
}

// ---------------------------------------------------------------------------
// Machine
// ---------------------------------------------------------------------------

struct HttpMachine;

impl HttpMachine {
    fn on_request_line(
        state: &HttpState,
        event: &HttpEvent,
        max_body: &usize,
    ) -> Option<(HttpState, Vec<HttpEffect>)> {
        let (HttpState::RequestLine { buf }, HttpEvent::Bytes(chunk)) = (state, event) else {
            return bad_request();
        };
        let mut buf = buf.clone();
        buf.extend_from_slice(chunk);
        let Some(line) = take_line(&mut buf) else {
            return Some((HttpState::RequestLine { buf }, Vec::new()));
        };
        let valid = matches!(
            line.split(' ').collect::<Vec<_>>().as_slice(),
            ["GET" | "POST", path, "HTTP/1.1"] if path.starts_with('/')
        );
        if !valid {
            return bad_request();
        }
        let headers = HttpState::Headers {
            buf: Vec::new(),
            host: None,
            content_length: None,
            transfer_encoding: None,
        };
        if buf.is_empty() {
            Some((headers, Vec::new()))
        } else {
            Self::on_headers(&headers, &HttpEvent::Bytes(buf), max_body)
        }
    }

    fn on_headers(
        state: &HttpState,
        event: &HttpEvent,
        max_body: &usize,
    ) -> Option<(HttpState, Vec<HttpEffect>)> {
        let (
            HttpState::Headers {
                mut buf,
                mut host,
                mut content_length,
                mut transfer_encoding,
            },
            HttpEvent::Bytes(chunk),
        ) = (state.clone(), event)
        else {
            return bad_request();
        };
        buf.extend_from_slice(chunk);

        while let Some(line) = take_line(&mut buf) {
            if line.is_empty() {
                if host.is_none() || transfer_encoding.is_some() {
                    return bad_request();
                }
                return match content_length.unwrap_or(0) {
                    0 if !buf.is_empty() => bad_request(),
                    0 => Some((
                        HttpState::Complete { body: Vec::new() },
                        ok_response(b"ok".to_vec()),
                    )),
                    cl => {
                        let next = HttpState::Body {
                            content_length: cl,
                            body: Vec::with_capacity(cl),
                        };
                        if buf.is_empty() {
                            Some((next, Vec::new()))
                        } else {
                            Self::on_body(&next, &HttpEvent::Bytes(buf), max_body)
                        }
                    }
                };
            }
            let Some((name, val)) = line.split_once(':') else {
                return bad_request();
            };
            match name.trim().to_ascii_lowercase().as_str() {
                "host" => host = Some(val.trim().to_owned()),
                "content-length" if transfer_encoding.is_none() && content_length.is_none() => {
                    match val.trim().parse::<usize>() {
                        Ok(n) if n <= *max_body => content_length = Some(n),
                        _ => return bad_request(),
                    }
                }
                "transfer-encoding" if transfer_encoding.is_none() && content_length.is_none() => {
                    transfer_encoding = Some(val.trim().to_owned());
                }
                "content-length" | "transfer-encoding" => return bad_request(),
                _ => {}
            }
        }
        Some((
            HttpState::Headers {
                buf,
                host,
                content_length,
                transfer_encoding,
            },
            Vec::new(),
        ))
    }

    fn on_body(
        state: &HttpState,
        event: &HttpEvent,
        _max_body: &usize,
    ) -> Option<(HttpState, Vec<HttpEffect>)> {
        let (
            HttpState::Body {
                content_length,
                mut body,
            },
            HttpEvent::Bytes(chunk),
        ) = (state.clone(), event)
        else {
            return bad_request();
        };
        if body.len().saturating_add(chunk.len()) > content_length {
            return bad_request();
        }
        body.extend_from_slice(chunk);
        if body.len() == content_length {
            Some((
                HttpState::Complete { body: body.clone() },
                ok_response(body),
            ))
        } else {
            Some((
                HttpState::Body {
                    content_length,
                    body,
                },
                Vec::new(),
            ))
        }
    }
}

impl Machine for HttpMachine {
    type State = HttpState;
    type Event = HttpEvent;
    type Effect = HttpEffect;
    type Ctx = usize;

    fn transition(
        state: &HttpState,
        event: &HttpEvent,
        ctx: &usize,
    ) -> Option<(HttpState, Vec<HttpEffect>)> {
        spectre::phase_transitions!(state.phase(), state, event, ctx; {
            HttpPhase::RequestLine => Self::on_request_line,
            HttpPhase::Headers     => Self::on_headers,
            HttpPhase::Body        => Self::on_body,
            terminal: HttpPhase::Complete | HttpPhase::Error,
        })
    }
}

// ---------------------------------------------------------------------------
// Async TCP Driver
// ---------------------------------------------------------------------------

struct HttpConn {
    stream: TcpStream,
}

impl Driver<HttpMachine> for HttpConn {
    type Error = io::Error;

    async fn next_event(&mut self, _state: &HttpState) -> Option<HttpEvent> {
        let mut buf = [0u8; 512];
        match self.stream.read(&mut buf).await {
            Ok(0) | Err(_) => Some(HttpEvent::Eof),
            Ok(n) => Some(HttpEvent::Bytes(buf[..n].to_vec())),
        }
    }

    async fn handle(&mut self, effect: HttpEffect) -> io::Result<Vec<HttpEvent>> {
        let HttpEffect::Respond { status, body } = effect;
        let reason = if status == 200 { "OK" } else { "Bad Request" };
        let header = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        self.stream.write_all(header.as_bytes()).await?;
        self.stream.write_all(&body).await?;
        self.stream.shutdown().await?;
        Ok(Vec::new())
    }
}

async fn serve(listener: TcpListener) -> io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(Actor::new(HttpState::default(), MAX_BODY, HttpConn { stream }).into_future());
    }
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".into());
    serve(TcpListener::bind(format!("127.0.0.1:{port}")).await?).await
}

// ---------------------------------------------------------------------------
// Verification & Integration Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use spectre::verify::{RuleSet, Verifier, VerifyReport, VerifyResultExt};

    #[derive(PartialEq, Eq, Hash)]
    enum PartialLine {
        Empty,
        Cr,
        RequestLinePrefix(Vec<u8>),
        HeaderNamePrefix(String),
        HostHeader { has_value: bool, ends_with_cr: bool },
        TeHeader { ends_with_cr: bool },
        ContentLengthHeader { val: String, ends_with_cr: bool },
        InvalidClHeader { ends_with_cr: bool },
        OtherHeader { ends_with_cr: bool },
        NoColon { ends_with_cr: bool },
        Invalid { ends_with_cr: bool },
    }

    fn classify_request_line_buf(buf: &[u8]) -> PartialLine {
        if buf.is_empty() {
            return PartialLine::Empty;
        }
        let valid_prefix = b"GET /".starts_with(buf)
            || b"POST /".starts_with(buf)
            || buf.starts_with(b"GET /")
            || buf.starts_with(b"POST /");
        let spaces = buf.iter().filter(|&&b| b == b' ').count();
        if valid_prefix && spaces <= 2 && buf.len() <= 32 {
            PartialLine::RequestLinePrefix(buf.to_vec())
        } else {
            PartialLine::Invalid {
                ends_with_cr: buf.ends_with(b"\r"),
            }
        }
    }

    fn classify_header_buf(buf: &[u8]) -> PartialLine {
        if buf.is_empty() {
            return PartialLine::Empty;
        }
        if buf == b"\r" {
            return PartialLine::Cr;
        }
        let ends_with_cr = buf.ends_with(b"\r");
        if let Some(colon) = buf.iter().position(|&b| b == b':') {
            let name = String::from_utf8_lossy(&buf[..colon])
                .trim()
                .to_ascii_lowercase();
            match name.as_str() {
                "host" => {
                    let raw_val = &buf[colon + 1..];
                    let val_no_cr = raw_val.strip_suffix(b"\r").unwrap_or(raw_val);
                    let has_value = !String::from_utf8_lossy(val_no_cr).trim().is_empty();
                    PartialLine::HostHeader {
                        has_value,
                        ends_with_cr,
                    }
                }
                "transfer-encoding" => PartialLine::TeHeader { ends_with_cr },
                "content-length" => {
                    let raw_val = &buf[colon + 1..];
                    let val_no_cr = raw_val.strip_suffix(b"\r").unwrap_or(raw_val);
                    let trimmed = String::from_utf8_lossy(val_no_cr).trim().to_owned();
                    if trimmed.is_empty() || trimmed.parse::<usize>().is_ok() {
                        PartialLine::ContentLengthHeader {
                            val: trimmed,
                            ends_with_cr,
                        }
                    } else {
                        PartialLine::InvalidClHeader { ends_with_cr }
                    }
                }
                _ => PartialLine::OtherHeader { ends_with_cr },
            }
        } else {
            let lower = String::from_utf8_lossy(buf)
                .trim_start()
                .to_ascii_lowercase();
            if !lower.is_empty()
                && ("host:".starts_with(&lower)
                    || "content-length:".starts_with(&lower)
                    || "transfer-encoding:".starts_with(&lower))
            {
                PartialLine::HeaderNamePrefix(lower)
            } else {
                PartialLine::NoColon { ends_with_cr }
            }
        }
    }

    #[derive(PartialEq, Eq, Hash)]
    struct Key {
        phase: HttpPhase,
        partial_line: PartialLine,
        has_host: bool,
        content_length: Option<usize>,
        has_te: bool,
        body: Vec<u8>,
    }

    // The server keeps the actual bytes. BFS groups states by phase, classified partial-line
    // buffer state, header flags, and (in Body, where bytes are echoed into Respond effects)
    // the bounded body payload so split-line reads and emitted effects are faithfully distinguished.
    fn state_key(s: &HttpState) -> Key {
        match s {
            HttpState::RequestLine { buf } => Key {
                phase: s.phase(),
                partial_line: classify_request_line_buf(buf),
                has_host: false,
                content_length: None,
                has_te: false,
                body: Vec::new(),
            },
            HttpState::Headers {
                buf,
                host,
                content_length,
                transfer_encoding,
            } => Key {
                phase: s.phase(),
                partial_line: classify_header_buf(buf),
                has_host: host.is_some(),
                content_length: *content_length,
                has_te: transfer_encoding.is_some(),
                body: Vec::new(),
            },
            HttpState::Body {
                content_length,
                body,
            } => Key {
                phase: s.phase(),
                partial_line: PartialLine::Empty,
                has_host: true,
                content_length: Some(*content_length),
                has_te: false,
                body: body.clone(),
            },
            HttpState::Complete { .. } => Key {
                phase: s.phase(),
                partial_line: PartialLine::Empty,
                has_host: true,
                content_length: None,
                has_te: false,
                body: Vec::new(),
            },
            HttpState::Error => Key {
                phase: s.phase(),
                partial_line: PartialLine::Empty,
                has_host: false,
                content_length: None,
                has_te: false,
                body: Vec::new(),
            },
        }
    }

    fn events(_: &HttpState) -> Vec<HttpEvent> {
        vec![
            HttpEvent::Bytes(b"POST / HTTP/1.1\r\n".to_vec()),
            HttpEvent::Bytes(b"Host: example.com\r\n".to_vec()),
            HttpEvent::Bytes(b"Content-Length: 4\r\n".to_vec()),
            HttpEvent::Bytes(b"Content-Length: 5\r\n".to_vec()),
            HttpEvent::Bytes(b"Transfer-Encoding: chunked\r\n".to_vec()),
            HttpEvent::Bytes(b"\r\n".to_vec()),
            HttpEvent::Bytes(b"ab".to_vec()),
            HttpEvent::Bytes(b"abcde".to_vec()),
            HttpEvent::Bytes(b"bad\r\n".to_vec()),
            HttpEvent::Eof,
        ]
    }

    // Cap the declared size before allocation and catch extra bytes as the body arrives.
    fn bounded_body(s: &HttpState, max_body: usize) -> bool {
        match s {
            HttpState::Headers {
                content_length: Some(cl),
                ..
            } => *cl <= max_body,
            HttpState::Body {
                content_length,
                body,
            } => body.len() <= *content_length && *content_length <= max_body,
            HttpState::Complete { body } => body.len() <= max_body,
            _ => true,
        }
    }

    // Host can arrive last, so check it only when leaving Headers. Missing Host or
    // unsupported Transfer-Encoding must lead to Error, never Body or Complete.
    fn mandatory_host_and_no_te(
        prev: &HttpState,
        _: &HttpEvent,
        next: &HttpState,
        _: &[HttpEffect],
    ) -> bool {
        matches!(next, HttpState::Error)
            || matches!(
                prev,
                HttpState::Headers {
                    host: Some(_),
                    transfer_encoding: None,
                    ..
                }
            )
    }

    // A 200 must accompany the transition into Complete, never an earlier or later step.
    fn effect_matches_phase(
        prev: &HttpState,
        _: &HttpEvent,
        next: &HttpState,
        fx: &[HttpEffect],
    ) -> bool {
        let has_200 = fx
            .iter()
            .any(|e| matches!(e, HttpEffect::Respond { status: 200, .. }));
        let entering_complete = !matches!(prev, HttpState::Complete { .. })
            && matches!(next, HttpState::Complete { .. });
        has_200 == entering_complete
    }

    #[test]
    fn verify_http_protocol() {
        // The model tries both sides of the limit: 4 bytes should fit, 5 must fail.
        let max_body = 4;

        // If a proxy trusts Content-Length and the server trusts Transfer-Encoding,
        // they can disagree on where a request ends, letting a second request slip through.
        let rules = RuleSet::<HttpMachine>::new()
            .never("Content-Length and Transfer-Encoding never co-occur", |s| {
                matches!(
                    s,
                    HttpState::Headers {
                        content_length: Some(_),
                        transfer_encoding: Some(_),
                        ..
                    }
                )
            })
            .invariant(
                "request body never exceeds declared or maximum length",
                move |s| bounded_body(s, max_body),
            )
            .on_exit(
                HttpPhase::Headers,
                "leaving Headers requires Host and forbids Transfer-Encoding",
                mandatory_host_and_no_te,
            )
            .post(
                "200 OK is emitted only when entering Complete",
                effect_matches_phase,
            )
            // Every reachable state has a path to Complete or Error. Not every run must finish.
            .can_always_reach_terminal()
            .terminal_immutable()
            .require_phases(HttpPhase::ALL);

        let report = Verifier::with_ctx(HttpState::default(), max_body, events, rules)
            .state_key(state_key)
            .verify(10_000)
            .assert_ok();
        assert_eq!(report.phases_covered, HttpPhase::ALL.len());
    }

    #[test]
    fn catches_protocol_violation_with_counterexample() {
        // Deliberately reject a valid empty body. A request line, Host and blank line suffice.
        let rule = "completed requests must have a non-empty body";
        let rules = RuleSet::<HttpMachine>::new().never(
            rule,
            |s| matches!(s, HttpState::Complete { body } if body.is_empty()),
        );

        let report = VerifyReport::from_result(
            Verifier::with_ctx(HttpState::default(), 4, events, rules)
                .state_key(state_key)
                .verify(10_000),
        );
        assert!(!report.is_ok());
        // FAIL [invariant] completed requests must have a non-empty body: completed request with empty body
        assert!(report.format_pretty().contains(rule));
        let violation = report.violation.expect("expected counterexample");
        assert_eq!(violation.rule, rule);
        assert_eq!(violation.trace.len(), 3);
    }

    #[test]
    fn catches_split_line_missing_host_bug() {
        // Deliberately buggy machine that forgets to check `host.is_none()` when the
        // terminating blank line `\r\n` is split across two reads (`b"\r"` then `b"\n"`).
        struct BuggySplitLineHttpMachine;

        impl Machine for BuggySplitLineHttpMachine {
            type State = HttpState;
            type Event = HttpEvent;
            type Effect = HttpEffect;
            type Ctx = usize;

            fn transition(
                state: &HttpState,
                event: &HttpEvent,
                ctx: &usize,
            ) -> Option<(HttpState, Vec<HttpEffect>)> {
                if let (
                    HttpState::Headers {
                        buf,
                        content_length: None,
                        transfer_encoding: None,
                        ..
                    },
                    HttpEvent::Bytes(chunk),
                ) = (state, event)
                {
                    if buf == b"\r" && chunk == b"\n" {
                        return Some((
                            HttpState::Complete { body: Vec::new() },
                            ok_response(b"ok".to_vec()),
                        ));
                    }
                }
                HttpMachine::transition(state, event, ctx)
            }
        }

        let split_events = |_: &HttpState| {
            vec![
                HttpEvent::Bytes(b"GET / HTTP/1.1\r\n".to_vec()),
                HttpEvent::Bytes(b"Host: ".to_vec()),
                HttpEvent::Bytes(b"a\r\n".to_vec()),
                HttpEvent::Bytes(b"\r".to_vec()),
                HttpEvent::Bytes(b"\n".to_vec()),
                HttpEvent::Eof,
            ]
        };

        let rule = "leaving Headers requires Host and forbids Transfer-Encoding";

        // The real HttpMachine passes under split-line reads.
        let ok_rules = RuleSet::<HttpMachine>::new()
            .on_exit(HttpPhase::Headers, rule, mandatory_host_and_no_te)
            .terminal_immutable();
        Verifier::with_ctx(HttpState::default(), 4, split_events, ok_rules)
            .state_key(state_key)
            .verify(10_000)
            .assert_ok();

        // The buggy handler completes without Host across split reads and MUST be caught
        // by keyed verification (would have been missed if state_key discarded `buf`).
        let buggy_rules = RuleSet::<BuggySplitLineHttpMachine>::new().on_exit(
            HttpPhase::Headers,
            rule,
            mandatory_host_and_no_te,
        );
        let violation = Verifier::with_ctx(HttpState::default(), 4, split_events, buggy_rules)
            .state_key(state_key)
            .verify(10_000)
            .expect_err("keyed verification must catch split-line missing-Host completion bug");
        assert_eq!(violation.rule, rule);
        assert_eq!(
            violation.trace,
            vec![
                HttpEvent::Bytes(b"GET / HTTP/1.1\r\n".to_vec()),
                HttpEvent::Bytes(b"\r".to_vec()),
                HttpEvent::Bytes(b"\n".to_vec()),
            ]
        );
    }

    #[tokio::test]
    async fn fragmented_tcp_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener));

        let mut client = TcpStream::connect(addr).await.unwrap();
        let raw = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nX-Skip: 1\r\n\r\nhello";
        for chunk in raw.chunks(5) {
            client.write_all(chunk).await.unwrap();
            tokio::task::yield_now().await;
        }

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        server.abort();

        assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(resp.ends_with(b"\r\n\r\nhello"));
    }

    #[test]
    fn readme_mermaid_matches_phase_graph() {
        let mermaid = Verifier::with_ctx(
            HttpState::default(),
            4,
            events,
            RuleSet::<HttpMachine>::new(),
        )
        .state_key(state_key)
        .graph()
        .to_mermaid();
        let expected = format!("```mermaid\n{mermaid}```");
        let readme = include_str!("README.md").replace("\r\n", "\n");
        assert!(
            readme.contains(&expected),
            "examples/rust/http_server/README.md Mermaid diagram drifted:\n{expected}"
        );
    }
}
