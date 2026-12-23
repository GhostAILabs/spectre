//! Verified HTTP/1.1 connection state machine (`Machine` + `Driver` = `Actor`).
//!
//! All HTTP/1.1 framing, header validation, and body length enforcement live inside
//! the pure [`HttpMachine`] state machine. [`HttpConn`] is a minimal async TCP
//! driver that only forwards raw byte chunks and writes response effects.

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
        has_host: bool,
        content_length: Option<usize>,
        has_te: bool,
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

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn bad_request() -> (HttpState, Vec<HttpEffect>) {
    (
        HttpState::Error,
        vec![HttpEffect::Respond {
            status: 400,
            body: b"bad request".to_vec(),
        }],
    )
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
    ) -> (HttpState, Vec<HttpEffect>) {
        let HttpState::RequestLine { buf } = state else {
            return bad_request();
        };
        let HttpEvent::Bytes(chunk) = event else {
            return bad_request();
        };

        let mut buf = buf.clone();
        buf.extend_from_slice(chunk);

        let Some(pos) = find_crlf(&buf) else {
            return (HttpState::RequestLine { buf }, Vec::new());
        };

        let Ok(line) = std::str::from_utf8(&buf[..pos]) else {
            return bad_request();
        };
        let valid = matches!(
            line.split(' ').collect::<Vec<_>>().as_slice(),
            ["GET" | "POST", path, "HTTP/1.1"] if path.starts_with('/')
        );
        if !valid {
            return bad_request();
        }

        let rest = buf[pos + 2..].to_vec();
        let headers = HttpState::Headers {
            buf: Vec::new(),
            has_host: false,
            content_length: None,
            has_te: false,
        };
        if rest.is_empty() {
            (headers, Vec::new())
        } else {
            Self::on_headers(&headers, &HttpEvent::Bytes(rest), max_body)
        }
    }

    fn on_headers(
        state: &HttpState,
        event: &HttpEvent,
        max_body: &usize,
    ) -> (HttpState, Vec<HttpEffect>) {
        let HttpState::Headers {
            mut buf,
            mut has_host,
            mut content_length,
            mut has_te,
        } = state.clone()
        else {
            return bad_request();
        };
        let HttpEvent::Bytes(chunk) = event else {
            return bad_request();
        };

        buf.extend_from_slice(chunk);

        while let Some(pos) = find_crlf(&buf) {
            let Ok(line) = std::str::from_utf8(&buf[..pos]) else {
                return bad_request();
            };
            let line = line.to_owned();
            buf.drain(..pos + 2);

            if line.is_empty() {
                if !has_host || has_te {
                    return bad_request();
                }
                return match content_length.unwrap_or(0) {
                    0 if !buf.is_empty() => bad_request(),
                    0 => (
                        HttpState::Complete { body: Vec::new() },
                        ok_response(b"ok".to_vec()),
                    ),
                    cl => {
                        let body_state = HttpState::Body {
                            content_length: cl,
                            body: Vec::with_capacity(cl),
                        };
                        if buf.is_empty() {
                            (body_state, Vec::new())
                        } else {
                            Self::on_body(&body_state, &HttpEvent::Bytes(buf), max_body)
                        }
                    }
                };
            }

            let Some((name, value)) = line.split_once(':') else {
                return bad_request();
            };
            match name.trim().to_ascii_lowercase().as_str() {
                "host" => has_host = true,
                "content-length" => {
                    if has_te || content_length.is_some() {
                        return bad_request();
                    }
                    let Ok(n) = value.trim().parse::<usize>() else {
                        return bad_request();
                    };
                    if n > *max_body {
                        return bad_request();
                    }
                    content_length = Some(n);
                }
                "transfer-encoding" => {
                    if has_te || content_length.is_some() {
                        return bad_request();
                    }
                    has_te = true;
                }
                _ => {}
            }
        }

        (
            HttpState::Headers {
                buf,
                has_host,
                content_length,
                has_te,
            },
            Vec::new(),
        )
    }

    fn on_body(
        state: &HttpState,
        event: &HttpEvent,
        _max_body: &usize,
    ) -> (HttpState, Vec<HttpEffect>) {
        let HttpState::Body {
            content_length,
            mut body,
        } = state.clone()
        else {
            return bad_request();
        };
        let HttpEvent::Bytes(chunk) = event else {
            return bad_request();
        };

        if body.len().saturating_add(chunk.len()) > content_length {
            return bad_request();
        }
        body.extend_from_slice(chunk);

        if body.len() == content_length {
            (
                HttpState::Complete { body: body.clone() },
                ok_response(body),
            )
        } else {
            (
                HttpState::Body {
                    content_length,
                    body,
                },
                Vec::new(),
            )
        }
    }
}

impl Machine for HttpMachine {
    type State = HttpState;
    type Event = HttpEvent;
    type Effect = HttpEffect;
    type Ctx = usize;
    type Phase = HttpPhase;

    fn phase(state: &HttpState) -> HttpPhase {
        state.phase()
    }

    fn is_terminal(state: &HttpState) -> bool {
        state.is_terminal()
    }

    fn transition(
        state: &HttpState,
        event: &HttpEvent,
        ctx: &usize,
    ) -> (HttpState, Vec<HttpEffect>) {
        spectre::phase_transitions!(Self::phase(state), state, event, ctx; {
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
    use spectre::verify::{Model, RuleSet, VerifyConfig, assert_verified};

    #[test]
    fn verify_http_protocol() {
        let max_body = 4;

        let rules = RuleSet::<HttpMachine>::new()
            .invariant("no_cl_te_smuggling", |state| match state {
                HttpState::Headers {
                    content_length: Some(_),
                    has_te: true,
                    ..
                } => Err("both Content-Length and Transfer-Encoding accepted"),
                _ => Ok(()),
            })
            .invariant("bounded_body", move |state| match state {
                HttpState::Headers {
                    content_length: Some(cl),
                    ..
                } if *cl > max_body => Err("Content-Length exceeds max_body"),
                HttpState::Body {
                    content_length,
                    body,
                } if body.len() > *content_length || *content_length > max_body => {
                    Err("body length exceeds content_length or max_body")
                }
                HttpState::Complete { body } if body.len() > max_body => {
                    Err("completed body exceeds max_body")
                }
                _ => Ok(()),
            })
            .on_exit(
                HttpPhase::Headers,
                "mandatory_host_and_no_te",
                |prev, _ev, next, _fx| {
                    if matches!(next, HttpState::Error) {
                        return Ok(());
                    }
                    match prev {
                        HttpState::Headers {
                            has_host: true,
                            has_te: false,
                            ..
                        } => Ok(()),
                        _ => Err("left Headers without Host or with Transfer-Encoding"),
                    }
                },
            )
            .can_always_reach_terminal()
            .terminal_immutable()
            .require_phases(HttpPhase::ALL);

        let chunks = vec![
            HttpEvent::Bytes(b"POST / HTTP/1.1\r\n".to_vec()),
            HttpEvent::Bytes(b"Host: x\r\n".to_vec()),
            HttpEvent::Bytes(b"Content-Length: 4\r\n".to_vec()),
            HttpEvent::Bytes(b"Content-Length: 5\r\n".to_vec()),
            HttpEvent::Bytes(b"Transfer-Encoding: chunked\r\n".to_vec()),
            HttpEvent::Bytes(b"\r\n".to_vec()),
            HttpEvent::Bytes(b"ab".to_vec()),
            HttpEvent::Bytes(b"abcde".to_vec()),
            HttpEvent::Bytes(b"bad\r\n".to_vec()),
            HttpEvent::Eof,
        ];

        let state_key = |state: &HttpState| match state {
            HttpState::Headers {
                has_host,
                content_length,
                has_te,
                ..
            } => (state.phase(), *has_host, *content_length, *has_te, 0),
            HttpState::Body {
                content_length,
                body,
            } => (
                state.phase(),
                true,
                Some(*content_length),
                false,
                body.len(),
            ),
            HttpState::Complete { body } => (state.phase(), true, None, false, body.len()),
            HttpState::RequestLine { .. } | HttpState::Error => {
                (state.phase(), false, None, false, 0)
            }
        };

        let model = Model::new(max_body, move |_state: &HttpState| chunks.clone(), rules)
            .state_key(state_key);
        let report = assert_verified!(
            model.verify(&HttpState::default(), VerifyConfig::exhaustive(10_000)),
            exhaustive
        );
        assert!(
            report.lints.is_empty(),
            "unexpected lints: {:?}",
            report.lints
        );
        assert_eq!(report.phases_covered, HttpPhase::ALL.len());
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
}
