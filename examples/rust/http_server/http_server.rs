//! Verified HTTP/1.1 connection state machine (`Machine` + `Driver` = `Actor`).
//!
//! `HttpState` is a tagged union owning real runtime data (`method`, `path`, `body`).
//! Verification uses `.state_key(...)` to project only protocol metadata and `body.len()`,
//! proving all HTTP/1.1 invariants and liveness exhaustively with zero wrapper types.

use std::future::IntoFuture;
use std::io;

use spectre::{Actor, Driver, Machine};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_BODY: usize = 1024;

// --- 1. Verified Protocol (`HttpMachine`) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum HttpPhase {
    RequestLine,
    Headers,
    Body,
    Complete,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HttpState {
    RequestLine,
    Headers {
        method: String,
        path: String,
        has_host: bool,
        content_length: Option<usize>,
        has_te: bool,
    },
    Body {
        method: String,
        path: String,
        content_length: usize,
        body: Vec<u8>,
    },
    Complete {
        method: String,
        path: String,
        body: Vec<u8>,
    },
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HttpEvent {
    RequestLine { method: String, path: String },
    HostHeader,
    ContentLength(usize),
    TransferEncoding,
    EndHeaders,
    BodyChunk(Vec<u8>),
    BadSyntax,
    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HttpEffect {
    RespondOk(Vec<u8>),
    RespondBadRequest(&'static str),
}

struct HttpMachine;

impl HttpMachine {
    fn fail(msg: &'static str) -> (HttpState, Vec<HttpEffect>) {
        (HttpState::Error, vec![HttpEffect::RespondBadRequest(msg)])
    }

    fn on_request_line(_: &HttpState, ev: &HttpEvent, _: &usize) -> (HttpState, Vec<HttpEffect>) {
        match ev {
            HttpEvent::RequestLine { method, path }
                if matches!(method.as_str(), "GET" | "POST") && path.starts_with('/') =>
            {
                (
                    HttpState::Headers {
                        method: method.clone(),
                        path: path.clone(),
                        has_host: false,
                        content_length: None,
                        has_te: false,
                    },
                    Vec::new(),
                )
            }
            _ => Self::fail("bad request line"),
        }
    }

    fn on_headers(s: &HttpState, ev: &HttpEvent, max_body: &usize) -> (HttpState, Vec<HttpEffect>) {
        let HttpState::Headers {
            method,
            path,
            has_host,
            content_length,
            has_te,
        } = s
        else {
            return Self::fail("invalid state");
        };

        match ev {
            HttpEvent::HostHeader => (
                HttpState::Headers {
                    method: method.clone(),
                    path: path.clone(),
                    has_host: true,
                    content_length: *content_length,
                    has_te: *has_te,
                },
                Vec::new(),
            ),
            HttpEvent::ContentLength(n) => {
                if *has_te || content_length.is_some() {
                    return Self::fail("conflicting CL and TE");
                }
                if *n > *max_body {
                    return Self::fail("content-length exceeds limit");
                }
                (
                    HttpState::Headers {
                        method: method.clone(),
                        path: path.clone(),
                        has_host: *has_host,
                        content_length: Some(*n),
                        has_te: false,
                    },
                    Vec::new(),
                )
            }
            HttpEvent::TransferEncoding => {
                if *has_te || content_length.is_some() {
                    return Self::fail("conflicting CL and TE");
                }
                (
                    HttpState::Headers {
                        method: method.clone(),
                        path: path.clone(),
                        has_host: *has_host,
                        content_length: None,
                        has_te: true,
                    },
                    Vec::new(),
                )
            }
            HttpEvent::EndHeaders => {
                if *has_te {
                    return Self::fail("transfer-encoding unsupported");
                }
                if !*has_host {
                    return Self::fail("missing host header");
                }
                match content_length.unwrap_or(0) {
                    0 => (
                        HttpState::Complete {
                            method: method.clone(),
                            path: path.clone(),
                            body: Vec::new(),
                        },
                        vec![HttpEffect::RespondOk(Vec::new())],
                    ),
                    cl => (
                        HttpState::Body {
                            method: method.clone(),
                            path: path.clone(),
                            content_length: cl,
                            body: Vec::with_capacity(cl),
                        },
                        Vec::new(),
                    ),
                }
            }
            _ => Self::fail("bad headers"),
        }
    }

    fn on_body(s: &HttpState, ev: &HttpEvent, _: &usize) -> (HttpState, Vec<HttpEffect>) {
        let HttpState::Body {
            method,
            path,
            content_length,
            body,
        } = s
        else {
            return Self::fail("invalid state");
        };

        let HttpEvent::BodyChunk(chunk) = ev else {
            return Self::fail("incomplete body");
        };
        if chunk.is_empty() {
            return (s.clone(), Vec::new());
        }
        let Some(total) = body
            .len()
            .checked_add(chunk.len())
            .filter(|&t| t <= *content_length)
        else {
            return Self::fail("body exceeds content-length");
        };

        let mut next_body = body.clone();
        next_body.extend_from_slice(chunk);

        if total == *content_length {
            (
                HttpState::Complete {
                    method: method.clone(),
                    path: path.clone(),
                    body: next_body.clone(),
                },
                vec![HttpEffect::RespondOk(next_body)],
            )
        } else {
            (
                HttpState::Body {
                    method: method.clone(),
                    path: path.clone(),
                    content_length: *content_length,
                    body: next_body,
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

    fn phase(s: &HttpState) -> HttpPhase {
        match s {
            HttpState::RequestLine => HttpPhase::RequestLine,
            HttpState::Headers { .. } => HttpPhase::Headers,
            HttpState::Body { .. } => HttpPhase::Body,
            HttpState::Complete { .. } => HttpPhase::Complete,
            HttpState::Error => HttpPhase::Error,
        }
    }

    fn is_terminal(s: &HttpState) -> bool {
        matches!(s, HttpState::Complete { .. } | HttpState::Error)
    }

    fn transition(s: &HttpState, ev: &HttpEvent, max_body: &usize) -> (HttpState, Vec<HttpEffect>) {
        spectre::phase_transitions!(Self::phase(s), s, ev, max_body; {
            HttpPhase::RequestLine => Self::on_request_line,
            HttpPhase::Headers     => Self::on_headers,
            HttpPhase::Body        => Self::on_body,
            terminal: HttpPhase::Complete | HttpPhase::Error,
        })
    }
}

// --- 2. TCP Connection Driver (`HttpConn`) ---

struct HttpConn {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl HttpConn {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            buf: Vec::new(),
        }
    }

    fn decode(&mut self, s: &HttpState) -> Option<HttpEvent> {
        loop {
            if let HttpState::Body {
                content_length,
                body,
                ..
            } = s
            {
                let remaining = content_length.saturating_sub(body.len());
                let take = remaining.min(self.buf.len());
                return (take > 0).then(|| HttpEvent::BodyChunk(self.buf.drain(..take).collect()));
            }

            let pos = self.buf.windows(2).position(|w| w == b"\r\n")?;
            let line = String::from_utf8_lossy(&self.buf[..pos]).into_owned();
            self.buf.drain(..pos + 2);

            match s {
                HttpState::RequestLine => {
                    let mut parts = line.split(' ');
                    return Some(
                        match (parts.next(), parts.next(), parts.next(), parts.next()) {
                            (Some(method), Some(path), Some("HTTP/1.1"), None) => {
                                HttpEvent::RequestLine {
                                    method: method.to_owned(),
                                    path: path.to_owned(),
                                }
                            }
                            _ => HttpEvent::BadSyntax,
                        },
                    );
                }
                HttpState::Headers { .. } => {
                    if line.is_empty() {
                        return Some(HttpEvent::EndHeaders);
                    }
                    let Some((k, v)) = line.split_once(':') else {
                        return Some(HttpEvent::BadSyntax);
                    };
                    match k.trim().to_ascii_lowercase().as_str() {
                        "host" => return Some(HttpEvent::HostHeader),
                        "content-length" => {
                            return Some(
                                v.trim()
                                    .parse::<usize>()
                                    .map_or(HttpEvent::BadSyntax, HttpEvent::ContentLength),
                            );
                        }
                        "transfer-encoding" => return Some(HttpEvent::TransferEncoding),
                        _ => continue,
                    }
                }
                _ => return None,
            }
        }
    }
}

impl Driver<HttpMachine> for HttpConn {
    type Error = io::Error;

    async fn next_event(&mut self, s: &HttpState) -> Option<HttpEvent> {
        loop {
            if let Some(ev) = self.decode(s) {
                return Some(ev);
            }
            let mut chunk = [0u8; 512];
            match self.stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return Some(HttpEvent::Eof),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
            }
        }
    }

    async fn handle(&mut self, fx: HttpEffect) -> io::Result<Vec<HttpEvent>> {
        let (status, payload): (&str, &[u8]) = match &fx {
            HttpEffect::RespondOk(body) => ("200 OK", if body.is_empty() { b"ok" } else { body }),
            HttpEffect::RespondBadRequest(msg) => ("400 Bad Request", msg.as_bytes()),
        };
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
            payload.len()
        );
        self.stream.write_all(head.as_bytes()).await?;
        self.stream.write_all(payload).await?;
        self.stream.shutdown().await?;
        Ok(Vec::new())
    }
}

// --- 3. Server ---

async fn serve(listener: TcpListener) -> io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let actor =
            Actor::<HttpMachine, _>::new(HttpState::RequestLine, MAX_BODY, HttpConn::new(stream));
        tokio::spawn(actor.into_future());
    }
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".into());
    let listener = TcpListener::bind(format!("127.0.0.1:{port}")).await?;
    println!("listening on http://{}", listener.local_addr()?);
    serve(listener).await
}

// --- 4. Verification & Fragmented TCP Tests ---

#[cfg(test)]
mod tests {
    use super::*;
    use spectre::verify::{Model, RuleSet, VerifyConfig, assert_verified};

    async fn roundtrip_fragmented(chunks: &[&[u8]]) -> io::Result<String> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(serve(listener));
        let mut client = TcpStream::connect(addr).await?;
        for chunk in chunks {
            client.write_all(chunk).await?;
            tokio::task::yield_now().await;
        }
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await?;
        srv.abort();
        Ok(String::from_utf8_lossy(&resp).into_owned())
    }

    #[test]
    fn verifies_http_machine_with_state_key() {
        let max_body = 4;
        let rules = RuleSet::<HttpMachine>::new()
            // 1. No CL + TE smuggling
            .invariant("no_cl_and_te", |s| match s {
                HttpState::Headers {
                    content_length: Some(_),
                    has_te: true,
                    ..
                } => Err("CL and TE both accepted"),
                _ => Ok(()),
            })
            // 2. Mandatory Host before leaving Headers to Body/Complete
            .on_exit(HttpPhase::Headers, "mandatory_host", |prev, _, next, _| {
                if matches!(next, HttpState::Body { .. } | HttpState::Complete { .. }) {
                    match prev {
                        HttpState::Headers {
                            has_host: true,
                            has_te: false,
                            ..
                        } => Ok(()),
                        _ => Err("accepted request without valid Host or with TE"),
                    }
                } else {
                    Ok(())
                }
            })
            // 3. Exact body framing
            .invariant("exact_body_framing", move |s| match s {
                HttpState::Body {
                    content_length,
                    body,
                    ..
                } if body.len() >= *content_length || *content_length > max_body => {
                    Err("body length out of bounds")
                }
                HttpState::Complete { body, .. } if body.len() > max_body => {
                    Err("completed body exceeds max_body")
                }
                _ => Ok(()),
            })
            .on_transition(
                HttpPhase::Body,
                HttpPhase::Complete,
                "complete_body_matches_cl",
                |prev, _, next, fx| match (prev, next, fx) {
                    (
                        HttpState::Body { content_length, .. },
                        HttpState::Complete { body, .. },
                        [HttpEffect::RespondOk(resp)],
                    ) if body.len() == *content_length && resp == body => Ok(()),
                    _ => Err("completed body did not match content-length"),
                },
            )
            // 4. Liveness + terminal immutability
            .can_always_reach_terminal()
            .terminal_immutable();

        let events = |s: &HttpState| match HttpMachine::phase(s) {
            HttpPhase::RequestLine => vec![
                HttpEvent::RequestLine {
                    method: "POST".into(),
                    path: "/echo".into(),
                },
                HttpEvent::BadSyntax,
            ],
            HttpPhase::Headers => vec![
                HttpEvent::HostHeader,
                HttpEvent::ContentLength(4),
                HttpEvent::ContentLength(5),
                HttpEvent::TransferEncoding,
                HttpEvent::EndHeaders,
                HttpEvent::Eof,
            ],
            HttpPhase::Body => vec![
                HttpEvent::BodyChunk(b"ab".to_vec()),
                HttpEvent::BodyChunk(b"cd".to_vec()),
                HttpEvent::BodyChunk(b"efghi".to_vec()),
                HttpEvent::Eof,
            ],
            HttpPhase::Complete | HttpPhase::Error => vec![HttpEvent::Eof],
        };

        // Project only protocol metadata + body.len(), abstracting method/path/body contents
        let model = Model::new(max_body, events, rules).state_key(|s: &HttpState| match s {
            HttpState::RequestLine => (HttpPhase::RequestLine, false, None, false, 0),
            HttpState::Headers {
                has_host,
                content_length,
                has_te,
                ..
            } => (HttpPhase::Headers, *has_host, *content_length, *has_te, 0),
            HttpState::Body {
                content_length,
                body,
                ..
            } => (
                HttpPhase::Body,
                true,
                Some(*content_length),
                false,
                body.len(),
            ),
            HttpState::Complete { body, .. } => {
                (HttpPhase::Complete, true, None, false, body.len())
            }
            HttpState::Error => (HttpPhase::Error, false, None, false, 0),
        });

        let report = assert_verified!(
            model.verify(&HttpState::RequestLine, VerifyConfig::exhaustive(10_000)),
            exhaustive
        );
        assert_eq!(report.phases_covered, 5);
    }

    #[tokio::test]
    async fn fragmented_tcp_request_and_smuggling_rejection() {
        // Send an HTTP/1.1 POST split across many tiny TCP fragments (mid-line, mid-CRLF, mid-body)
        let ok = roundtrip_fragmented(&[
            b"PO",
            b"ST /echo HTTP/1.1\r",
            b"\nHost: loc",
            b"alhost\r\nContent-Len",
            b"gth: 11\r\nX-Ignored: yes\r\n\r",
            b"\nhel",
            b"lo ",
            b"world",
        ])
        .await
        .unwrap();
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n") && ok.ends_with("\r\n\r\nhello world"));

        let bad = roundtrip_fragmented(&[
            b"POST /x HTTP/1.1\r\nHost: localhost\r\n",
            b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nworld",
        ])
        .await
        .unwrap();
        assert!(
            bad.starts_with("HTTP/1.1 400 Bad Request\r\n")
                && bad.contains("conflicting CL and TE")
        );
    }
}
