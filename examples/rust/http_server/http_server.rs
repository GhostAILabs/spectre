//! Verified HTTP/1.1 connection state machine (`Machine` + `Driver` = `Actor`).
//!
//! `HttpMachine` holds only `Copy` protocol metadata and is exhaustively verified;
//! `HttpConn` implements `Driver<HttpMachine>`, owns the TCP socket and payload bytes,
//! and runs one `Actor` per connection via `tokio::spawn(actor.into_future())`.

use std::future::IntoFuture;
use std::io;

use spectre::{Actor, Driver, Machine};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_BODY: usize = 1024;

// --- 1. Verified Protocol (`HttpMachine`) ---

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
enum HttpPhase {
    #[default]
    RequestLine,
    Headers,
    Body,
    Complete,
    Error,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
struct HttpState {
    phase: HttpPhase,
    has_host: bool,
    content_length: Option<usize>,
    has_te: bool,
    body_received: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum HttpEvent {
    Line(String),
    EndHeaders,
    BodyChunk(usize),
    Eof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpEffect {
    RespondOk,
    RespondBadRequest(&'static str),
}

struct HttpMachine;

impl HttpMachine {
    fn fail(mut s: HttpState, msg: &'static str) -> (HttpState, Vec<HttpEffect>) {
        s.phase = HttpPhase::Error;
        (s, vec![HttpEffect::RespondBadRequest(msg)])
    }

    fn on_request_line(s: &HttpState, ev: &HttpEvent, _: &usize) -> (HttpState, Vec<HttpEffect>) {
        let mut next = *s;
        if let HttpEvent::Line(line) = ev {
            let mut p = line.split(' ');
            if let (Some("GET" | "POST"), Some(t), Some("HTTP/1.1"), None) =
                (p.next(), p.next(), p.next(), p.next())
                && t.starts_with('/')
            {
                next.phase = HttpPhase::Headers;
                return (next, Vec::new());
            }
            return Self::fail(next, "bad request line");
        }
        Self::fail(next, "bad request")
    }

    fn on_headers(s: &HttpState, ev: &HttpEvent, max_body: &usize) -> (HttpState, Vec<HttpEffect>) {
        let mut next = *s;
        match ev {
            HttpEvent::Line(line) => {
                let Some((k, v)) = line.split_once(':') else {
                    return Self::fail(next, "malformed header");
                };
                match k.trim().to_ascii_lowercase().as_str() {
                    "host" => next.has_host = true,
                    "content-length" if !next.has_te && next.content_length.is_none() => {
                        match v.trim().parse::<usize>() {
                            Ok(n) if n <= *max_body => next.content_length = Some(n),
                            _ => return Self::fail(next, "invalid content-length"),
                        }
                    }
                    "content-length" | "transfer-encoding" => {
                        if next.has_te || next.content_length.is_some() {
                            return Self::fail(next, "conflicting CL and TE");
                        }
                        next.has_te = true;
                    }
                    _ => {}
                }
                (next, Vec::new())
            }
            HttpEvent::EndHeaders if !next.has_te && next.has_host => {
                if next.content_length.unwrap_or(0) == 0 {
                    next.phase = HttpPhase::Complete;
                    (next, vec![HttpEffect::RespondOk])
                } else {
                    next.phase = HttpPhase::Body;
                    (next, Vec::new())
                }
            }
            _ => Self::fail(next, "bad request"),
        }
    }

    fn on_body(s: &HttpState, ev: &HttpEvent, _: &usize) -> (HttpState, Vec<HttpEffect>) {
        let mut next = *s;
        let HttpEvent::BodyChunk(n) = *ev else {
            return Self::fail(next, "bad request");
        };
        let want = next.content_length.unwrap_or(0);
        let Some(total) = next.body_received.checked_add(n).filter(|&t| t <= want) else {
            return Self::fail(next, "body exceeds content-length");
        };
        next.body_received = total;
        if total == want {
            next.phase = HttpPhase::Complete;
            return (next, vec![HttpEffect::RespondOk]);
        }
        (next, Vec::new())
    }
}

impl Machine for HttpMachine {
    type State = HttpState;
    type Event = HttpEvent;
    type Effect = HttpEffect;
    type Ctx = usize;
    type Phase = HttpPhase;

    fn phase(s: &HttpState) -> HttpPhase {
        s.phase
    }
    fn is_terminal(s: &HttpState) -> bool {
        matches!(s.phase, HttpPhase::Complete | HttpPhase::Error)
    }
    fn transition(s: &HttpState, ev: &HttpEvent, max_body: &usize) -> (HttpState, Vec<HttpEffect>) {
        spectre::phase_transitions!(s.phase, s, ev, max_body; {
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
    body: Vec<u8>,
}

impl HttpConn {
    fn decode(&mut self, s: &HttpState) -> Option<HttpEvent> {
        if s.phase == HttpPhase::Body {
            let cl = s.content_length.unwrap_or(0);
            let take = cl.saturating_sub(s.body_received).min(self.buf.len());
            self.body.extend(self.buf.drain(..take));
            return (take > 0).then_some(HttpEvent::BodyChunk(take));
        }
        let pos = self.buf.windows(2).position(|w| w == b"\r\n")?;
        let line = String::from_utf8_lossy(&self.buf[..pos]).into_owned();
        self.buf.drain(..pos + 2);
        Some(if line.is_empty() {
            HttpEvent::EndHeaders
        } else {
            HttpEvent::Line(line)
        })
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
        let ok = if self.body.is_empty() {
            &b"ok"[..]
        } else {
            &self.body
        };
        let (status, payload) = match fx {
            HttpEffect::RespondOk => ("200 OK", ok),
            HttpEffect::RespondBadRequest(msg) => ("400 Bad Request", msg.as_bytes()),
        };
        let len = payload.len();
        let head = format!("HTTP/1.1 {status}\r\nContent-Length: {len}\r\n\r\n");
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
        let conn = HttpConn {
            stream,
            buf: Vec::new(),
            body: Vec::new(),
        };
        let actor = Actor::<HttpMachine, _>::new(HttpState::default(), MAX_BODY, conn);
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

// --- 4. Verification & Loopback Tests ---

#[cfg(test)]
mod tests {
    use super::*;
    use spectre::verify::{Model, RuleSet, VerifyConfig, assert_verified};

    async fn roundtrip(wire: &[u8]) -> io::Result<String> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(serve(listener));
        let mut client = TcpStream::connect(addr).await?;
        client.write_all(wire).await?;
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await?;
        srv.abort();
        Ok(String::from_utf8_lossy(&resp).into_owned())
    }

    #[test]
    fn verifies_http_machine() {
        let max_body = 4;
        let rules = RuleSet::<HttpMachine>::new()
            .invariant("no_cl_and_te", |s| {
                (!(s.content_length.is_some() && s.has_te))
                    .then_some(())
                    .ok_or("CL and TE both accepted")
            })
            .invariant("body_bound", move |s| {
                (s.body_received <= s.content_length.unwrap_or(0) && s.body_received <= max_body)
                    .then_some(())
                    .ok_or("body exceeds content-length")
            })
            .post("respond_only_on_terminal", |_, _, next, fx| {
                match (next.phase, fx) {
                    (HttpPhase::Complete, [HttpEffect::RespondOk])
                        if next.has_host && !next.has_te =>
                    {
                        Ok(())
                    }
                    (HttpPhase::Error, [HttpEffect::RespondBadRequest(_)]) | (_, []) => Ok(()),
                    _ => Err("invalid response effect"),
                }
            })
            .terminal_immutable();

        let line = |s: &str| HttpEvent::Line(s.into());
        let events = |s: &HttpState| match s.phase {
            HttpPhase::RequestLine => vec![line("POST /echo HTTP/1.1"), line("BAD")],
            HttpPhase::Headers => vec![
                line("Host: localhost"),
                line("Content-Length: 4"),
                line("Transfer-Encoding: chunked"),
                HttpEvent::EndHeaders,
            ],
            HttpPhase::Body => vec![
                HttpEvent::BodyChunk(2),
                HttpEvent::BodyChunk(5),
                HttpEvent::Eof,
            ],
            HttpPhase::Complete | HttpPhase::Error => vec![HttpEvent::Eof],
        };

        let model = Model::new(max_body, events, rules);
        assert_verified!(
            model.verify(&HttpState::default(), VerifyConfig::exhaustive(10_000)),
            exhaustive
        );
    }

    #[tokio::test]
    async fn tcp_roundtrip_and_smuggling_rejection() {
        let ok =
            roundtrip(b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nhello")
                .await
                .unwrap();
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n") && ok.ends_with("\r\n\r\nhello"));

        let bad = roundtrip(
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nworld",
        )
        .await
        .unwrap();
        assert!(
            bad.starts_with("HTTP/1.1 400 Bad Request\r\n")
                && bad.contains("conflicting CL and TE")
        );
    }
}
