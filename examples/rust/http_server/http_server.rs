//! Verified HTTP/1.1 connection state machine (`Machine` + `Driver` = `Actor`).

use spectre::{Actor, Driver, Machine};
use std::{future::IntoFuture, io, mem::take};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone, PartialEq, Eq)]
enum HttpState {
    RequestLine,
    Headers(String, String, bool, Option<usize>, bool), // method, path, has_host, cl, has_te
    Body(String, String, usize, Vec<u8>),               // method, path, cl, body
    Complete(String, String, Vec<u8>),                  // method, path, body
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HttpEvent {
    RequestLine(String, String),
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
    Respond(u16, Vec<u8>),
}

struct HttpMachine;

impl Machine for HttpMachine {
    type State = HttpState;
    type Event = HttpEvent;
    type Effect = HttpEffect;
    type Ctx = usize;
    type Phase = &'static str;

    fn phase(s: &HttpState) -> &'static str {
        match s {
            HttpState::RequestLine => "request_line",
            HttpState::Headers(..) => "headers",
            HttpState::Body(..) => "body",
            HttpState::Complete(..) => "complete",
            HttpState::Error => "error",
        }
    }

    fn is_terminal(s: &HttpState) -> bool {
        matches!(s, HttpState::Complete(..) | HttpState::Error)
    }

    fn transition(s: &HttpState, ev: &HttpEvent, max: &usize) -> (HttpState, Vec<HttpEffect>) {
        use {HttpEffect::Respond, HttpEvent as E, HttpState as S};
        let bad = || (S::Error, vec![Respond(400, b"bad request".into())]);
        let ok = |b| vec![Respond(200, b)];
        let mut next = s.clone();
        match &mut next {
            S::Complete(..) | S::Error => return (next, vec![]),
            S::RequestLine => match ev {
                E::RequestLine(m, p) if (m == "GET" || m == "POST") && p.starts_with('/') => {
                    return (S::Headers(m.clone(), p.clone(), false, None, false), vec![]);
                }
                _ => return bad(),
            },
            S::Headers(m, p, host, cl, te) => match ev {
                E::HostHeader => *host = true,
                E::ContentLength(n) if !*te && cl.is_none() && n <= max => *cl = Some(*n),
                E::TransferEncoding if !*te && cl.is_none() => *te = true,
                E::EndHeaders if *host && !*te => match cl.unwrap_or(0) {
                    0 => return (S::Complete(take(m), take(p), vec![]), ok(b"ok".into())),
                    n => return (S::Body(take(m), take(p), n, Vec::with_capacity(n)), vec![]),
                },
                _ => return bad(),
            },
            S::Body(m, p, cl, body) => match ev {
                E::BodyChunk(c) if c.len() <= *cl - body.len() => {
                    body.extend_from_slice(c);
                    if body.len() == *cl {
                        let body = take(body);
                        return (S::Complete(take(m), take(p), body.clone()), ok(body));
                    }
                }
                _ => return bad(),
            },
        }
        (next, vec![])
    }
}

struct HttpConn(TcpStream, Vec<u8>);

impl Driver<HttpMachine> for HttpConn {
    type Error = io::Error;

    async fn next_event(&mut self, s: &HttpState) -> Option<HttpEvent> {
        use {HttpEvent as E, HttpState as S};
        loop {
            if let S::Body(_, _, cl, body) = s {
                let n = (*cl - body.len()).min(self.1.len());
                if n > 0 {
                    return Some(E::BodyChunk(self.1.drain(..n).collect()));
                }
            } else if let Some(pos) = self.1.windows(2).position(|w| w == b"\r\n") {
                let line = String::from_utf8_lossy(&self.1[..pos]).into_owned();
                self.1.drain(..pos + 2);
                let ev = match s {
                    S::RequestLine => match line.split(' ').collect::<Vec<_>>().as_slice() {
                        [m, u, "HTTP/1.1"] => E::RequestLine((*m).into(), (*u).into()),
                        _ => E::BadSyntax,
                    },
                    S::Headers(..) if line.is_empty() => E::EndHeaders,
                    S::Headers(..) => match line.split_once(':') {
                        Some((k, v)) => match k.trim().to_ascii_lowercase().as_str() {
                            "host" => E::HostHeader,
                            "content-length" => {
                                v.trim().parse().map_or(E::BadSyntax, E::ContentLength)
                            }
                            "transfer-encoding" => E::TransferEncoding,
                            _ => continue,
                        },
                        None => E::BadSyntax,
                    },
                    _ => return None,
                };
                return Some(ev);
            }
            let mut buf = [0u8; 512];
            match self.0.read(&mut buf).await {
                Ok(n) if n > 0 => self.1.extend_from_slice(&buf[..n]),
                _ => return Some(E::Eof),
            }
        }
    }

    async fn handle(&mut self, fx: HttpEffect) -> io::Result<Vec<HttpEvent>> {
        let HttpEffect::Respond(code, body) = fx;
        let (r, len) = (if code == 200 { "OK" } else { "Bad Request" }, body.len());
        let h = format!("HTTP/1.1 {code} {r}\r\nContent-Length: {len}\r\n\r\n");
        self.0.write_all(&[h.as_bytes(), &body].concat()).await?;
        self.0.shutdown().await.map(|()| vec![])
    }
}

async fn serve(listener: TcpListener) -> io::Result<()> {
    loop {
        let (s, _) = listener.accept().await?;
        tokio::spawn(Actor::new(HttpState::RequestLine, 1024, HttpConn(s, vec![])).into_future());
    }
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let port = std::env::var("PORT").unwrap_or("8080".into());
    serve(TcpListener::bind(format!("127.0.0.1:{port}")).await?).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectre::verify::{Model, RuleSet, VerifyConfig, assert_verified};

    #[test]
    fn verify_http_protocol() {
        use {HttpEvent::*, HttpState as S};
        let max = 4;
        let rules = RuleSet::<HttpMachine>::new()
            .invariant("no_smuggling_and_bounded_body", move |s| match s {
                S::Headers(_, _, _, Some(_), true) => Err("CL+TE"),
                S::Body(_, _, cl, b) if b.len() > *cl || *cl > max => Err("CL"),
                S::Complete(_, _, b) if b.len() > max => Err("max"),
                _ => Ok(()),
            })
            .on_exit("headers", "mandatory_host", |p, _, n, _| match (p, n) {
                (S::Headers(_, _, true, _, false), _) | (_, S::Headers(..) | S::Error) => Ok(()),
                _ => Err("missing Host or TE"),
            })
            .can_always_reach_terminal()
            .terminal_immutable();
        let h1 = [HostHeader, ContentLength(4), ContentLength(5)];
        let h2 = [TransferEncoding, EndHeaders, Eof];
        let events = |s: &S| match HttpMachine::phase(s) {
            "request_line" => vec![RequestLine("POST".into(), "/".into()), BadSyntax],
            "headers" => [h1.as_slice(), &h2].concat(),
            "body" => vec![BodyChunk(b"ab".into()), BodyChunk(b"efghi".into()), Eof],
            _ => vec![Eof],
        };
        let key = |s: &S| match s {
            S::Headers(_, _, h, c, t) => ("headers", *h, *c, *t, 0),
            S::Body(_, _, c, b) => ("body", true, Some(*c), false, b.len()),
            S::Complete(_, _, b) => ("complete", true, None, false, b.len()),
            _ => (HttpMachine::phase(s), false, None, false, 0),
        };
        let m = Model::new(max, events, rules).state_key(key);
        let cfg = VerifyConfig::exhaustive(10_000);
        let rep = assert_verified!(m.verify(&S::RequestLine, cfg), exhaustive);
        assert_eq!(rep.phases_covered, 5);
    }

    #[tokio::test]
    async fn fragmented_tcp_roundtrip() {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (addr, srv) = (ln.local_addr().unwrap(), tokio::spawn(serve(ln)));
        let mut c = TcpStream::connect(addr).await.unwrap();
        let raw = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nX-Skip: 1\r\n\r\nhello";
        for chunk in raw.chunks(5) {
            c.write_all(chunk).await.unwrap();
            tokio::task::yield_now().await;
        }
        let mut resp = vec![];
        c.read_to_end(&mut resp).await.unwrap();
        srv.abort();
        assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n") && resp.ends_with(b"\r\n\r\nhello"));
    }
}
