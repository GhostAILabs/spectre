//! Verified HTTP/1.1 connection state machine driving a loopback Tokio TCP server.

use std::io;
use std::sync::Arc;

use spectre::verify::{Model, RuleSet, VerifyConfig, assert_verified};
use spectre::{Driver, HasPhase, Machine, Phase};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Phase)]
#[phase(name = HttpPhase)]
enum Stage {
    #[default]
    RequestLine,
    Headers,
    Body,
    #[terminal]
    Complete,
    #[terminal]
    Error,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct HttpState {
    stage: Stage,
    has_host: bool,
    content_length: Option<usize>,
    has_te: bool,
    body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum HttpEvent {
    Line(String),
    EndHeaders,
    BodyChunk(Vec<u8>),
    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HttpEffect {
    Respond(u16, Vec<u8>),
}

struct HttpMachine;

impl HttpMachine {
    fn fail(mut state: HttpState, msg: &str) -> (HttpState, Vec<HttpEffect>) {
        state.stage = Stage::Error;
        (
            state,
            vec![HttpEffect::Respond(400, msg.as_bytes().to_vec())],
        )
    }

    fn on_request_line(
        s: &HttpState,
        ev: &HttpEvent,
        _max_body: &usize,
    ) -> (HttpState, Vec<HttpEffect>) {
        let mut next = s.clone();
        match ev {
            HttpEvent::Line(line) => {
                let mut p = line.split(' ');
                match (p.next(), p.next(), p.next(), p.next()) {
                    (Some("GET" | "POST"), Some(t), Some("HTTP/1.1"), None)
                        if t.starts_with('/') =>
                    {
                        next.stage = Stage::Headers;
                        (next, Vec::new())
                    }
                    _ => Self::fail(next, "bad request line"),
                }
            }
            _ => Self::fail(next, "bad request"),
        }
    }

    fn on_headers(s: &HttpState, ev: &HttpEvent, max_body: &usize) -> (HttpState, Vec<HttpEffect>) {
        let mut next = s.clone();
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
                    next.stage = Stage::Complete;
                    (next, vec![HttpEffect::Respond(200, b"ok".to_vec())])
                } else {
                    next.stage = Stage::Body;
                    (next, Vec::new())
                }
            }
            _ => Self::fail(next, "bad request"),
        }
    }

    fn on_body(s: &HttpState, ev: &HttpEvent, _max_body: &usize) -> (HttpState, Vec<HttpEffect>) {
        let mut next = s.clone();
        match ev {
            HttpEvent::BodyChunk(chunk) => {
                let want = next.content_length.unwrap_or(0);
                if next.body.len() + chunk.len() > want {
                    return Self::fail(next, "body exceeds content-length");
                }
                next.body.extend_from_slice(chunk);
                if next.body.len() == want {
                    let body = next.body.clone();
                    next.stage = Stage::Complete;
                    return (next, vec![HttpEffect::Respond(200, body)]);
                }
                (next, Vec::new())
            }
            _ => Self::fail(next, "bad request"),
        }
    }
}

impl Machine for HttpMachine {
    type State = HttpState;
    type Event = HttpEvent;
    type Effect = HttpEffect;
    type Ctx = usize; // max body bytes
    type Phase = HttpPhase;

    fn phase(s: &HttpState) -> HttpPhase {
        s.stage.phase()
    }

    fn is_terminal(s: &HttpState) -> bool {
        s.stage.is_terminal()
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

fn verify_http() {
    let max_body = 4;
    let rules = RuleSet::<HttpMachine>::new()
        .invariant("no_cl_and_te", |s| {
            if s.content_length.is_some() && s.has_te {
                Err("CL and TE both accepted")
            } else {
                Ok(())
            }
        })
        .invariant("body_bound", move |s| {
            if s.body.len() > max_body {
                Err("body exceeds limit")
            } else {
                Ok(())
            }
        })
        .post("respond_only_on_terminal", |_, _, next, fx| {
            match (next.stage.phase(), fx) {
                (HttpPhase::Complete, [HttpEffect::Respond(200, _)]) if next.has_host => Ok(()),
                (HttpPhase::Error, [HttpEffect::Respond(400, _)]) | (_, []) => Ok(()),
                _ => Err("invalid response effect"),
            }
        })
        .terminal_immutable();

    let events = |s: &HttpState| match s.stage.phase() {
        HttpPhase::RequestLine => vec![
            HttpEvent::Line("POST /echo HTTP/1.1".into()),
            HttpEvent::Line("BAD".into()),
        ],
        HttpPhase::Headers => vec![
            HttpEvent::Line("Host: localhost".into()),
            HttpEvent::Line("Content-Length: 4".into()),
            HttpEvent::Line("Transfer-Encoding: chunked".into()),
            HttpEvent::EndHeaders,
        ],
        HttpPhase::Body => vec![HttpEvent::BodyChunk(b"hi".into()), HttpEvent::Eof],
        HttpPhase::Complete | HttpPhase::Error => vec![HttpEvent::Eof],
    };

    let model = Model::new(max_body, events, rules);
    assert_verified!(
        model.verify(&HttpState::default(), VerifyConfig::exhaustive(10_000)),
        exhaustive
    );
}

fn next_event(s: &HttpState, buf: &mut Vec<u8>) -> Option<HttpEvent> {
    if s.stage.phase() == HttpPhase::Body {
        let take = s
            .content_length
            .unwrap_or(0)
            .saturating_sub(s.body.len())
            .min(buf.len());
        return (take > 0).then(|| HttpEvent::BodyChunk(buf.drain(..take).collect()));
    }
    let pos = buf.windows(2).position(|w| w == b"\r\n")?;
    let line: Vec<u8> = buf.drain(..pos).collect();
    buf.drain(..2);
    Some(if line.is_empty() {
        HttpEvent::EndHeaders
    } else {
        HttpEvent::Line(String::from_utf8_lossy(&line).into_owned())
    })
}

async fn handle_connection(stream: TcpStream, max_body: usize) -> io::Result<()> {
    let (mut reader, writer) = stream.into_split();
    let writer = Arc::new(Mutex::new(writer));
    let mut driver = Driver::<HttpMachine>::new(HttpState::default(), max_body);
    let (mut buf, mut chunk) = (Vec::new(), [0u8; 512]);

    let respond = |HttpEffect::Respond(code, body)| {
        let w = Arc::clone(&writer);
        async move {
            let status = if code == 200 {
                "200 OK"
            } else {
                "400 Bad Request"
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let mut g = w.lock().await;
            g.write_all(head.as_bytes()).await?;
            g.write_all(&body).await?;
            g.shutdown().await?;
            Ok::<_, io::Error>(Vec::new())
        }
    };

    while !driver.is_terminal() {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            driver.run_async(HttpEvent::Eof, respond).await?;
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        while !driver.is_terminal() {
            let Some(ev) = next_event(driver.state(), &mut buf) else {
                break;
            };
            driver.run_async(ev, respond).await?;
        }
    }
    Ok(())
}

async fn roundtrip(wire: &[u8]) -> io::Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv =
        tokio::spawn(async move { handle_connection(listener.accept().await?.0, 1024).await });
    let mut client = TcpStream::connect(addr).await?;
    client.write_all(wire).await?;
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await?;
    srv.await.unwrap()?;
    Ok(String::from_utf8_lossy(&resp).into_owned())
}

#[tokio::main]
async fn main() -> io::Result<()> {
    verify_http();
    let req = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 13\r\n\r\nhello spectre";
    let resp = roundtrip(req).await?;
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n") && resp.ends_with("\r\n\r\nhello spectre"));
    println!("verified HttpMachine (exhaustive) and completed loopback TCP roundtrip");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_http_machine() {
        verify_http();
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
