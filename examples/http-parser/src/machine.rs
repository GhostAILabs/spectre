use spectre_core::{HasPhase, Machine};

use crate::types::{HttpCtx, HttpEffect, HttpEvent, HttpPhase, HttpStage, HttpState};

pub struct HttpParser;

impl Machine for HttpParser {
    type State = HttpState;
    type Event = HttpEvent;
    type Effect = HttpEffect;
    type Ctx = HttpCtx;
    type Phase = HttpPhase;

    fn transition(s: &HttpState, ev: &HttpEvent, ctx: &HttpCtx) -> (HttpState, Vec<HttpEffect>) {
        if s.stage.is_terminal() {
            return (s.clone(), Vec::new());
        }
        let mut next = s.clone();
        next.bytes_consumed += match ev {
            HttpEvent::Line(l) => l.len() + 2,
            HttpEvent::EndHeaders => 2,
            HttpEvent::BodyChunk(c) => c.len(),
            HttpEvent::Eof => 0,
        };
        match step(&mut next, ev, ctx) {
            Ok(fx) => (next, fx),
            Err(r) => {
                next.stage = HttpStage::Error(r);
                (next, Vec::new())
            }
        }
    }

    fn phase(s: &HttpState) -> HttpPhase {
        s.stage.phase()
    }
    fn is_terminal(s: &HttpState) -> bool {
        s.stage.is_terminal()
    }
}

fn req(ok: bool, msg: &'static str) -> Result<(), &'static str> {
    if ok { Ok(()) } else { Err(msg) }
}

fn step(s: &mut HttpState, ev: &HttpEvent, ctx: &HttpCtx) -> Result<Vec<HttpEffect>, &'static str> {
    use HttpEvent::{BodyChunk, EndHeaders, Eof, Line};
    use HttpPhase::{Body, Complete, Error, Headers, RequestLine};
    match (s.phase(), ev) {
        (RequestLine, Line(line)) => {
            let mut p = line.split(' ');
            let (Some(m), Some(t), Some(v), None) = (p.next(), p.next(), p.next(), p.next()) else {
                return Err("malformed request line");
            };
            req(
                !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase()),
                "invalid method",
            )?;
            let ok_t = !t.is_empty()
                && (t.starts_with('/') || t == "*")
                && !t.bytes().any(|b| b.is_ascii_control() || b == b' ');
            req(ok_t, "invalid request target")?;
            req(v == "HTTP/1.1", "unsupported HTTP version")?;
            (s.request.method, s.request.target, s.request.version) =
                (m.into(), t.into(), v.into());
            s.stage = HttpStage::Headers;
            Ok(Vec::new())
        }
        (Headers, Line(line)) => parse_header(s, line, ctx),
        (Headers, EndHeaders) => {
            req(!s.has_transfer_encoding, "Transfer-Encoding not supported")?;
            req(
                s.request.headers.iter().any(|(k, _)| k == "host"),
                "missing Host header",
            )?;
            if s.content_length.unwrap_or(0) == 0 {
                s.stage = HttpStage::Complete;
                Ok(vec![HttpEffect::RequestReady(s.request.clone())])
            } else {
                s.stage = HttpStage::Body;
                Ok(Vec::new())
            }
        }
        (Body, BodyChunk(chunk)) => {
            let exp = s.content_length.unwrap_or(0);
            let len = s
                .request
                .body
                .len()
                .checked_add(chunk.len())
                .ok_or("body overflow")?;
            let max = s.max_body_bytes.min(ctx.max_body_bytes);
            req(len <= exp && len <= max, "body exceeds Content-Length")?;
            s.request.body.extend_from_slice(chunk);
            if s.request.body.len() == exp {
                s.stage = HttpStage::Complete;
                Ok(vec![HttpEffect::RequestReady(s.request.clone())])
            } else {
                Ok(Vec::new())
            }
        }
        (RequestLine, Eof) => Err("unexpected EOF before request line"),
        (RequestLine, _) => Err("expected HTTP request line"),
        (Headers, Eof) => Err("unexpected EOF while reading headers"),
        (Headers, BodyChunk(_)) => Err("body chunk before end of headers"),
        (Body, Eof) => Err("unexpected EOF before body complete"),
        (Body, _) => Err("expected body chunk"),
        (Complete | Error, _) => Ok(Vec::new()),
    }
}

fn parse_header(
    s: &mut HttpState,
    line: &str,
    ctx: &HttpCtx,
) -> Result<Vec<HttpEffect>, &'static str> {
    let max_h = s.max_headers.min(ctx.max_headers);
    req(
        s.request.headers.len() < max_h,
        "header count exceeds max_headers",
    )?;
    let (raw_n, raw_v) = line.split_once(':').ok_or("malformed header line")?;
    let ok_n = !raw_n.is_empty()
        && raw_n
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    req(ok_n, "invalid header name")?;
    let name = raw_n.to_ascii_lowercase();
    let val = raw_v.trim_matches(|c| c == ' ' || c == '\t');
    req(
        !val.bytes().any(|b| b.is_ascii_control() && b != b'\t'),
        "invalid header value",
    )?;

    match name.as_str() {
        "content-length" => {
            req(!s.has_transfer_encoding, "conflicting CL and TE")?;
            req(
                !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()),
                "invalid CL",
            )?;
            let cl = val
                .parse::<usize>()
                .map_err(|_| "Content-Length overflow")?;
            let max_b = s.max_body_bytes.min(ctx.max_body_bytes);
            req(cl <= max_b, "Content-Length exceeds max_body_bytes")?;
            req(
                s.content_length.is_none_or(|p| p == cl),
                "conflicting duplicate CL",
            )?;
            s.content_length = Some(cl);
        }
        "transfer-encoding" => {
            req(s.content_length.is_none(), "conflicting CL and TE")?;
            s.has_transfer_encoding = true;
        }
        _ => {}
    }
    s.request.headers.push((name, val.into()));
    Ok(Vec::new())
}
