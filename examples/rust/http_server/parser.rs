//! Pure Sans-I/O incremental HTTP/1.1 request parser state machine.
//!
//! Zero async or Tokio dependencies: models request-line, header, and Content-Length body
//! parsing over chunked byte streams, and proves CL+TE smuggling rejection, header/body bounds,
//! and exact RequestReady emission.

use spectre::verify::{
    FuzzOptions, RuleSet, VerifyConfig, VerifyReport, Violation, ensure, verify,
};
use spectre::{HasPhase, Machine, Phase};

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Phase)]
#[phase(name = HttpPhase)]
pub enum HttpStage {
    #[default]
    RequestLine,
    Headers,
    Body,
    #[terminal]
    Complete,
    #[terminal]
    Error(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HttpCtx {
    pub max_headers: usize,
    pub max_body_bytes: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct HttpRequest {
    pub method: String,
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct HttpState {
    pub stage: HttpStage,
    pub request: HttpRequest,
    pub content_length: Option<usize>,
    pub has_transfer_encoding: bool,
    pub bytes_consumed: usize,
    pub max_headers: usize,
    pub max_body_bytes: usize,
}

impl HttpState {
    pub fn new(ctx: &HttpCtx) -> Self {
        Self {
            max_headers: ctx.max_headers,
            max_body_bytes: ctx.max_body_bytes,
            ..Self::default()
        }
    }

    pub fn phase(&self) -> HttpPhase {
        self.stage.phase()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HttpEvent {
    Line(String),
    EndHeaders,
    BodyChunk(Vec<u8>),
    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpEffect {
    RequestReady(HttpRequest),
}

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

fn step(s: &mut HttpState, ev: &HttpEvent, ctx: &HttpCtx) -> Result<Vec<HttpEffect>, &'static str> {
    use HttpEvent::{BodyChunk, EndHeaders, Eof, Line};
    use HttpPhase::{Body, Complete, Error, Headers, RequestLine};
    match (s.phase(), ev) {
        (RequestLine, Line(line)) => {
            let mut p = line.split(' ');
            let (Some(m), Some(t), Some(v), None) = (p.next(), p.next(), p.next(), p.next()) else {
                return Err("malformed request line");
            };
            let ok_m = !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase());
            let ok_t = !t.is_empty()
                && (t.starts_with('/') || t == "*")
                && !t.bytes().any(|b| b.is_ascii_control() || b == b' ');
            ensure(ok_m, "invalid method")?;
            ensure(ok_t, "invalid request target")?;
            ensure(v == "HTTP/1.1", "unsupported HTTP version")?;
            (s.request.method, s.request.target, s.request.version) =
                (m.into(), t.into(), v.into());
            s.stage = HttpStage::Headers;
            Ok(Vec::new())
        }
        (Headers, Line(line)) => parse_header(s, line, ctx),
        (Headers, EndHeaders) => {
            ensure(!s.has_transfer_encoding, "Transfer-Encoding not supported")?;
            let has_host = s.request.headers.iter().any(|(k, _)| k == "host");
            ensure(has_host, "missing Host header")?;
            if s.content_length.unwrap_or(0) == 0 {
                s.stage = HttpStage::Complete;
                return Ok(vec![HttpEffect::RequestReady(s.request.clone())]);
            }
            s.stage = HttpStage::Body;
            Ok(Vec::new())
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
            ensure(len <= exp && len <= max, "body exceeds Content-Length")?;
            s.request.body.extend_from_slice(chunk);
            if s.request.body.len() == exp {
                s.stage = HttpStage::Complete;
                return Ok(vec![HttpEffect::RequestReady(s.request.clone())]);
            }
            Ok(Vec::new())
        }
        (Complete | Error, _) => Ok(Vec::new()),
        (_, Eof) => Err("unexpected EOF"),
        (RequestLine, _) => Err("expected request line"),
        (Headers, _) => Err("body chunk before end of headers"),
        (Body, _) => Err("expected body chunk"),
    }
}

fn parse_header(
    s: &mut HttpState,
    line: &str,
    ctx: &HttpCtx,
) -> Result<Vec<HttpEffect>, &'static str> {
    ensure(
        s.request.headers.len() < s.max_headers.min(ctx.max_headers),
        "too many headers",
    )?;
    let (raw_n, raw_v) = line.split_once(':').ok_or("malformed header")?;
    let ok_n = !raw_n.is_empty()
        && raw_n
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ensure(ok_n, "invalid header name")?;
    let (name, val) = (
        raw_n.to_ascii_lowercase(),
        raw_v.trim_matches(|c| c == ' ' || c == '\t'),
    );
    ensure(
        !val.bytes().any(|b| b.is_ascii_control() && b != b'\t'),
        "invalid header value",
    )?;
    match name.as_str() {
        "content-length" => {
            ensure(!s.has_transfer_encoding, "conflicting CL and TE")?;
            let digits = !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit());
            ensure(digits, "invalid CL")?;
            let cl = val.parse::<usize>().map_err(|_| "CL overflow")?;
            ensure(
                cl <= s.max_body_bytes.min(ctx.max_body_bytes),
                "CL exceeds max_body_bytes",
            )?;
            ensure(s.content_length.is_none_or(|p| p == cl), "duplicate CL")?;
            s.content_length = Some(cl);
        }
        "transfer-encoding" => {
            ensure(s.content_length.is_none(), "conflicting CL and TE")?;
            s.has_transfer_encoding = true;
        }
        _ => {}
    }
    s.request.headers.push((name, val.into()));
    Ok(Vec::new())
}

/// Incremental byte-stream framer that feeds raw chunks into [`HttpParser`].
pub struct HttpStreamParser {
    ctx: HttpCtx,
    state: HttpState,
    buf: Vec<u8>,
}

impl HttpStreamParser {
    pub fn new(ctx: HttpCtx) -> Self {
        let state = HttpState::new(&ctx);
        Self {
            ctx,
            state,
            buf: Vec::new(),
        }
    }

    pub fn state(&self) -> &HttpState {
        &self.state
    }

    pub fn is_terminal(&self) -> bool {
        HttpParser::is_terminal(&self.state)
    }

    pub fn error_reason(&self) -> Option<&'static str> {
        match self.state.stage {
            HttpStage::Error(reason) => Some(reason),
            _ => None,
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Vec<HttpEffect> {
        use HttpPhase::{Body, Headers, RequestLine};
        self.buf.extend_from_slice(bytes);
        let mut fx = Vec::new();
        while !HttpParser::is_terminal(&self.state) {
            let ev = match self.state.phase() {
                RequestLine | Headers => {
                    let Some(pos) = self.buf.windows(2).position(|w| w == b"\r\n") else {
                        break;
                    };
                    let line: Vec<u8> = self.buf.drain(..pos).collect();
                    self.buf.drain(..2);
                    match String::from_utf8(line) {
                        Ok(s) if s.is_empty() => HttpEvent::EndHeaders,
                        Ok(s) => HttpEvent::Line(s),
                        Err(_) => {
                            self.state.stage = HttpStage::Error("non-UTF-8 header");
                            break;
                        }
                    }
                }
                Body if !self.buf.is_empty() => {
                    let rem = self
                        .state
                        .content_length
                        .unwrap_or(0)
                        .saturating_sub(self.state.request.body.len());
                    let take = self.buf.len().min(rem);
                    HttpEvent::BodyChunk(self.buf.drain(..take).collect())
                }
                _ => break,
            };
            let (next, out) = HttpParser::transition(&self.state, &ev, &self.ctx);
            self.state = next;
            fx.extend(out);
        }
        fx
    }

    pub fn finish(&mut self) -> Vec<HttpEffect> {
        let (next, out) = HttpParser::transition(&self.state, &HttpEvent::Eof, &self.ctx);
        self.state = next;
        out
    }
}

pub fn rule_set(ctx: &HttpCtx) -> RuleSet<HttpParser> {
    use HttpPhase::{Body, Complete, Error};
    let max_headers = ctx.max_headers;
    let max_body_bytes = ctx.max_body_bytes;
    RuleSet::<HttpParser>::new()
        .invariant("body_within_content_length", |s| {
            let n = s.request.body.len();
            ensure(n <= s.max_body_bytes, "body exceeds max_body_bytes")?;
            match s.content_length {
                Some(cl) => ensure(n <= cl, "body exceeds Content-Length"),
                None => ensure(n == 0, "body without Content-Length"),
            }
        })
        .invariant("no_cl_and_te_smuggling", |s| {
            let bad = s.content_length.is_some() && s.has_transfer_encoding;
            ensure(s.phase() == Error || !bad, "CL and TE accepted")
        })
        .invariant("header_count_bounded", |s| {
            ensure(s.request.headers.len() <= s.max_headers, "too many headers")
        })
        .invariant("complete_has_exact_body", |s| {
            let r = &s.request;
            let ok = !r.method.is_empty() && !r.target.is_empty() && r.version == "HTTP/1.1";
            ensure(s.phase() != Complete || ok, "Complete missing req line")?;
            let exact = r.body.len() == s.content_length.unwrap_or(0);
            ensure(s.phase() != Complete || exact, "Complete body mismatch")
        })
        .pre("ctx_bounds_consistent", move |s, _| {
            let ok = s.max_headers == max_headers && s.max_body_bytes == max_body_bytes;
            ensure(ok, "state limits diverge from ctx")
        })
        .post("terminal_states_immutable", |old, _, next, fx| {
            let ok = !HttpParser::is_terminal(old) || (next == old && fx.is_empty());
            ensure(ok, "terminal mutated")
        })
        .post("bytes_consumed_monotonic", |old, _, next, _| {
            ensure(next.bytes_consumed >= old.bytes_consumed, "bytes decreased")
        })
        .post("body_only_grows_in_body_phase", |old, _, next, _| {
            let ok = next.request.body.len() <= old.request.body.len() || old.phase() == Body;
            ensure(ok, "body grew outside Body")
        })
        .post("request_ready_iff_complete", |old, _, next, fx| {
            let n = fx
                .iter()
                .filter(|e| matches!(e, HttpEffect::RequestReady(_)))
                .count();
            let ent = old.phase() != Complete && next.phase() == Complete;
            ensure(n == usize::from(ent), "RequestReady iff Complete")
        })
}

fn evs(lines: &str, chunks: &[&[u8]]) -> Vec<HttpEvent> {
    let mut v: Vec<_> = lines
        .split('\n')
        .map(|s| HttpEvent::Line(s.into()))
        .collect();
    v.extend([HttpEvent::EndHeaders, HttpEvent::Eof]);
    v.extend(chunks.iter().map(|b| HttpEvent::BodyChunk(b.to_vec())));
    v
}

fn bfs_events(s: &HttpState) -> Vec<HttpEvent> {
    use HttpPhase::*;
    match s.phase() {
        RequestLine => evs(
            "GET /hello HTTP/1.1\nPOST /submit HTTP/1.1\nBAD REQUEST",
            &[b"ab"],
        ),
        Headers => evs(
            "Host: example.com\nContent-Length: 2\nContent-Length: 4\nContent-Length: 99\nTransfer-Encoding: chunked\nMalformedHeader",
            &[b"ab"],
        ),
        Body => evs("Extra: header", &[b"ab", b"cd", b"toolong"]),
        Complete | Error => evs("GET /again HTTP/1.1", &[b"x"]),
    }
}

fn fuzz_events(s: &HttpState) -> Vec<HttpEvent> {
    use HttpPhase::*;
    match s.phase() {
        RequestLine => evs(
            "GET /hello HTTP/1.1\nPOST /api/v1/items HTTP/1.1\nPUT /resource/42 HTTP/1.1\nDELETE /tmp HTTP/1.1\nGET /legacy HTTP/1.0\nBAD REQUEST\n",
            &[b"early"],
        ),
        Headers => evs(
            "Host: example.com\nUser-Agent: spectre-fuzz/0.1\nAccept: application/json\nX-Request-Id: abc-123\nContent-Length: 0\nContent-Length: 5\nContent-Length: 12\nContent-Length: 32\nContent-Length: 999\nContent-Length: not-a-number\nTransfer-Encoding: chunked\nMalformedHeader\n: missing-name",
            &[b"premature"],
        ),
        Body => evs(
            "Unexpected: line",
            &[
                b"a",
                b"hello",
                b"1234567",
                b"0123456789abcdef",
                b"oversized-33-byte-body-chunk-here",
            ],
        ),
        Complete | Error => evs("GET /again HTTP/1.1", &[b"trailing"]),
    }
}

fn setup(h: usize, b: usize) -> (RuleSet<HttpParser>, HttpState, HttpCtx) {
    let ctx = HttpCtx {
        max_headers: h,
        max_body_bytes: b,
    };
    (rule_set(&ctx), HttpState::new(&ctx), ctx)
}

pub fn verify_parser_bfs() -> Result<VerifyReport, Violation<HttpParser>> {
    let (r, init, ctx) = setup(3, 4);
    verify(&init, &ctx, &r, bfs_events, VerifyConfig::bfs(10_000))
}

pub fn verify_parser_hybrid(seed: u64) -> Result<VerifyReport, Violation<HttpParser>> {
    let (r, init, ctx) = setup(8, 32);
    let cfg = VerifyConfig::default()
        .with_max_states(200)
        .with_fuzz(FuzzOptions {
            iterations: 500,
            max_steps: 24,
            rng_seed: seed,
        });
    verify(&init, &ctx, &r, fuzz_events, cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectre::verify::ViolationKind;

    fn parse_stream(ctx: &HttpCtx, raw: &[u8], chunk: usize) -> (HttpState, Vec<HttpEffect>) {
        let mut parser = HttpStreamParser::new(ctx.clone());
        let mut fx = Vec::new();
        for part in raw.chunks(chunk) {
            fx.extend(parser.feed(part));
        }
        fx.extend(parser.finish());
        (parser.state().clone(), fx)
    }

    #[test]
    fn parses_valid_get_and_post_incrementally() {
        let (_, _, ctx) = setup(16, 1024);
        let raw = b"GET /hello HTTP/1.1\r\nHost: example.com\r\nUser-Agent: spectre\r\n\r\n";
        let (s, fx) = parse_stream(&ctx, raw, 1);
        assert!(s.phase() == HttpPhase::Complete && HttpParser::is_terminal(&s));
        assert_eq!(s.bytes_consumed, raw.len());
        let [HttpEffect::RequestReady(r)] = fx.as_slice() else {
            panic!("no req")
        };
        assert!(r.method == "GET" && r.target == "/hello" && r.version == "HTTP/1.1");
        assert!(r.headers.len() == 2 && r.body.is_empty());

        let post = b"POST /items HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nworld";
        let (_, fx) = parse_stream(&ctx, post, 4);
        let [HttpEffect::RequestReady(r)] = fx.as_slice() else {
            panic!("no req")
        };
        assert!(r.method == "POST" && r.target == "/items" && r.body == b"world");
    }

    #[test]
    fn rejects_cl_and_te_smuggling_and_enforces_limits() {
        let (_, _, ctx) = setup(16, 1024);
        let a = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nworld";
        let b = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nworld";
        for raw in [a.as_slice(), b.as_slice()] {
            let (s, fx) = parse_stream(&ctx, raw, raw.len());
            assert!(s.phase() == HttpPhase::Error && fx.is_empty());
        }
        let (r, init, c) = setup(2, 4);
        let go = |s: &HttpState, l: &str| r.check_step(s, &HttpEvent::Line(l.into()), &c).unwrap();
        let (s, _) = go(&init, "GET / HTTP/1.1");
        let (s, _) = go(&s, "Host: a");
        let (s, _) = go(&s, "X-One: 1");
        let (s, fx) = go(&s, "X-Two: 2");
        assert!(s.phase() == HttpPhase::Error && fx.is_empty());
        let (s, _) = go(&init, "POST / HTTP/1.1");
        let (s, fx) = go(&s, "Content-Length: 5");
        assert!(s.phase() == HttpPhase::Error && fx.is_empty());
    }

    #[test]
    fn http_parser_verified_with_bfs_fuzz_and_hybrid() {
        let bfs = verify_parser_bfs().expect("BFS must pass");
        assert!(bfs.exhaustive && bfs.phases_covered == 5 && bfs.states_explored > 50);
        assert!(bfs.transitions_checked > 200);

        let (r, init, ctx) = setup(8, 32);
        let fuzz = verify(
            &init,
            &ctx,
            &r,
            fuzz_events,
            VerifyConfig::default()
                .with_max_states(0)
                .with_fuzz(FuzzOptions {
                    iterations: 500,
                    max_steps: 24,
                    rng_seed: 0x1234_5678,
                }),
        )
        .unwrap();
        assert!(!fuzz.exhaustive && fuzz.phases_covered == 5 && fuzz.transitions_checked > 500);

        let hyb = verify_parser_hybrid(0x1234_5678).unwrap();
        assert!(!hyb.exhaustive && hyb.phases_covered == 5);
        assert!(hyb.transitions_checked > fuzz.transitions_checked);
    }

    #[test]
    fn catches_violated_invariant_and_returns_shrunk_counterexample() {
        let (rules, init, ctx) = setup(8, 32);
        let broken = rules.invariant("no_completed_body_bug", |s| {
            let bad = s.phase() == HttpPhase::Complete && !s.request.body.is_empty();
            ensure(!bad, "completed request unexpectedly has a body")
        });
        let cfg = VerifyConfig::default()
            .with_max_states(5)
            .with_fuzz(FuzzOptions {
                iterations: 2_000,
                max_steps: 24,
                rng_seed: 7,
            });
        let v = verify(&init, &ctx, &broken, fuzz_events, cfg).unwrap_err();
        assert!(v.kind == ViolationKind::Invariant && v.rule == "no_completed_body_bug");
        assert!(broken.check_trace(&init, &v.trace, &ctx).is_err());
        for i in 0..v.trace.len() {
            let mut shorter = v.trace.clone();
            shorter.remove(i);
            assert!(broken.check_trace(&init, &shorter, &ctx).is_ok());
        }
    }
}
