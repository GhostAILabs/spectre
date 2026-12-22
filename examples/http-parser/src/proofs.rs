use spectre_core::Machine;
use spectre_verify::{
    BfsConfig, FuzzConfig, HybridConfig, RuleSet, VerifyReport, Violation, ensure, verify_bfs,
    verify_fuzz, verify_hybrid,
};

use crate::machine::HttpParser;
use crate::types::{HttpCtx, HttpEffect, HttpEvent, HttpPhase, HttpState};

pub fn rule_set() -> RuleSet<HttpParser> {
    use HttpPhase::{Body, Complete, Error};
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
        .pre("ctx_bounds_consistent", |s, _, c| {
            let ok = s.max_headers == c.max_headers && s.max_body_bytes == c.max_body_bytes;
            ensure(ok, "state limits diverge from ctx")
        })
        .post("terminal_states_immutable", |old, _, next, fx| {
            let ok = !HttpParser::is_terminal(old) || (next == old && fx.is_empty());
            ensure(ok, "terminal state mutated")
        })
        .post("bytes_consumed_monotonic", |old, _, next, _| {
            ensure(next.bytes_consumed >= old.bytes_consumed, "bytes decreased")
        })
        .post("body_only_grows_in_body_phase", |old, _, next, _| {
            let ok = next.request.body.len() <= old.request.body.len() || old.phase() == Body;
            ensure(ok, "body grew outside Body")
        })
        .post(
            "request_ready_emitted_iff_entering_complete",
            |old, _, next, fx| {
                let n = fx
                    .iter()
                    .filter(|e| matches!(e, HttpEffect::RequestReady(_)))
                    .count();
                let ent = old.phase() != Complete && next.phase() == Complete;
                ensure(n == usize::from(ent), "RequestReady iff Complete")
            },
        )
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

pub fn bfs_events(s: &HttpState) -> Vec<HttpEvent> {
    match s.phase() {
        HttpPhase::RequestLine => evs(
            "GET /hello HTTP/1.1\nPOST /submit HTTP/1.1\nBAD REQUEST",
            &[b"ab"],
        ),
        HttpPhase::Headers => evs(
            "Host: example.com\nContent-Length: 2\nContent-Length: 4\nContent-Length: 99\nTransfer-Encoding: chunked\nMalformedHeader",
            &[b"ab"],
        ),
        HttpPhase::Body => evs("Extra: header", &[b"ab", b"cd", b"toolong"]),
        HttpPhase::Complete | HttpPhase::Error => evs("GET /again HTTP/1.1", &[b"x"]),
    }
}

pub fn fuzz_events(s: &HttpState) -> Vec<HttpEvent> {
    match s.phase() {
        HttpPhase::RequestLine => evs(
            "GET /hello HTTP/1.1\nPOST /api/v1/items HTTP/1.1\nPUT /resource/42 HTTP/1.1\nDELETE /tmp HTTP/1.1\nGET /legacy HTTP/1.0\nBAD REQUEST\n",
            &[b"early"],
        ),
        HttpPhase::Headers => evs(
            "Host: example.com\nUser-Agent: spectre-fuzz/0.1\nAccept: application/json\nX-Request-Id: abc-123\nContent-Length: 0\nContent-Length: 5\nContent-Length: 12\nContent-Length: 32\nContent-Length: 999\nContent-Length: not-a-number\nTransfer-Encoding: chunked\nMalformedHeader\n: missing-name",
            &[b"premature"],
        ),
        HttpPhase::Body => evs(
            "Unexpected: line",
            &[
                b"a",
                b"hello",
                b"1234567",
                b"0123456789abcdef",
                b"oversized-body-chunk-exceeding-limit-32bytes",
            ],
        ),
        HttpPhase::Complete | HttpPhase::Error => evs("GET /again HTTP/1.1", &[b"trailing"]),
    }
}

fn setup(h: usize, b: usize) -> (RuleSet<HttpParser>, HttpState, HttpCtx) {
    let ctx = HttpCtx {
        max_headers: h,
        max_body_bytes: b,
    };
    (rule_set(), HttpState::new(&ctx), ctx)
}
pub fn verify_parser_bfs() -> Result<VerifyReport, Violation<HttpParser>> {
    let (r, init, ctx) = setup(3, 4);
    verify_bfs(&r, init, bfs_events, &ctx, BfsConfig::new(10_000))
}
pub fn verify_parser_fuzz(seed: u64) -> Result<VerifyReport, Violation<HttpParser>> {
    let (r, init, ctx) = setup(8, 32);
    let cfg = FuzzConfig {
        seed,
        iterations: 500,
        max_steps: 24,
    };
    verify_fuzz(&r, init, fuzz_events, &ctx, cfg)
}
pub fn verify_parser_hybrid(seed: u64) -> Result<VerifyReport, Violation<HttpParser>> {
    let (r, init, ctx) = setup(8, 32);
    let fuzz = FuzzConfig {
        seed,
        iterations: 500,
        max_steps: 24,
    };
    verify_hybrid(
        &r,
        init,
        fuzz_events,
        &ctx,
        HybridConfig {
            bfs: BfsConfig::new(200),
            fuzz,
        },
    )
}
