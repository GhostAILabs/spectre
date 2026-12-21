#[path = "../examples/http_parser/parser.rs"]
mod parser;

use parser::{
    HttpCtx, HttpEffect, HttpEvent, HttpParser, HttpPhase, HttpState, HttpStreamParser,
    proof_suite, verify_parser_proofs,
};
use spectre_core::Machine;

#[test]
fn parses_valid_get_request_incrementally() {
    let ctx = HttpCtx {
        max_headers: 16,
        max_body_bytes: 1024,
    };
    let raw = b"GET /hello HTTP/1.1\r\nHost: example.com\r\nUser-Agent: spectre\r\n\r\n";
    let mut stream = HttpStreamParser::new(ctx);
    for byte in raw.chunks(1) {
        stream.feed(byte);
    }
    stream.finish();

    assert_eq!(stream.state().phase, HttpPhase::Complete);
    assert!(HttpParser::is_terminal(stream.state()));
    assert_eq!(stream.state().bytes_consumed, raw.len());
    assert_eq!(stream.effects().len(), 1);

    let HttpEffect::RequestReady(req) = &stream.effects()[0];
    assert_eq!(req.method, "GET");
    assert_eq!(req.target, "/hello");
    assert_eq!(req.version, "HTTP/1.1");
    assert_eq!(
        req.headers,
        vec![
            ("host".into(), "example.com".into()),
            ("user-agent".into(), "spectre".into()),
        ]
    );
    assert!(req.body.is_empty());
}

#[test]
fn parses_valid_post_request_with_body() {
    let ctx = HttpCtx {
        max_headers: 16,
        max_body_bytes: 1024,
    };
    let raw = b"POST /items HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nworld";
    let mut stream = HttpStreamParser::new(ctx);
    for chunk in raw.chunks(4) {
        stream.feed(chunk);
    }
    stream.finish();

    assert_eq!(stream.state().phase, HttpPhase::Complete);
    assert_eq!(stream.effects().len(), 1);
    let HttpEffect::RequestReady(req) = &stream.effects()[0];
    assert_eq!(req.method, "POST");
    assert_eq!(req.target, "/items");
    assert_eq!(req.body, b"world");
}

#[test]
fn rejects_cl_and_te_smuggling_in_both_orders() {
    let ctx = HttpCtx {
        max_headers: 16,
        max_body_bytes: 1024,
    };

    let cl_then_te = b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nworld";
    let mut s1 = HttpStreamParser::new(ctx.clone());
    s1.feed(cl_then_te);
    assert_eq!(s1.state().phase, HttpPhase::Error);
    assert!(s1.effects().is_empty());

    let te_then_cl = b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nworld";
    let mut s2 = HttpStreamParser::new(ctx);
    s2.feed(te_then_cl);
    assert_eq!(s2.state().phase, HttpPhase::Error);
    assert!(s2.effects().is_empty());
}

#[test]
fn enforces_header_and_body_limits() {
    let ctx = HttpCtx {
        max_headers: 2,
        max_body_bytes: 4,
    };
    let suite = proof_suite();

    // Exceed max_headers
    let state = HttpState::new(&ctx);
    let (state, _) = suite
        .check_step(&state, &HttpEvent::Line("GET / HTTP/1.1".into()), &ctx)
        .unwrap();
    let (state, _) = suite
        .check_step(&state, &HttpEvent::Line("Host: a".into()), &ctx)
        .unwrap();
    let (state, _) = suite
        .check_step(&state, &HttpEvent::Line("X-One: 1".into()), &ctx)
        .unwrap();
    let (state, fx) = suite
        .check_step(&state, &HttpEvent::Line("X-Two: 2".into()), &ctx)
        .unwrap();
    assert_eq!(state.phase, HttpPhase::Error);
    assert!(fx.is_empty());

    // Exceed max_body_bytes via Content-Length
    let state = HttpState::new(&ctx);
    let (state, _) = suite
        .check_step(&state, &HttpEvent::Line("POST / HTTP/1.1".into()), &ctx)
        .unwrap();
    let (state, fx) = suite
        .check_step(&state, &HttpEvent::Line("Content-Length: 5".into()), &ctx)
        .unwrap();
    assert_eq!(state.phase, HttpPhase::Error);
    assert!(fx.is_empty());
}

#[test]
fn http_parser_proofs_verified_exhaustively() {
    let report = verify_parser_proofs().expect("all HTTP parser proofs must hold");
    assert!(report.exhaustive, "BFS should exhaust bounded state space");
    assert!(report.states_explored > 50);
    assert!(report.transitions_checked > 200);
}
