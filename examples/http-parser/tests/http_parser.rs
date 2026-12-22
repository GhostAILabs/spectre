use http_parser::{
    HttpCtx, HttpEffect, HttpEvent, HttpParser, HttpPhase, HttpState, HttpStreamParser,
    fuzz_events, rule_set, verify_parser_bfs, verify_parser_fuzz, verify_parser_hybrid,
};
use spectre_core::Machine;
use spectre_verify::{BfsConfig, FuzzConfig, HybridConfig, ViolationKind, verify_hybrid};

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

    assert_eq!(stream.state().phase(), HttpPhase::Complete);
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

    assert_eq!(stream.state().phase(), HttpPhase::Complete);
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
    assert_eq!(s1.state().phase(), HttpPhase::Error);
    assert!(s1.effects().is_empty());

    let te_then_cl = b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nworld";
    let mut s2 = HttpStreamParser::new(ctx);
    s2.feed(te_then_cl);
    assert_eq!(s2.state().phase(), HttpPhase::Error);
    assert!(s2.effects().is_empty());
}

#[test]
fn enforces_header_and_body_limits() {
    let ctx = HttpCtx {
        max_headers: 2,
        max_body_bytes: 4,
    };
    let rules = rule_set();

    // Exceed max_headers
    let state = HttpState::new(&ctx);
    let (state, _) = rules
        .check_step(&state, &HttpEvent::Line("GET / HTTP/1.1".into()), &ctx)
        .unwrap();
    let (state, _) = rules
        .check_step(&state, &HttpEvent::Line("Host: a".into()), &ctx)
        .unwrap();
    let (state, _) = rules
        .check_step(&state, &HttpEvent::Line("X-One: 1".into()), &ctx)
        .unwrap();
    let (state, fx) = rules
        .check_step(&state, &HttpEvent::Line("X-Two: 2".into()), &ctx)
        .unwrap();
    assert_eq!(state.phase(), HttpPhase::Error);
    assert!(fx.is_empty());

    // Exceed max_body_bytes via Content-Length
    let state = HttpState::new(&ctx);
    let (state, _) = rules
        .check_step(&state, &HttpEvent::Line("POST / HTTP/1.1".into()), &ctx)
        .unwrap();
    let (state, fx) = rules
        .check_step(&state, &HttpEvent::Line("Content-Length: 5".into()), &ctx)
        .unwrap();
    assert_eq!(state.phase(), HttpPhase::Error);
    assert!(fx.is_empty());
}

#[test]
fn http_parser_verified_exhaustively_with_bfs() {
    let report = verify_parser_bfs().expect("all HTTP parser rules must hold under BFS");
    assert!(report.exhaustive, "BFS should exhaust bounded state space");
    assert_eq!(report.phases_covered, 5);
    assert!(report.states_explored > 50);
    assert!(report.transitions_checked > 200);
}

#[test]
fn http_parser_verified_with_seeded_fuzz_and_hybrid() {
    let fuzz_report =
        verify_parser_fuzz(0x1234_5678).expect("all HTTP parser rules must hold under fuzzing");
    assert!(!fuzz_report.exhaustive);
    assert_eq!(fuzz_report.phases_covered, 5);
    assert!(fuzz_report.transitions_checked > 500);

    let hybrid_report =
        verify_parser_hybrid(0x1234_5678).expect("all HTTP parser rules must hold under hybrid");
    assert!(!hybrid_report.exhaustive);
    assert_eq!(hybrid_report.phases_covered, 5);
    assert!(hybrid_report.transitions_checked > fuzz_report.transitions_checked);
}

#[test]
fn catches_violated_invariant_and_returns_shrunk_counterexample() {
    let ctx = HttpCtx {
        max_headers: 8,
        max_body_bytes: 32,
    };
    let init = HttpState::new(&ctx);

    // Deliberately add an invariant that rejects completed requests with a non-empty body
    let broken_rules = rule_set().invariant("no_completed_body_bug", |state| {
        if state.phase() == HttpPhase::Complete && !state.request.body.is_empty() {
            return Err("completed request unexpectedly has a body");
        }
        Ok(())
    });

    // Small BFS cap forces discovery in the fuzz phase, followed by automatic trace shrinking
    let cfg = HybridConfig {
        bfs: BfsConfig::new(5),
        fuzz: FuzzConfig {
            seed: 7,
            iterations: 2_000,
            max_steps: 24,
        },
    };

    let violation = verify_hybrid(&broken_rules, init.clone(), fuzz_events, &ctx, cfg)
        .expect_err("broken invariant must be caught");

    assert_eq!(violation.kind, ViolationKind::Invariant);
    assert_eq!(violation.rule, "no_completed_body_bug");
    assert!(
        broken_rules
            .check_trace(&init, &violation.trace, &ctx)
            .is_err()
    );
    // Verify the returned counterexample is 1-minimal (removing any single event stops the failure)
    for i in 0..violation.trace.len() {
        let mut shorter = violation.trace.clone();
        shorter.remove(i);
        assert!(
            broken_rules.check_trace(&init, &shorter, &ctx).is_ok(),
            "trace should be 1-minimal, but removing index {i} still failed"
        );
    }
}
