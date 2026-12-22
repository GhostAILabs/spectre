use spectre_core::Machine;
use spectre_verify::{
    BfsConfig, FuzzConfig, HybridConfig, RuleSet, VerifyReport, Violation, verify_bfs, verify_fuzz,
    verify_hybrid,
};

use crate::machine::HttpParser;
use crate::types::{HttpCtx, HttpEffect, HttpEvent, HttpPhase, HttpState};

/// Build the full [`RuleSet`] for [`HttpParser`].
#[must_use]
pub fn rule_set() -> RuleSet<HttpParser> {
    RuleSet::<HttpParser>::new()
        // Invariants
        .invariant("body_within_content_length", |state| {
            if state.body.len() > state.max_body_bytes {
                return Err("body exceeds max_body_bytes");
            }
            match state.content_length {
                Some(cl) if state.body.len() > cl => Err("body exceeds Content-Length"),
                None if !state.body.is_empty() => Err("body present without Content-Length"),
                _ => Ok(()),
            }
        })
        .invariant("no_cl_and_te_smuggling", |state| {
            if state.phase != HttpPhase::Error
                && state.content_length.is_some()
                && state.has_transfer_encoding
            {
                return Err("both Content-Length and Transfer-Encoding accepted");
            }
            Ok(())
        })
        .invariant("header_count_bounded", |state| {
            if state.headers.len() > state.max_headers {
                return Err("header count exceeds max_headers");
            }
            Ok(())
        })
        .invariant("complete_has_exact_body", |state| {
            if state.phase == HttpPhase::Complete {
                let has_req_line = state.method.as_deref().is_some_and(|m| !m.is_empty())
                    && state.target.as_deref().is_some_and(|t| !t.is_empty())
                    && state.version.as_deref() == Some("HTTP/1.1");
                if !has_req_line {
                    return Err("Complete state missing request line fields");
                }
                let expected = state.content_length.unwrap_or(0);
                if state.body.len() != expected {
                    return Err("Complete state body length does not match Content-Length");
                }
            }
            Ok(())
        })
        // Pre-condition
        .pre_condition("ctx_bounds_consistent", |state, _event, ctx| {
            if state.max_headers != ctx.max_headers || state.max_body_bytes != ctx.max_body_bytes {
                return Err("state limits diverge from context limits");
            }
            Ok(())
        })
        // Post-conditions
        .post_condition("terminal_states_immutable", |old, _event, next, effects| {
            if HttpParser::is_terminal(old) && (next != old || !effects.is_empty()) {
                return Err("terminal state mutated or emitted effects");
            }
            Ok(())
        })
        .post_condition("bytes_consumed_monotonic", |old, _event, next, _effects| {
            if next.bytes_consumed < old.bytes_consumed {
                return Err("bytes_consumed decreased");
            }
            Ok(())
        })
        .post_condition(
            "body_only_grows_in_body_phase",
            |old, _event, next, _effects| {
                if next.body.len() > old.body.len() && old.phase != HttpPhase::Body {
                    return Err("body grew outside Body phase");
                }
                Ok(())
            },
        )
        .post_condition(
            "request_ready_emitted_iff_entering_complete",
            |old, _event, next, effects| {
                let ready_count = effects
                    .iter()
                    .filter(|e| matches!(e, HttpEffect::RequestReady(_)))
                    .count();
                let entered_complete =
                    old.phase != HttpPhase::Complete && next.phase == HttpPhase::Complete;
                if entered_complete {
                    if ready_count != 1 {
                        return Err("entering Complete must emit exactly one RequestReady");
                    }
                } else if ready_count != 0 {
                    return Err("RequestReady emitted without entering Complete");
                }
                Ok(())
            },
        )
}

/// Bounded HTTP parser event grammar for exhaustive BFS verification.
#[must_use]
pub fn bfs_events(state: &HttpState) -> Vec<HttpEvent> {
    match state.phase {
        HttpPhase::RequestLine => vec![
            HttpEvent::Line("GET /hello HTTP/1.1".into()),
            HttpEvent::Line("POST /submit HTTP/1.1".into()),
            HttpEvent::Line("BAD REQUEST".into()),
            HttpEvent::EndHeaders,
            HttpEvent::BodyChunk(b"ab".to_vec()),
            HttpEvent::Eof,
        ],
        HttpPhase::Headers => vec![
            HttpEvent::Line("Host: example.com".into()),
            HttpEvent::Line("Content-Length: 2".into()),
            HttpEvent::Line("Content-Length: 4".into()),
            HttpEvent::Line("Content-Length: 99".into()),
            HttpEvent::Line("Transfer-Encoding: chunked".into()),
            HttpEvent::Line("MalformedHeader".into()),
            HttpEvent::EndHeaders,
            HttpEvent::BodyChunk(b"ab".to_vec()),
            HttpEvent::Eof,
        ],
        HttpPhase::Body => vec![
            HttpEvent::BodyChunk(b"ab".to_vec()),
            HttpEvent::BodyChunk(b"cd".to_vec()),
            HttpEvent::BodyChunk(b"toolong".to_vec()),
            HttpEvent::Line("Extra: header".into()),
            HttpEvent::EndHeaders,
            HttpEvent::Eof,
        ],
        HttpPhase::Complete | HttpPhase::Error => vec![
            HttpEvent::Line("GET /again HTTP/1.1".into()),
            HttpEvent::EndHeaders,
            HttpEvent::BodyChunk(b"x".to_vec()),
            HttpEvent::Eof,
        ],
    }
}

/// Richer HTTP parser event grammar for seeded coverage-guided fuzzing.
#[must_use]
pub fn fuzz_events(state: &HttpState) -> Vec<HttpEvent> {
    match state.phase {
        HttpPhase::RequestLine => vec![
            HttpEvent::Line("GET /hello HTTP/1.1".into()),
            HttpEvent::Line("POST /api/v1/items HTTP/1.1".into()),
            HttpEvent::Line("PUT /resource/42 HTTP/1.1".into()),
            HttpEvent::Line("DELETE /tmp HTTP/1.1".into()),
            HttpEvent::Line("GET /legacy HTTP/1.0".into()),
            HttpEvent::Line("BAD REQUEST".into()),
            HttpEvent::Line(String::new()),
            HttpEvent::EndHeaders,
            HttpEvent::BodyChunk(b"early".to_vec()),
            HttpEvent::Eof,
        ],
        HttpPhase::Headers => vec![
            HttpEvent::Line("Host: example.com".into()),
            HttpEvent::Line("User-Agent: spectre-fuzz/0.1".into()),
            HttpEvent::Line("Accept: application/json".into()),
            HttpEvent::Line("X-Request-Id: abc-123".into()),
            HttpEvent::Line("Content-Length: 0".into()),
            HttpEvent::Line("Content-Length: 5".into()),
            HttpEvent::Line("Content-Length: 12".into()),
            HttpEvent::Line("Content-Length: 32".into()),
            HttpEvent::Line("Content-Length: 999".into()),
            HttpEvent::Line("Content-Length: not-a-number".into()),
            HttpEvent::Line("Transfer-Encoding: chunked".into()),
            HttpEvent::Line("MalformedHeader".into()),
            HttpEvent::Line(": missing-name".into()),
            HttpEvent::EndHeaders,
            HttpEvent::BodyChunk(b"premature".to_vec()),
            HttpEvent::Eof,
        ],
        HttpPhase::Body => vec![
            HttpEvent::BodyChunk(b"a".to_vec()),
            HttpEvent::BodyChunk(b"hello".to_vec()),
            HttpEvent::BodyChunk(b"1234567".to_vec()),
            HttpEvent::BodyChunk(b"0123456789abcdef".to_vec()),
            HttpEvent::BodyChunk(b"oversized-body-chunk-exceeding-limit-32bytes".to_vec()),
            HttpEvent::Line("Unexpected: line".into()),
            HttpEvent::EndHeaders,
            HttpEvent::Eof,
        ],
        HttpPhase::Complete | HttpPhase::Error => vec![
            HttpEvent::Line("GET /again HTTP/1.1".into()),
            HttpEvent::EndHeaders,
            HttpEvent::BodyChunk(b"trailing".to_vec()),
            HttpEvent::Eof,
        ],
    }
}

/// Run exhaustive bounded BFS verification over [`HttpParser`].
pub fn verify_parser_bfs() -> Result<VerifyReport, Violation<HttpParser>> {
    let ctx = HttpCtx {
        max_headers: 3,
        max_body_bytes: 4,
    };
    let init = HttpState::new(&ctx);

    verify_bfs(&rule_set(), init, bfs_events, &ctx, BfsConfig::new(10_000))
}

/// Run deterministic seeded coverage-guided fuzzing over [`HttpParser`].
pub fn verify_parser_fuzz(seed: u64) -> Result<VerifyReport, Violation<HttpParser>> {
    let ctx = HttpCtx {
        max_headers: 8,
        max_body_bytes: 32,
    };
    let init = HttpState::new(&ctx);
    let config = FuzzConfig {
        seed,
        iterations: 500,
        max_steps: 24,
    };

    verify_fuzz(&rule_set(), init, fuzz_events, &ctx, config)
}

/// Run hybrid verification (bounded BFS + seeded coverage-guided fuzzing) over [`HttpParser`].
pub fn verify_parser_hybrid(seed: u64) -> Result<VerifyReport, Violation<HttpParser>> {
    let ctx = HttpCtx {
        max_headers: 8,
        max_body_bytes: 32,
    };
    let init = HttpState::new(&ctx);
    let config = HybridConfig {
        bfs: BfsConfig::new(200),
        fuzz: FuzzConfig {
            seed,
            iterations: 500,
            max_steps: 24,
        },
    };

    verify_hybrid(&rule_set(), init, fuzz_events, &ctx, config)
}
