use spectre_core::Machine;

use crate::types::{HttpCtx, HttpEffect, HttpEvent, HttpPhase, HttpState};

pub struct HttpParser;

impl Machine for HttpParser {
    type State = HttpState;
    type Event = HttpEvent;
    type Effect = HttpEffect;
    type Ctx = HttpCtx;
    type Phase = HttpPhase;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        if Self::is_terminal(state) {
            return (state.clone(), Vec::new());
        }

        let mut next = state.clone();
        match event {
            HttpEvent::Line(line) => next.bytes_consumed += line.len() + 2,
            HttpEvent::EndHeaders => next.bytes_consumed += 2,
            HttpEvent::BodyChunk(chunk) => next.bytes_consumed += chunk.len(),
            HttpEvent::Eof => {}
        }

        match (state.phase, event) {
            (HttpPhase::RequestLine, HttpEvent::Line(line)) => parse_request_line(next, line),
            (HttpPhase::RequestLine, HttpEvent::Eof) => {
                next.into_error("unexpected EOF before request line")
            }
            (HttpPhase::RequestLine, _) => next.into_error("expected HTTP request line"),

            (HttpPhase::Headers, HttpEvent::Line(line)) => parse_header_line(next, line, ctx),
            (HttpPhase::Headers, HttpEvent::EndHeaders) => finish_headers(next),
            (HttpPhase::Headers, HttpEvent::Eof) => {
                next.into_error("unexpected EOF while reading headers")
            }
            (HttpPhase::Headers, HttpEvent::BodyChunk(_)) => {
                next.into_error("unexpected body chunk before end of headers")
            }

            (HttpPhase::Body, HttpEvent::BodyChunk(chunk)) => consume_body_chunk(next, chunk, ctx),
            (HttpPhase::Body, HttpEvent::Eof) => {
                next.into_error("unexpected EOF before body complete")
            }
            (HttpPhase::Body, _) => next.into_error("expected body chunk"),

            (HttpPhase::Complete | HttpPhase::Error, _) => (state.clone(), Vec::new()),
        }
    }

    fn phase(state: &Self::State) -> Self::Phase {
        state.phase
    }

    fn is_terminal(state: &Self::State) -> bool {
        matches!(state.phase, HttpPhase::Complete | HttpPhase::Error)
    }
}

fn parse_request_line(mut state: HttpState, line: &str) -> (HttpState, Vec<HttpEffect>) {
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return state.into_error("malformed request line");
    };

    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return state.into_error("invalid HTTP method");
    }
    if target.is_empty()
        || (!target.starts_with('/') && target != "*")
        || target.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return state.into_error("invalid request target");
    }
    if version != "HTTP/1.1" {
        return state.into_error("unsupported HTTP version");
    }

    state.method = Some(method.to_string());
    state.target = Some(target.to_string());
    state.version = Some(version.to_string());
    state.phase = HttpPhase::Headers;
    (state, Vec::new())
}

fn parse_header_line(
    mut state: HttpState,
    line: &str,
    ctx: &HttpCtx,
) -> (HttpState, Vec<HttpEffect>) {
    let max_headers = state.max_headers.min(ctx.max_headers);
    if state.headers.len() >= max_headers {
        return state.into_error("header count exceeds max_headers");
    }

    let Some((raw_name, raw_value)) = line.split_once(':') else {
        return state.into_error("malformed header line");
    };

    if raw_name.is_empty()
        || !raw_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return state.into_error("invalid header name");
    }

    let name = raw_name.to_ascii_lowercase();
    let value = raw_value.trim_matches(|c| c == ' ' || c == '\t');
    if value.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
        return state.into_error("invalid header value");
    }

    let max_body = state.max_body_bytes.min(ctx.max_body_bytes);
    match name.as_str() {
        "content-length" => {
            if state.has_transfer_encoding {
                return state.into_error("conflicting Content-Length and Transfer-Encoding");
            }
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return state.into_error("invalid Content-Length");
            }
            let Ok(cl) = value.parse::<usize>() else {
                return state.into_error("Content-Length overflow");
            };
            if cl > max_body {
                return state.into_error("Content-Length exceeds max_body_bytes");
            }
            if let Some(prev) = state.content_length
                && prev != cl
            {
                return state.into_error("conflicting duplicate Content-Length");
            }
            state.content_length = Some(cl);
        }
        "transfer-encoding" => {
            if state.content_length.is_some() {
                return state.into_error("conflicting Content-Length and Transfer-Encoding");
            }
            state.has_transfer_encoding = true;
        }
        _ => {}
    }

    state.headers.push((name, value.to_string()));
    (state, Vec::new())
}

fn finish_headers(mut state: HttpState) -> (HttpState, Vec<HttpEffect>) {
    if state.has_transfer_encoding {
        return state.into_error("Transfer-Encoding is not supported");
    }
    if !state.headers.iter().any(|(k, _)| k == "host") {
        return state.into_error("missing required Host header");
    }

    let expected_body = state.content_length.unwrap_or(0);
    if expected_body == 0 {
        state.phase = HttpPhase::Complete;
        let req = state.build_request();
        (state, vec![HttpEffect::RequestReady(req)])
    } else {
        state.phase = HttpPhase::Body;
        (state, Vec::new())
    }
}

fn consume_body_chunk(
    mut state: HttpState,
    chunk: &[u8],
    ctx: &HttpCtx,
) -> (HttpState, Vec<HttpEffect>) {
    let expected = state.content_length.unwrap_or(0);
    let max_body = state.max_body_bytes.min(ctx.max_body_bytes);
    let Some(new_len) = state.body.len().checked_add(chunk.len()) else {
        return state.into_error("body length overflow");
    };
    if new_len > expected || new_len > max_body {
        return state.into_error("body exceeds Content-Length");
    }

    state.body.extend_from_slice(chunk);
    if state.body.len() == expected {
        state.phase = HttpPhase::Complete;
        let req = state.build_request();
        (state, vec![HttpEffect::RequestReady(req)])
    } else {
        (state, Vec::new())
    }
}
