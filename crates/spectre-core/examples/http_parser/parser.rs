use spectre_core::{Machine, ProofReport, ProofSuite, Violation};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpPhase {
    RequestLine,
    Headers,
    Body,
    Complete,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HttpCtx {
    pub max_headers: usize,
    pub max_body_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HttpRequest {
    pub method: String,
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HttpState {
    pub phase: HttpPhase,
    pub method: Option<String>,
    pub target: Option<String>,
    pub version: Option<String>,
    pub headers: Vec<(String, String)>,
    pub content_length: Option<usize>,
    pub has_transfer_encoding: bool,
    pub body: Vec<u8>,
    pub bytes_consumed: usize,
    pub error: Option<&'static str>,
    pub max_headers: usize,
    pub max_body_bytes: usize,
}

impl HttpState {
    #[must_use]
    pub fn new(ctx: &HttpCtx) -> Self {
        Self {
            phase: HttpPhase::RequestLine,
            method: None,
            target: None,
            version: None,
            headers: Vec::new(),
            content_length: None,
            has_transfer_encoding: false,
            body: Vec::new(),
            bytes_consumed: 0,
            error: None,
            max_headers: ctx.max_headers,
            max_body_bytes: ctx.max_body_bytes,
        }
    }

    fn into_error(mut self, reason: &'static str) -> (Self, Vec<HttpEffect>) {
        self.phase = HttpPhase::Error;
        self.error = Some(reason);
        (self, Vec::new())
    }

    fn build_request(&self) -> HttpRequest {
        HttpRequest {
            method: self.method.clone().unwrap_or_default(),
            target: self.target.clone().unwrap_or_default(),
            version: self.version.clone().unwrap_or_default(),
            headers: self.headers.clone(),
            body: self.body.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HttpEvent {
    /// A CRLF-delimited line (without the trailing `\r\n`).
    Line(String),
    /// Empty line (`\r\n`) ending the header block.
    EndHeaders,
    /// Raw bytes for the request body.
    BodyChunk(Vec<u8>),
    /// End of input stream.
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

/// Incremental byte-stream driver wrapping [`HttpParser`].
pub struct HttpStreamParser {
    ctx: HttpCtx,
    state: HttpState,
    buffer: Vec<u8>,
    effects: Vec<HttpEffect>,
}

impl HttpStreamParser {
    #[must_use]
    pub fn new(ctx: HttpCtx) -> Self {
        let state = HttpState::new(&ctx);
        Self {
            ctx,
            state,
            buffer: Vec::new(),
            effects: Vec::new(),
        }
    }

    #[must_use]
    pub fn state(&self) -> &HttpState {
        &self.state
    }

    #[must_use]
    pub fn effects(&self) -> &[HttpEffect] {
        &self.effects
    }

    /// Feed an arbitrary slice of raw HTTP/1.1 bytes into the parser.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);

        loop {
            if HttpParser::is_terminal(&self.state) {
                break;
            }

            match self.state.phase {
                HttpPhase::RequestLine | HttpPhase::Headers => {
                    let Some(pos) = self.buffer.windows(2).position(|w| w == b"\r\n") else {
                        break;
                    };
                    let line_bytes: Vec<u8> = self.buffer.drain(..pos).collect();
                    self.buffer.drain(..2);

                    let event = if line_bytes.is_empty() {
                        HttpEvent::EndHeaders
                    } else {
                        match String::from_utf8(line_bytes) {
                            Ok(line) => HttpEvent::Line(line),
                            Err(_) => {
                                let (next, fx) = self
                                    .state
                                    .clone()
                                    .into_error("non-UTF-8 bytes in HTTP header");
                                self.state = next;
                                self.effects.extend(fx);
                                break;
                            }
                        }
                    };
                    self.apply(event);
                }
                HttpPhase::Body => {
                    if self.buffer.is_empty() {
                        break;
                    }
                    let expected = self.state.content_length.unwrap_or(0);
                    let remaining = expected.saturating_sub(self.state.body.len());
                    let take = self.buffer.len().min(remaining);
                    let chunk: Vec<u8> = self.buffer.drain(..take).collect();
                    self.apply(HttpEvent::BodyChunk(chunk));
                }
                HttpPhase::Complete | HttpPhase::Error => break,
            }
        }
    }

    /// Signal end-of-stream (EOF).
    pub fn finish(&mut self) {
        self.apply(HttpEvent::Eof);
    }

    fn apply(&mut self, event: HttpEvent) {
        let (next, fx) = HttpParser::transition(&self.state, &event, &self.ctx);
        self.state = next;
        self.effects.extend(fx);
    }
}

/// Build the full [`ProofSuite`] for [`HttpParser`].
#[must_use]
pub fn proof_suite() -> ProofSuite<HttpParser> {
    ProofSuite::<HttpParser>::new()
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

/// Run exhaustive bounded BFS verification over [`HttpParser`].
pub fn verify_parser_proofs() -> Result<ProofReport, Violation<HttpParser>> {
    let ctx = HttpCtx {
        max_headers: 3,
        max_body_bytes: 4,
    };
    let init = HttpState::new(&ctx);

    let events = |state: &HttpState| match state.phase {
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
    };

    proof_suite().verify_bfs(init, events, &ctx, 10_000)
}
