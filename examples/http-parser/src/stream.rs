use spectre_core::Machine;

use crate::machine::HttpParser;
use crate::types::{HttpCtx, HttpEffect, HttpEvent, HttpPhase, HttpState};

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
