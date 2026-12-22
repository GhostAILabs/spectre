use spectre_core::Machine;

use crate::machine::HttpParser;
use crate::types::{HttpCtx, HttpEffect, HttpEvent, HttpPhase, HttpStage, HttpState};

pub struct HttpStreamParser {
    ctx: HttpCtx,
    state: HttpState,
    buf: Vec<u8>,
    effects: Vec<HttpEffect>,
}

impl HttpStreamParser {
    pub fn new(ctx: HttpCtx) -> Self {
        let state = HttpState::new(&ctx);
        Self {
            ctx,
            state,
            buf: Vec::new(),
            effects: Vec::new(),
        }
    }
    pub fn state(&self) -> &HttpState {
        &self.state
    }
    pub fn effects(&self) -> &[HttpEffect] {
        &self.effects
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        use HttpPhase::{Body, Headers, RequestLine};
        self.buf.extend_from_slice(bytes);
        while !HttpParser::is_terminal(&self.state) {
            match self.state.phase() {
                RequestLine | Headers => {
                    let Some(p) = self.buf.windows(2).position(|w| w == b"\r\n") else {
                        break;
                    };
                    let line: Vec<u8> = self.buf.drain(..p).collect();
                    self.buf.drain(..2);
                    match String::from_utf8(line) {
                        Ok(s) if s.is_empty() => self.apply(HttpEvent::EndHeaders),
                        Ok(s) => self.apply(HttpEvent::Line(s)),
                        Err(_) => {
                            self.state.stage = HttpStage::Error("non-UTF-8 HTTP header");
                            break;
                        }
                    }
                }
                Body if !self.buf.is_empty() => {
                    let exp = self.state.content_length.unwrap_or(0);
                    let n = self
                        .buf
                        .len()
                        .min(exp.saturating_sub(self.state.request.body.len()));
                    let chunk = self.buf.drain(..n).collect();
                    self.apply(HttpEvent::BodyChunk(chunk));
                }
                _ => break,
            }
        }
    }

    pub fn finish(&mut self) {
        self.apply(HttpEvent::Eof);
    }
    fn apply(&mut self, ev: HttpEvent) {
        let (next, fx) = HttpParser::transition(&self.state, &ev, &self.ctx);
        self.state = next;
        self.effects.extend(fx);
    }
}
