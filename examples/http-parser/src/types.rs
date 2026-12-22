use spectre_core::{HasPhase, Phase};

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
    pub fn error(&self) -> Option<&'static str> {
        if let HttpStage::Error(m) = self.stage {
            Some(m)
        } else {
            None
        }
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
