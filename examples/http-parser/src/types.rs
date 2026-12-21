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

    pub(crate) fn into_error(mut self, reason: &'static str) -> (Self, Vec<HttpEffect>) {
        self.phase = HttpPhase::Error;
        self.error = Some(reason);
        (self, Vec::new())
    }

    pub(crate) fn build_request(&self) -> HttpRequest {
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
