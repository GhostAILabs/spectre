//! Thin Tokio async TCP driver wrapping the verified Sans-I/O [`HttpStreamParser`].

use std::io;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::parser::{HttpCtx, HttpEffect, HttpPhase, HttpRequest, HttpStreamParser};

/// Default echo handler: echoes the request body (or `METHOD TARGET\n` when empty).
pub fn echo_handler(req: &HttpRequest) -> Vec<u8> {
    if req.body.is_empty() {
        format!("{} {}\n", req.method, req.target).into_bytes()
    } else {
        req.body.clone()
    }
}

/// Accept loop that spawns one task per incoming TCP connection.
pub async fn serve<F>(listener: TcpListener, ctx: HttpCtx, handler: F) -> io::Result<()>
where
    F: Fn(&HttpRequest) -> Vec<u8> + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    loop {
        let (stream, _) = listener.accept().await?;
        let ctx = ctx.clone();
        let handler = Arc::clone(&handler);
        tokio::spawn(async move {
            let _ = handle_connection(stream, ctx, handler.as_ref()).await;
        });
    }
}

/// Drive a single TCP connection by feeding raw chunks into [`HttpStreamParser`].
pub async fn handle_connection<F>(mut stream: TcpStream, ctx: HttpCtx, handler: F) -> io::Result<()>
where
    F: Fn(&HttpRequest) -> Vec<u8>,
{
    let mut parser = HttpStreamParser::new(ctx);
    let mut buf = [0u8; 1024];

    while !parser.is_terminal() {
        let n = stream.read(&mut buf).await?;
        let effects = if n == 0 {
            parser.finish()
        } else {
            parser.feed(&buf[..n])
        };

        if let Some(HttpEffect::RequestReady(req)) = effects.into_iter().next() {
            let body = handler(&req);
            return write_response(&mut stream, "200 OK", &body).await;
        }
    }

    if parser.state().phase() == HttpPhase::Error {
        let reason = parser.error_reason().unwrap_or("bad request");
        write_response(&mut stream, "400 Bad Request", reason.as_bytes()).await?;
    }

    Ok(())
}

async fn write_response(stream: &mut TcpStream, status: &str, body: &[u8]) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ctx() -> HttpCtx {
        HttpCtx {
            max_headers: 16,
            max_body_bytes: 1024,
        }
    }

    #[tokio::test]
    async fn echoes_chunked_post_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener, test_ctx(), echo_handler));

        let mut client = TcpStream::connect(addr).await.unwrap();
        let payload = b"hello sans-io";
        let raw = format!(
            "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            payload.len()
        );
        let mut wire = raw.into_bytes();
        wire.extend_from_slice(payload);

        for chunk in wire.chunks(5) {
            client.write_all(chunk).await.unwrap();
            client.flush().await.unwrap();
            tokio::task::yield_now().await;
        }

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let resp = String::from_utf8(resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "got: {resp}");
        assert!(resp.ends_with("\r\n\r\nhello sans-io"), "got: {resp}");

        server.abort();
    }

    #[tokio::test]
    async fn rejects_cl_and_te_smuggling_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener, test_ctx(), echo_handler));

        let mut client = TcpStream::connect(addr).await.unwrap();
        let smuggling = b"POST /admin HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nworld";
        client.write_all(smuggling).await.unwrap();

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let resp = String::from_utf8(resp).unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "got: {resp}"
        );
        assert!(resp.contains("conflicting CL and TE"), "got: {resp}");

        server.abort();
    }
}
