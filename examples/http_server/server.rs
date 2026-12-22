//! Thin Tokio async TCP server driving the verified Sans-I/O [`HttpParser`] via [`spectre::Driver`].

use std::io;
use std::sync::Arc;

use spectre::Driver;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

use crate::parser::{
    HttpCtx, HttpEffect, HttpEvent, HttpParser, HttpRequest, HttpStage, HttpState, next_event,
};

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

/// Drive a single TCP connection by framing raw chunks into [`HttpEvent`]s for [`Driver<HttpParser>`].
pub async fn handle_connection<F>(stream: TcpStream, ctx: HttpCtx, handler: F) -> io::Result<()>
where
    F: Fn(&HttpRequest) -> Vec<u8>,
{
    let (mut reader, writer) = stream.into_split();
    let writer = Arc::new(Mutex::new(writer));
    let mut driver = Driver::<HttpParser>::new(HttpState::new(&ctx), ctx);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let handler = &handler;

    while !driver.is_terminal() {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            driver
                .run_async(HttpEvent::Eof, |effect| {
                    handle_effect(Arc::clone(&writer), effect, handler)
                })
                .await?;
            break;
        }
        buf.extend_from_slice(&chunk[..n]);

        while !driver.is_terminal() {
            let ev = match next_event(driver.state(), &mut buf) {
                Some(Ok(ev)) => ev,
                Some(Err(reason)) => {
                    let mut w = writer.lock().await;
                    return write_response(&mut w, "400 Bad Request", reason.as_bytes()).await;
                }
                None => break,
            };
            driver
                .run_async(ev, |effect| {
                    handle_effect(Arc::clone(&writer), effect, handler)
                })
                .await?;
        }
    }

    if let HttpStage::Error(reason) = driver.state().stage {
        let mut w = writer.lock().await;
        write_response(&mut w, "400 Bad Request", reason.as_bytes()).await?;
    }

    Ok(())
}

async fn handle_effect<F>(
    writer: Arc<Mutex<OwnedWriteHalf>>,
    effect: HttpEffect,
    handler: &F,
) -> io::Result<Vec<HttpEvent>>
where
    F: Fn(&HttpRequest) -> Vec<u8>,
{
    match effect {
        HttpEffect::RequestReady(req) => {
            let body = handler(&req);
            let mut w = writer.lock().await;
            write_response(&mut w, "200 OK", &body).await?;
            Ok(Vec::new())
        }
    }
}

async fn write_response(stream: &mut OwnedWriteHalf, status: &str, body: &[u8]) -> io::Result<()> {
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
