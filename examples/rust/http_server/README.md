# HTTP Server (Rust)

A loopback TCP server handles one HTTP/1.1 request per connection. It echoes a complete request body or returns `ok` for a valid request with no body.

```mermaid
stateDiagram-v2
    [*] --> RequestLine
    RequestLine --> Headers: valid GET or POST
    RequestLine --> Error: invalid request line
    Headers --> Body: positive content length
    Headers --> Complete: no body
    Headers --> Error: invalid headers
    Body --> Complete: declared length reached
    Body --> Error: early EOF or excess bytes
```

## What Spectre Proves

- The model never accepts both `Content-Length` and `Transfer-Encoding` or buffers more than its four-byte limit.
- A 200 response requires `Complete` and a `Host` header. A 400 response requires `Error`.
- Both terminal phases ignore further events and emit no more responses.
- The `Actor` + `Driver<HttpMachine>` loopback test checks a successful echo and rejection of conflicting headers.

## Verify & Run

From the repository root:

```bash
# Verify the machine
cargo test -p spectre-examples --bin http-server

# Run the HTTP server (listens on 127.0.0.1:$PORT, default 8080)
cargo run -p spectre-examples --bin http-server
```
