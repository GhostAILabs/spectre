# HTTP Server (Rust)

A loopback TCP server handles one HTTP/1.1 request per connection. It echoes a complete request body or returns `ok` for a valid request with no body.

```mermaid
stateDiagram-v2
    [*] --> RequestLine
    RequestLine --> RequestLine: Bytes
    RequestLine --> Headers: Bytes
    RequestLine --> Error: Bytes, Eof
    Headers --> Headers: Bytes
    Headers --> Body: Bytes
    Headers --> Complete: Bytes
    Headers --> Error: Bytes, Eof
    Body --> Body: Bytes
    Body --> Complete: Bytes
    Body --> Error: Bytes, Eof
    Complete --> [*]
    Error --> [*]
```

*Generated from [`http_server.rs`](http_server.rs) via `PhaseGraph::to_mermaid()`.*

## What the model checks

The test limits bodies to four bytes. The running server allows 1,024 bytes. The test uses [state abstraction](../../../docs/verification.md#state-abstraction) to keep the phase, classified partial-line buffer state, header flags, declared length and body length in the search key, not the raw payload bytes.

- The machine never accepts both `Content-Length` and `Transfer-Encoding`.
- Entering `Body` or `Complete` from `Headers` requires `Host` and no `Transfer-Encoding`.
- Completing a body requires the declared byte count and a matching response payload.
- Every reachable state has a path to a terminal phase. Both terminal phases ignore the modeled end-of-stream event.

## How the server runs

`HttpMachine` decides when to respond. `HttpConn` implements `Driver<HttpMachine>` to read the socket and write responses. The server spawns one `Actor` per connection. A separate loopback test checks a fragmented request and rejection of conflicting headers.

## Verify & Run

From the repository root:

```bash
# Verify the machine
cargo test -p spectre-examples --bin http-server

# Run the HTTP server (listens on 127.0.0.1:$PORT, default 8080)
cargo run -p spectre-examples --bin http-server
```
