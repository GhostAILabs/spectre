# HTTP Server (Python)

A zero-dependency `asyncio` TCP server handling HTTP/1.1 requests with keep-alive. It echoes a complete request body or returns `ok` for a valid request with no body, and rejects malformed or smuggling-prone requests with `400 Bad Request`.

```mermaid
stateDiagram-v2
    [*] --> ReadingRequestLine
    ReadingRequestLine --> ReadingRequestLine: Bytes
    ReadingRequestLine --> ReadingHeaders: Bytes
    ReadingRequestLine --> ReadingBody: Bytes
    ReadingRequestLine --> WritingResponse: Bytes
    ReadingRequestLine --> Closed: Eof
    ReadingHeaders --> ReadingHeaders: Bytes
    ReadingHeaders --> ReadingBody: Bytes
    ReadingHeaders --> WritingResponse: Bytes
    ReadingHeaders --> Closed: Eof
    ReadingBody --> ReadingBody: Bytes
    ReadingBody --> WritingResponse: Bytes
    ReadingBody --> Closed: Eof
    WritingResponse --> ReadingRequestLine: ResponseWritten (keep-alive)
    WritingResponse --> Closed: ResponseWritten (close), Eof
    Closed --> [*]
```

## What the model checks

The verification model limits bodies to 4 bytes while the live server allows 1,024 bytes. It uses [`state_key`](../../../docs/verification.md#state-abstraction) to keep the phase, classified partial-line buffer state, header flags, keep-alive flag, declared length, and body length in the search key without exploding on raw payload bytes.

- `Content-Length` and `Transfer-Encoding` never co-occur (prevents CL+TE request smuggling).
- Leaving `ReadingHeaders` into `ReadingBody` or `200 OK` requires `Host` and forbids `Transfer-Encoding`.
- `SendResponse` effects are only emitted when entering `WritingResponse`, and `200 OK` requires `Host` and no `Transfer-Encoding`.
- `400 Bad Request` responses never leave `keep_alive` enabled.
- Protocol phase order is enforced with `forbid_transition`, every reachable state can reach `Closed` (`can_always_reach_terminal`), and `Closed` is immutable (`terminal_immutable`).
- A built-in regression check confirms that `state_key` catches a split-line (`\r` then `\n`) missing-`Host` bug.

## Verify & Run

From the repository root:

```bash
# Exhaustively verify the model + run localhost TCP roundtrip tests
PYTHONPATH=bindings/python/python python3 examples/python/http_server/http_server.py

# Run as a live HTTP/1.1 TCP server (listens on 127.0.0.1:$PORT, default 8080)
PYTHONPATH=bindings/python/python python3 examples/python/http_server/http_server.py --serve
```
