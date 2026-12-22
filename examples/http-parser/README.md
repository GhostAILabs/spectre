# http-parser

A minimal streaming HTTP/1.1 request parser modeled as a pure `spectre-core` state machine and verified with `spectre-verify`.

## What It Models

Parses an incremental byte stream (`HttpStreamParser`) into a single HTTP/1.1 request with request line, headers, and an optional `Content-Length` body.

**Phases:** `RequestLine` -> `Headers` -> `Body` -> `Complete` (or `Error` on malformed input, limit violations, or smuggling attempts).

## Properties Proven

**Invariants:**
- `body_within_content_length` — buffered body never exceeds `max_body_bytes` or `Content-Length` (and stays empty without `Content-Length`)
- `no_cl_and_te_smuggling` — requests with both `Content-Length` and `Transfer-Encoding` are rejected
- `header_count_bounded` — header count never exceeds `max_headers`
- `complete_has_exact_body` — `Complete` always has a valid HTTP/1.1 request line and exact body length

**Pre-conditions:**
- `ctx_bounds_consistent` — state limits match `HttpCtx`

**Post-conditions:**
- `terminal_states_immutable` — `Complete` and `Error` never mutate or emit effects
- `bytes_consumed_monotonic` — consumed byte count never decreases
- `body_only_grows_in_body_phase` — body bytes are only appended in `Body`
- `request_ready_emitted_iff_entering_complete` — `RequestReady` is emitted once, only when entering `Complete`

## Run

```bash
cargo run -p http-parser
cargo test -p http-parser
```
