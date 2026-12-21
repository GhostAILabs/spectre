# Spectre

Spectre is a state machine library designed for keeping agent-driven development tractable.

## Workspace

- `crates/spectre-core` — Core `Machine` trait and `ProofSuite` (`Invariant`, `PreCondition`, `PostCondition`, bounded BFS verification)
- `SPEC.md` — Core specification

## Examples

- **Incremental HTTP/1.1 Parser** (`crates/spectre-core/examples/http_parser/`): parses real HTTP/1.1 requests with security bounds (`max_headers`, `max_body_bytes`, CL+TE request-smuggling rejection) and proves 4 invariants and 5 pre/post conditions via `ProofSuite::verify_bfs`.
- **Order Machine** (`crates/spectre-core/tests/order_machine.rs`): payment lifecycle with retries, idempotency, and exhaustive proof verification.

```bash
cargo run --example http_parser
```

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
