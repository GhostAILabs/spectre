# Contributing

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Run the HTTP parser example:

```bash
cargo run --bin http-parser
```

## Workspace Layout

- `crates/` — library crates (`spectre-core`, etc.)
- `examples/` — single-file runnable examples (`http_parser.rs`, etc.)
- `docs/` — design notes and specs
