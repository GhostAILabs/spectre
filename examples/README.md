# Spectre Examples

Runnable state-machine proofs and `Actor` drivers across Rust, Python, and TypeScript.

| Example | What it proves | Rust | Python | TypeScript |
| --- | --- | --- | --- | --- |
| **Concurrent Payments** | No double-charge, no over-refund, and liveness — Rust models lock ordering & authorization retries; Python/TS model async refund confirmation & one lifetime charge | [Rust](rust/concurrent_payments/concurrent_payments.rs) | [Python](python/concurrent_payments/concurrent_payments.py) | [TypeScript](typescript/concurrent_payments/concurrent_payments.ts) |
| **Access Controls** | Read-only entrypoints never escalate to write permissions; revoked sessions never emit actions | [Rust](rust/access_controls/access_controls.rs) | [Python](python/access_controls/access_controls.py) | [TypeScript](typescript/access_controls/access_controls.ts) |
| **Inventory Management** (`smt`) | Symbolic integer bounds proved by induction (`smt` feature) | [Rust](rust/inventory_management/inventory_management.rs) | — | — |
| **HTTP Server** | HTTP/1.1 request framing with state abstraction and real async TCP `Actor` | [Rust](rust/http_server/http_server.rs) | [Python](python/http_server/http_server.py) | [TypeScript](typescript/http_server/http_server.ts) |

## By language

- [Rust examples](rust/README.md)
- [Python examples](python/README.md)
- [TypeScript examples](typescript/README.md)
