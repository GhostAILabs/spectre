# Spectre Examples

Start with payments to see how rules catch duplicate effects, or the HTTP server to see an `Actor` drive real TCP I/O. Follow the [language guides](#by-language) for build and run commands.

| Example | What to look for | Rust | Python | TypeScript |
| --- | --- | --- | --- | --- |
| **Multi-Service World** | Two services contend on a shared store under GC pauses, crashes, and delayed/duplicate writes; catches a 5-step split-brain overwrite without fencing tokens and proves safety + eventual convergence with monotonic fencing tokens. | [Rust](rust/multi_service_world/multi_service_world.rs) | [Python](python/multi_service_world/multi_service_world.py) | [TypeScript](typescript/multi_service_world/multi_service_world.ts) |
| **Concurrent Payments** | Rust checks lock order and authorization retries. Python and TypeScript track pending refunds and limit charges to one per payment. | [Rust](rust/concurrent_payments/concurrent_payments.rs) | [Python](python/concurrent_payments/concurrent_payments.py) | [TypeScript](typescript/concurrent_payments/concurrent_payments.ts) |
| **Access Controls** | Read-only requests cannot gain write access. Revoked sessions emit no actions. | [Rust](rust/access_controls/access_controls.rs) | [Python](python/access_controls/access_controls.py) | [TypeScript](typescript/access_controls/access_controls.ts) |
| **Inventory Management** | Rust proves 1B-unit stock bounds by induction (`smt`). Python and TypeScript check bounded warehouse capacity, dispatch effects, and an off-by-one bug via exhaustive BFS. | [Rust (`smt`)](rust/inventory_management/inventory_management.rs) | [Python](python/inventory_management/inventory_management.py) | [TypeScript](typescript/inventory_management/inventory_management.ts) |
| **SMT Ledger & Risk Ceiling** (`smt`, Z3 & cvc5) | Prove $10B ledger conservation and a linear risk ceiling with `Z3::ensure_installed()` and `Cvc5::ensure_installed()`, plus a concrete relational counterexample. | [Rust](rust/smt_ledger/smt_ledger.rs) | — *(Rust-only SMT)* | — *(Rust-only SMT)* |
| **HTTP Server** | Check HTTP/1.1 request framing with a state key, then run the parser over TCP. | [Rust](rust/http_server/http_server.rs) | [Python](python/http_server/http_server.py) | [TypeScript](typescript/http_server/http_server.ts) |

## By language

- [Rust examples](rust/README.md)
- [Python examples](python/README.md)
- [TypeScript examples](typescript/README.md)
