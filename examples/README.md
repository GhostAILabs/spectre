# Spectre Examples

Follow the [tutorials](../docs/tutorials.md) to reproduce each bug, or start with the HTTP server to see an `Actor` drive real TCP I/O. Follow the [language guides](#by-language) for build and run commands.

| Example | What to look for | Rust | Python | TypeScript |
| --- | --- | --- | --- | --- |
| **Multi-Service World** | Two services contend on a shared store under GC pauses, crashes, and delayed/duplicate writes; catches a 5-step split-brain overwrite without fencing tokens and checks safety and a path to convergence with monotonic fencing tokens. | [Rust](rust/multi_service_world/multi_service_world.rs) | [Python](python/multi_service_world/multi_service_world.py) | [TypeScript](typescript/multi_service_world/multi_service_world.ts) |
| **Concurrent Payments (BFS + SMT)** | Exhaustive BFS checks payment/refund/void protocol safety, retries, and lock order, paired with unbounded-length SMT inductive proofs (`BuiltIn`, `Z3`, `Cvc5`) of $10B ledger conservation and relational bug refutation. | [Rust (`smt`)](rust/concurrent_payments/concurrent_payments.rs) | [Python](python/concurrent_payments/concurrent_payments.py) | [TypeScript](typescript/concurrent_payments/concurrent_payments.ts) |
| **Access Controls** | Read-only requests cannot gain write access. Revoked sessions emit no actions. | [Rust](rust/access_controls/access_controls.rs) | [Python](python/access_controls/access_controls.py) | [TypeScript](typescript/access_controls/access_controls.ts) |
| **Inventory Management** | Rust proves 1B-unit stock bounds by induction (`smt`). Python and TypeScript check bounded warehouse capacity, dispatch effects, and an off-by-one bug via exhaustive BFS. | [Rust (`smt`)](rust/inventory_management/inventory_management.rs) | [Python](python/inventory_management/inventory_management.py) | [TypeScript](typescript/inventory_management/inventory_management.ts) |
| **HTTP Server** | Check HTTP/1.1 request framing with a state key, then run the parser over TCP. | [Rust](rust/http_server/http_server.rs) | [Python](python/http_server/http_server.py) | [TypeScript](typescript/http_server/http_server.ts) |

## By language

- [Rust examples](rust/README.md)
- [Python examples](python/README.md)
- [TypeScript examples](typescript/README.md)
