# Rust Examples

All Rust examples live in the `spectre-examples` workspace package.

| Example | Source | Binary |
| --- | --- | --- |
| Multi-Service World | [multi_service_world.rs](multi_service_world/multi_service_world.rs) | `multi-service-world` |
| Concurrent Payments (BFS + `smt`) | [concurrent_payments.rs](concurrent_payments/concurrent_payments.rs) | `concurrent-payments` |
| Access Controls | [access_controls.rs](access_controls/access_controls.rs) | `access-controls` |
| Inventory Management (`smt`) | [inventory_management.rs](inventory_management/inventory_management.rs) | `inventory-management` |
| SMT Ledger (`SmtProof::for_machine`) | [smt_ledger.rs](smt_ledger/smt_ledger.rs) | `smt-ledger` |
| HTTP Server | [http_server.rs](http_server/http_server.rs) | `http-server` |

## Verify & Run

From the repository root:

```bash
# Run all verification proofs (exhaustive BFS, lock-order, and SMT)
cargo test -p spectre-examples --all-features

# Run the live HTTP/1.1 echo server
cargo run -p spectre-examples --bin http-server
```
