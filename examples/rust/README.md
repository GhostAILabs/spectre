# Rust Examples

All Rust examples live in the `spectre-examples` workspace package.

| Example | Source | Binary |
| --- | --- | --- |
| Concurrent Payments | [concurrent_payments.rs](concurrent_payments/concurrent_payments.rs) | `concurrent-payments` |
| Access Controls | [access_controls.rs](access_controls/access_controls.rs) | `access-controls` |
| Inventory Management (`smt`) | [inventory_management.rs](inventory_management/inventory_management.rs) | `inventory-management` |
| HTTP Server | [http_server.rs](http_server/http_server.rs) | `http-server` |

## Verify & Run

From the repository root:

```bash
# Run all example verification tests (including SMT)
cargo test -p spectre-examples --all-features

# Run individual examples
cargo run -p spectre-examples --bin concurrent-payments
cargo run -p spectre-examples --bin access-controls
cargo run -p spectre-examples --features smt --bin inventory-management
cargo run -p spectre-examples --bin http-server
```
