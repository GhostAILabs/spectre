# TypeScript Examples

Runnable examples using the `spectre-fsm` TypeScript bindings (`Machine`, `machine.verify()`, `machine.actor()`, and `SmtProof`).

| Example | Source | Guide |
| --- | --- | --- |
| Multi-Service World | [multi_service_world.ts](multi_service_world/multi_service_world.ts) | [README](multi_service_world/README.md) |
| Concurrent Payments (BFS + SMT) | [concurrent_payments.ts](concurrent_payments/concurrent_payments.ts) | [README](concurrent_payments/README.md) |
| Access Controls | [access_controls.ts](access_controls/access_controls.ts) | [README](access_controls/README.md) |
| HTTP Server | [http_server.ts](http_server/http_server.ts) | [README](http_server/README.md) |
| Inventory Management | [inventory_management.ts](inventory_management/inventory_management.ts) | [README](inventory_management/README.md) |

## Run

From the repository root on Linux:

```bash
cargo build --manifest-path bindings/typescript/Cargo.toml
cp bindings/typescript/target/debug/libspectre_js.so bindings/typescript/spectre_js.node

bun run examples/typescript/concurrent_payments/concurrent_payments.ts
bun run examples/typescript/access_controls/access_controls.ts
bun run examples/typescript/http_server/http_server.ts
bun run examples/typescript/inventory_management/inventory_management.ts
bun run examples/typescript/multi_service_world/multi_service_world.ts
```
