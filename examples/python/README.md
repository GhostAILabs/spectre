# Python Examples

Runnable examples using the `spectre` Python bindings (`spectre.Machine`, `machine.verify()`, `machine.actor()`, and `spectre.SmtProof`).

| Example | Source | Guide |
| --- | --- | --- |
| Multi-Service World | [multi_service_world.py](multi_service_world/multi_service_world.py) | [README](multi_service_world/README.md) |
| Concurrent Payments (BFS + SMT) | [concurrent_payments.py](concurrent_payments/concurrent_payments.py) | [README](concurrent_payments/README.md) |
| Access Controls | [access_controls.py](access_controls/access_controls.py) | [README](access_controls/README.md) |
| HTTP Server | [http_server.py](http_server/http_server.py) | [README](http_server/README.md) |
| Inventory Management | [inventory_management.py](inventory_management/inventory_management.py) | [README](inventory_management/README.md) |

## Run

From the repository root on Linux:

```bash
cargo build --manifest-path bindings/python/Cargo.toml
cp bindings/python/target/debug/lib_native.so bindings/python/python/spectre/_native.so

PYTHONPATH=bindings/python/python python3 examples/python/concurrent_payments/concurrent_payments.py
PYTHONPATH=bindings/python/python python3 examples/python/access_controls/access_controls.py
PYTHONPATH=bindings/python/python python3 examples/python/http_server/http_server.py
PYTHONPATH=bindings/python/python python3 examples/python/inventory_management/inventory_management.py
PYTHONPATH=bindings/python/python python3 examples/python/multi_service_world/multi_service_world.py
```
