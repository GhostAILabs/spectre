# AGENTS.md — Contributor Guardrails for `spectre`

## Architecture & Code Quality
- **Keep the production core tiny:** With `--no-default-features`, `crates/spectre` must have no dependencies and expose only `Machine`, `HasPhase` and `Driver`. Gate `TokioDriver` behind `tokio` and the `verify`, `graph` and `concurrency` modules behind `verify`.
- **Small, composable primitives:** Prefer small, orthogonal building blocks over one-off helper functions or bloated abstractions.
- **Readable, safe code:** Keep Rust, Python, and TypeScript code idiomatic and maintainable. Avoid unnecessary or unreadable `unsafe` hacks.
- **Bindings stay thin:** `bindings/python` (`spectre-py`) and `bindings/typescript` (`spectre-js`) should mirror `crates/spectre` cleanly without duplicating verifier logic.

## Cross-Language Parity & Rust-First
- **Full parity across bindings:** Every verification feature, diagnostic formatter, and lint added to Rust (`crates/spectre`) must maintain full parity across Python (`bindings/python`) and TypeScript (`bindings/typescript`) whenever possible, verified by the shared cross-language conformance suite.
- **Cross into Rust early:** Bindings must cross into Rust as early as possible — keep Python/JS wrappers thin and never duplicate verification, shrinking, or diagnostic formatting logic in Python or JavaScript.

## Protected Files
- **Never edit `README.md` or `CONTRIBUTING.md`** unless explicitly requested by the user.

## Verification Commands (Run Before Committing)

### Rust Workspace
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test -p spectre-fsm --no-default-features
cargo test -p spectre-fsm
cargo test --workspace --all-features
```

### Python Bindings (`bindings/python`)
```bash
cargo fmt --manifest-path bindings/python/Cargo.toml -- --check
cargo clippy --manifest-path bindings/python/Cargo.toml -- -D warnings
cargo build --manifest-path bindings/python/Cargo.toml
cp bindings/python/target/debug/lib_native.so bindings/python/python/spectre/_native.so
PYTHONPATH=bindings/python/python python3 -m unittest discover -s bindings/python/tests -v
PYTHONPATH=bindings/python/python python3 examples/python/payment_saga/payment_saga.py
PYTHONPATH=bindings/python/python python3 examples/python/auth_rbac/auth_rbac.py
PYTHONPATH=bindings/python/python python3 examples/python/distributed_lock/distributed_lock.py
```

### TypeScript / Bun / Node Bindings (`bindings/typescript`)
```bash
cargo fmt --manifest-path bindings/typescript/Cargo.toml -- --check
cargo clippy --manifest-path bindings/typescript/Cargo.toml -- -D warnings
cargo build --manifest-path bindings/typescript/Cargo.toml
cp bindings/typescript/target/debug/libspectre_js.so bindings/typescript/spectre_js.node
(cd bindings/typescript && bun test)
bun run examples/typescript/payment_saga/payment_saga.ts
bun run examples/typescript/auth_rbac/auth_rbac.ts
bun run examples/typescript/distributed_lock/distributed_lock.ts
node -e "const s = require('./bindings/typescript'); const r = s.verify({ init: 0, transition: (st, ev) => [st + ev, []], events: (st) => st < 2 ? [1] : [], phase: (st) => String(st), fuzz: false }); if (!r.ok) process.exit(1);"
```
