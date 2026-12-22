# AGENTS.md — Contributor Guardrails for `spectre`

## Architecture & Code Quality
- **Keep the production core tiny:** `crates/spectre` compiled with `--no-default-features` must contain zero verifier, graph, concurrency, or macro code — only the `Machine` and `HasPhase` traits. Gate all verification modules behind `#[cfg(feature = "verify")]`.
- **Small, composable primitives:** Prefer small, orthogonal building blocks over one-off helper functions or bloated abstractions.
- **Readable, safe code:** Keep Rust, Python, and TypeScript code idiomatic and maintainable. Avoid unnecessary or unreadable `unsafe` hacks.
- **Bindings stay thin:** `bindings/python` (`spectre-py`) and `bindings/typescript` (`spectre-js`) should mirror `crates/spectre` cleanly without duplicating verifier logic.

## Protected Files
- **Never edit `README.md`, `CONTRIBUTING.md`, or `docs/spec.md`** unless explicitly requested by the user.

## Verification Commands (Run Before Committing)

### Rust Workspace
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test -p spectre --no-default-features
cargo test -p spectre
cargo test --workspace --all-features
```

### Python Bindings (`bindings/python`)
```bash
cargo fmt --manifest-path bindings/python/Cargo.toml -- --check
cargo clippy --manifest-path bindings/python/Cargo.toml -- -D warnings
cargo build --manifest-path bindings/python/Cargo.toml
cp bindings/python/target/debug/libspectre_py.so bindings/python/target/debug/spectre_py.so
PYTHONPATH=bindings/python/target/debug python3 -m unittest discover -s bindings/python/tests -v
PYTHONPATH=bindings/python/target/debug python3 examples/payment_saga/payment_saga.py
PYTHONPATH=bindings/python/target/debug python3 examples/auth_rbac/auth_rbac.py
PYTHONPATH=bindings/python/target/debug python3 examples/distributed_lock/distributed_lock.py
```

### TypeScript / Bun / Node Bindings (`bindings/typescript`)
```bash
cargo fmt --manifest-path bindings/typescript/Cargo.toml -- --check
cargo clippy --manifest-path bindings/typescript/Cargo.toml -- -D warnings
cargo build --manifest-path bindings/typescript/Cargo.toml
cp bindings/typescript/target/debug/libspectre_js.so bindings/typescript/spectre_js.node
(cd bindings/typescript && bun test)
bun run examples/payment_saga/payment_saga.ts
bun run examples/auth_rbac/auth_rbac.ts
bun run examples/distributed_lock/distributed_lock.ts
node -e "const s = require('./bindings/typescript'); const r = s.verify({ init: 0, transition: (st, ev) => [st + ev, []], events: (st) => st < 2 ? [1] : [], phase: (st) => String(st), fuzz: false }); if (!r.ok) process.exit(1);"
```
