# Spectre documentation

## Guides

1. [Getting started](getting-started.md) — verify a one-shot notification, then run it with a driver in Rust, Python or TypeScript.
2. [Concepts](concepts.md) — decide what belongs in state, where I/O starts and what a passing check guarantees.
3. [Explicit-state verification](verification.md) — choose rules, explore events and replay a failure.
4. [Symbolic proofs](smt.md) — prove integer bounds without visiting every value.
5. [Systems](systems.md) — route messages, inject faults and check lock order.
6. [Cross-language workers](interop.md) — verify Rust systems alongside live TypeScript, Python or external workers over `spectre-worker/v1`.

## Tutorials

6. [Five runnable examples](tutorials.md) — go from access controls and HTTP framing to inventory, payments and stale writes.
7. [Working with coding agents](agents.md) — agree on guarantees, reproduce a failure and review the fix.

## Reference

- [Rule callbacks](verification.md#rule-callbacks) · [Derived helpers](verification.md#derived-helpers) · [Fault profiles](systems.md#fault-profiles)
- [Cross-language conformance](conformance.md) — generated from the shared test cases.
- [Source map](../CONTRIBUTING.md#where-to-work) · [Local checks](../CONTRIBUTING.md#local-checks) · [Example index](../examples/README.md)

Previous: [Spectre](../README.md) | Next: [Getting started](getting-started.md)
