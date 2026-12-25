//! Compile-fail snapshots pinning the diagnostics emitted by the `spectre-macros` derives.
#![cfg(all(feature = "derive", feature = "smt"))]

#[test]
fn derive_diagnostics() {
    trybuild::TestCases::new().compile_fail("tests/ui/*.rs");
}
