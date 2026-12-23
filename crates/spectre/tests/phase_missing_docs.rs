//! Regression test ensuring `#[derive(Phase)]` compiles cleanly under `#![deny(missing_docs)]`.
#![cfg(feature = "derive")]
#![deny(missing_docs)]

use spectre::{HasPhase, Phase};

/// A documented public state enum deriving `Phase`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Phase)]
pub enum DocumentedOrder {
    /// Initial draft state.
    Draft {
        /// Number of items in the order.
        items: u32,
    },
    /// Order submitted for fulfillment.
    Submitted,
    /// Order shipped (terminal).
    #[terminal]
    Shipped,
}

#[test]
fn derive_phase_compiles_under_deny_missing_docs() {
    let draft = DocumentedOrder::Draft { items: 2 };
    assert_eq!(draft.phase(), DocumentedOrderPhase::Draft);
    assert!(!draft.is_terminal());
    assert!(DocumentedOrder::Shipped.is_terminal());
    assert_eq!(DocumentedOrderPhase::ALL.len(), 3);
}
