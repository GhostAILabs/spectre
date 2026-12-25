//! Preset [`crate::Network`] configurations for common testing profiles.
//!
//! ```
//! use spectre::util::network;
//!
//! assert_eq!(network::clean(), spectre::Network::new());
//! assert!(network::flaky().drop_rate() > 0.0 && network::flaky().crash_rate() == 0.0);
//! assert!(network::chaos().crash_rate() > 0.0 && network::chaos().partition_rate() > 0.0);
//! ```

use crate::Network;

/// Reliable per-link FIFO network with no faults (`Network::new()`).
#[must_use]
pub fn clean() -> Network {
    Network::new()
}

/// Flaky asynchronous network: 5% drop, 2% duplicate, out-of-order delivery.
#[must_use]
pub fn flaky() -> Network {
    Network::new().drop(0.05).duplicate(0.02).reorder(true)
}

/// Full chaos network: 5% drop, 2% duplicate, reordering, 1% crash, 2% partition.
#[must_use]
pub fn chaos() -> Network {
    Network::new()
        .drop(0.05)
        .duplicate(0.02)
        .reorder(true)
        .crash(0.01)
        .partition(0.02)
}
