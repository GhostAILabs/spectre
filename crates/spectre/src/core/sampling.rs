//! Category-weighted event sampling, shared with the language bindings via `spectre::__private`.

use super::system::{Network, SystemEventKind};

#[inline]
fn mix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Select an index into `candidates` using category-weighted sampling according to
/// `network`'s fault rates and a deterministic random `u64`.
///
/// Each enabled fault category (`Drop`, `Duplicate`, `Crash`, `Partition`) receives
/// probability weight equal to its configured rate (when at least one candidate of that
/// category exists), and the remaining probability `(1.0 - sum_of_active_fault_rates).max(0.0)`
/// goes to `Normal` events (`Inject`, `Deliver`, `Restart`, `Heal`).
#[must_use]
pub fn select_weighted_event<T>(
    network: &Network,
    candidates: &[T],
    classify: impl Fn(&T) -> SystemEventKind,
    rand: u64,
) -> usize {
    if candidates.len() <= 1 {
        return 0;
    }

    let mut counts = [0usize; 5]; // [Normal, Drop, Duplicate, Crash, Partition]
    for ev in candidates {
        let slot = match classify(ev) {
            SystemEventKind::Normal => 0,
            SystemEventKind::Drop => 1,
            SystemEventKind::Duplicate => 2,
            SystemEventKind::Crash => 3,
            SystemEventKind::Partition => 4,
        };
        counts[slot] += 1;
    }

    let w_drop = if counts[1] > 0 {
        network.drop_rate()
    } else {
        0.0
    };
    let w_dup = if counts[2] > 0 {
        network.duplicate_rate()
    } else {
        0.0
    };
    let w_crash = if counts[3] > 0 {
        network.crash_rate()
    } else {
        0.0
    };
    let w_part = if counts[4] > 0 {
        network.partition_rate()
    } else {
        0.0
    };
    let fault_sum = w_drop + w_dup + w_crash + w_part;
    let w_normal = if counts[0] > 0 {
        // Keep a small positive floor so high fault rates (sum >= 1.0) never completely
        // starve normal protocol progress (Inject, Deliver, Restart, Heal).
        (1.0 - fault_sum).max(0.01)
    } else {
        0.0
    };
    let total = w_normal + fault_sum;

    if total <= 0.0 {
        return (rand as usize) % candidates.len();
    }

    let u = ((rand >> 11) as f64) * (1.0 / ((1u64 << 53) as f64));
    let threshold = u * total;

    let weights = [
        (SystemEventKind::Drop, 1usize, w_drop),
        (SystemEventKind::Duplicate, 2usize, w_dup),
        (SystemEventKind::Crash, 3usize, w_crash),
        (SystemEventKind::Partition, 4usize, w_part),
        (SystemEventKind::Normal, 0usize, w_normal),
    ];

    let mut acc = 0.0;
    let mut chosen = None;
    let mut last_nonzero = None;
    for &(kind, slot, w) in &weights {
        if w > 0.0 && counts[slot] > 0 {
            last_nonzero = Some((kind, counts[slot]));
            acc += w;
            if threshold < acc {
                chosen = Some((kind, counts[slot]));
                break;
            }
        }
    }

    let Some((chosen_kind, chosen_count)) = chosen.or(last_nonzero) else {
        return (rand as usize) % candidates.len();
    };

    let target_nth = (mix64(rand) as usize) % chosen_count;
    let mut seen = 0usize;
    for (idx, ev) in candidates.iter().enumerate() {
        if classify(ev) == chosen_kind {
            if seen == target_nth {
                return idx;
            }
            seen += 1;
        }
    }

    0
}
