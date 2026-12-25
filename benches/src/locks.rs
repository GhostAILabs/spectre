use spectre::util::concurrency::{LockOrderReport, check_lock_order};
use spectre::{HasPhase, Machine};

// Ordered lock pool with LOCK_COUNT locks stored as a bitmask.
// Acquiring lock `id` is permitted only when no lock >= `id` is currently held,
// guaranteeing a strict DAG over lock acquisitions (0 < 1 < ... < LOCK_COUNT - 1).
pub(crate) const LOCK_COUNT: u8 = 12;
pub(crate) const LOCK_STATES: usize = 1usize << LOCK_COUNT;
pub(crate) const LOCK_TRANSITIONS: usize = LOCK_STATES * (LOCK_COUNT as usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct LockMask(pub(crate) u16);

impl HasPhase for LockMask {
    type Phase = u16;
    fn phase(&self) -> u16 {
        self.0
    }
}

pub(crate) struct OrderedLocks;

impl Machine for OrderedLocks {
    type State = LockMask;
    type Event = u8;
    type Effect = ();
    type Ctx = ();

    fn transition(state: &LockMask, lock_id: &u8, _: &()) -> Option<(LockMask, Vec<()>)> {
        let mask = state.0;
        let bit = 1u16 << lock_id;
        let next = if (mask & bit) != 0 {
            mask & !bit
        } else if (mask >> lock_id) == 0 {
            mask | bit
        } else {
            return None;
        };
        Some((LockMask(next), vec![]))
    }
}

fn held_locks(mask: u16) -> Vec<u8> {
    (0..LOCK_COUNT)
        .filter(|id| (mask & (1u16 << id)) != 0)
        .collect()
}

pub(crate) fn lock_order() -> LockOrderReport<u8> {
    check_lock_order::<OrderedLocks, u8, _, _, _>(
        &LockMask(0),
        &(),
        |_| (0..LOCK_COUNT).collect(),
        |state, _| held_locks(state.0),
        |state, lock_id| {
            let bit = 1u16 << lock_id;
            if (state.0 & bit) == 0 && (state.0 >> lock_id) == 0 {
                vec![*lock_id]
            } else {
                vec![]
            }
        },
        LOCK_STATES,
    )
}
