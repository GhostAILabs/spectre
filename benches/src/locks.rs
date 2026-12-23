use spectre::Machine;
use spectre::concurrency::{LockOrderReport, check_lock_order_report};

// Ordered lock pool with LOCK_COUNT locks stored as a bitmask.
// Acquiring lock `id` is permitted only when no lock >= `id` is currently held,
// guaranteeing a strict DAG over lock acquisitions (0 < 1 < ... < LOCK_COUNT - 1).
pub(crate) const LOCK_COUNT: u8 = 12;
pub(crate) const LOCK_STATES: usize = 1usize << LOCK_COUNT;
pub(crate) const LOCK_TRANSITIONS: usize = LOCK_STATES * (LOCK_COUNT as usize);

pub(crate) struct OrderedLocks;

impl Machine for OrderedLocks {
    type State = u16;
    type Event = u8;
    type Effect = ();
    type Ctx = ();
    type Phase = u16;

    fn transition(state: &u16, lock_id: &u8, _: &()) -> (u16, Vec<()>) {
        let bit = 1u16 << lock_id;
        let next = if (state & bit) != 0 {
            state & !bit
        } else if (state >> lock_id) == 0 {
            state | bit
        } else {
            *state
        };
        (next, vec![])
    }

    fn phase(state: &u16) -> u16 {
        *state
    }
}

fn held_locks(mask: u16) -> Vec<u8> {
    (0..LOCK_COUNT)
        .filter(|id| (mask & (1u16 << id)) != 0)
        .collect()
}

pub(crate) fn lock_order() -> LockOrderReport<u8> {
    check_lock_order_report::<OrderedLocks, u8, _, _, _>(
        &0,
        &(),
        |_| (0..LOCK_COUNT).collect(),
        |state, _| held_locks(*state),
        |state, lock_id| {
            let bit = 1u16 << lock_id;
            if (state & bit) == 0 && (state >> lock_id) == 0 {
                vec![*lock_id]
            } else {
                vec![]
            }
        },
        LOCK_STATES,
    )
}
