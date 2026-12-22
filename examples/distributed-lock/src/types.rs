use spectre_core::{HasPhase, Phase};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Phase)]
#[phase(name = LockPhase)]
pub enum LockStatus {
    #[default]
    Unlocked,
    Held {
        owner: u8,
        token: u64,
        expires_at: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LockCtx {
    pub lease_ttl: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct LockState {
    pub status: LockStatus,
    pub now: u64,
    pub last_token: u64,
}

impl LockState {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            status: LockStatus::Unlocked,
            now: 0,
            last_token: 0,
        }
    }

    #[must_use]
    pub fn phase(&self) -> LockPhase {
        self.status.phase()
    }

    /// Returns `Some((owner, token))` when the lease is currently held and unexpired.
    #[must_use]
    pub const fn active_owner(&self) -> Option<(u8, u64)> {
        match self.status {
            LockStatus::Held {
                owner,
                token,
                expires_at,
            } if self.now < expires_at => Some((owner, token)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LockEvent {
    Acquire { owner: u8 },
    Renew { owner: u8, token: u64 },
    Release { owner: u8, token: u64 },
    Tick,
    Write { owner: u8, token: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockEffect {
    ApplyWrite { owner: u8, token: u64 },
}
