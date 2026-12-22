use spectre_core::{HasPhase, Phase};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Phase)]
#[phase(name = PaymentPhase)]
pub enum PaymentStatus {
    Draft,
    Authorizing,
    Captured,
    Refunding {
        pending_cents: u64,
    },
    #[terminal]
    Refunded,
    #[terminal]
    Cancelled,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct PaymentCtx;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PaymentState {
    pub status: PaymentStatus,
    pub amount_cents: u64,
    pub captured_cents: u64,
    pub refunded_cents: u64,
    pub charges_emitted: u8,
}

impl PaymentState {
    #[must_use]
    pub const fn new(amount_cents: u64) -> Self {
        Self {
            status: PaymentStatus::Draft,
            amount_cents,
            captured_cents: 0,
            refunded_cents: 0,
            charges_emitted: 0,
        }
    }

    #[must_use]
    pub fn phase(&self) -> PaymentPhase {
        self.status.phase()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PaymentEvent {
    Submit,
    ChargeSucceeded,
    ChargeFailed,
    RequestRefund { cents: u64 },
    RefundSucceeded,
    RefundFailed,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentEffect {
    Charge { cents: u64 },
    Refund { cents: u64 },
}
