use spectre::verify::engine::{verify, verify_parallel};
use spectre::verify::{RuleSet, VerifyConfig, VerifyReport};
use spectre::{HasPhase, Machine};

// ============================================================================
// 1. Exhaustive BFS
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Payment {
    Pending,
    Authorized,
    Voided,
    Captured { amount: u8, refunded: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum PaymentPhase {
    Pending,
    Authorized,
    Voided,
    Captured,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Action {
    Authorize,
    Void,
    Capture(u8),
    Refund,
}

impl HasPhase for Payment {
    type Phase = PaymentPhase;

    fn phase(&self) -> PaymentPhase {
        match self {
            Self::Pending => PaymentPhase::Pending,
            Self::Authorized => PaymentPhase::Authorized,
            Self::Voided => PaymentPhase::Voided,
            Self::Captured { .. } => PaymentPhase::Captured,
        }
    }

    fn is_terminal(&self) -> bool {
        match self {
            Self::Voided => true,
            Self::Captured { amount, refunded } => refunded == amount,
            _ => false,
        }
    }
}

impl Machine for Payment {
    type State = Self;
    type Event = Action;
    type Effect = ();
    type Ctx = ();

    fn transition(state: &Self, event: &Action, _: &()) -> Option<(Self, Vec<()>)> {
        let next = match (*state, *event) {
            (Self::Pending, Action::Authorize) => Self::Authorized,
            (Self::Pending | Self::Authorized, Action::Void) => Self::Voided,
            (Self::Authorized, Action::Capture(amount)) => Self::Captured {
                amount,
                refunded: 0,
            },
            (Self::Captured { amount, refunded }, Action::Refund) if refunded < amount => {
                Self::Captured {
                    amount,
                    refunded: refunded + 1,
                }
            }
            _ => return None,
        };
        Some((next, vec![]))
    }
}

pub(crate) fn payment_events(_: &Payment) -> Vec<Action> {
    vec![
        Action::Authorize,
        Action::Void,
        Action::Capture(1),
        Action::Capture(2),
        Action::Capture(3),
        Action::Capture(4),
        Action::Capture(5),
        Action::Refund,
    ]
}

#[cfg(test)]
pub(crate) fn payment_rules() -> RuleSet<Payment> {
    RuleSet::new()
        .in_phase(PaymentPhase::Captured, "refund_bounded", |state| {
            if let Payment::Captured { amount, refunded } = *state {
                if refunded > amount {
                    return Err(format!("refunded ({refunded}) exceeded amount ({amount})"));
                }
            }
            Ok(())
        })
        .terminal_immutable()
        .can_always_reach_terminal()
}

pub(crate) fn small_saga() -> VerifyReport<Payment> {
    verify::<Payment, _>(
        &[Payment::Pending],
        &(),
        &RuleSet::new(),
        payment_events,
        VerifyConfig::exhaustive(50),
    )
    .unwrap_or_else(|_| panic!("payment verification failed"))
}

// Independent cyclic counters. Different interleavings converge on the same
// coordinates; higher dimensions widen the frontier without making traces unbounded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct GridState<const N: usize>(pub(crate) [u8; N]);

impl<const N: usize> HasPhase for GridState<N> {
    type Phase = Self;
    fn phase(&self) -> Self {
        *self
    }
}

pub(crate) struct Grid<const N: usize>;

impl<const N: usize> Machine for Grid<N> {
    type State = GridState<N>;
    type Event = usize;
    type Effect = ();
    type Ctx = u8;

    fn transition(state: &Self::State, axis: &usize, side: &u8) -> Option<(Self::State, Vec<()>)> {
        let mut next = state.0;
        next[*axis] = (next[*axis] + 1) % side;
        Some((GridState(next), vec![]))
    }
}

pub(crate) fn grid<const N: usize>(side: u8, config: VerifyConfig) -> VerifyReport<Grid<N>> {
    verify::<Grid<N>, _>(
        &[GridState([0; N])],
        &side,
        &RuleSet::new(),
        |_| (0..N).collect(),
        config,
    )
    .unwrap_or_else(|_| panic!("grid verification failed"))
}

// Acyclic 2D workflow converging on a single absorbing terminal state (side-1, side-1).
// Benchmarks forward exhaustive BFS combined with reverse-BFS reachability checking.
pub(crate) const REACHABILITY_SIDE: u8 = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum PipelinePhase {
    Running,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PipelineState(pub(crate) u8, pub(crate) u8);

impl HasPhase for PipelineState {
    type Phase = PipelinePhase;

    fn phase(&self) -> PipelinePhase {
        if self.is_terminal() {
            PipelinePhase::Done
        } else {
            PipelinePhase::Running
        }
    }

    fn is_terminal(&self) -> bool {
        *self == PipelineState(REACHABILITY_SIDE - 1, REACHABILITY_SIDE - 1)
    }
}

pub(crate) struct AcyclicPipeline;

impl Machine for AcyclicPipeline {
    type State = PipelineState;
    type Event = u8;
    type Effect = ();
    type Ctx = u8;

    fn transition(state: &Self::State, axis: &u8, side: &u8) -> Option<(Self::State, Vec<()>)> {
        let PipelineState(x, y) = *state;
        let max = side - 1;
        let next = match axis {
            0 if x < max => PipelineState(x + 1, y),
            1 if y < max => PipelineState(x, y + 1),
            _ => return None,
        };
        Some((next, vec![]))
    }
}

pub(crate) fn reachability_cycle_free() -> VerifyReport<AcyclicPipeline> {
    let rules = RuleSet::<AcyclicPipeline>::new().can_always_reach_terminal();
    verify::<AcyclicPipeline, _>(
        &[PipelineState(0, 0)],
        &REACHABILITY_SIDE,
        &rules,
        |_| vec![0, 1],
        VerifyConfig::exhaustive(10_000),
    )
    .unwrap_or_else(|_| panic!("reachability_cycle_free verification failed"))
}

// ============================================================================
// 2. Parallel BFS
// ============================================================================

pub(crate) fn grid_parallel<const N: usize>(
    side: u8,
    config: VerifyConfig,
) -> VerifyReport<Grid<N>> {
    verify_parallel::<Grid<N>, _>(
        &[GridState([0; N])],
        &side,
        &RuleSet::new(),
        |_| (0..N).collect(),
        config,
    )
    .unwrap_or_else(|_| panic!("parallel grid verification failed"))
}

// ============================================================================
// 3. Deterministic Fuzzing
// ============================================================================

pub(crate) fn fuzz_stress() -> VerifyReport<Grid<2>> {
    grid::<2>(64, VerifyConfig::fuzz(1000, 64, 0x5EED))
}

pub(crate) fn fuzz_stress_parallel() -> VerifyReport<Grid<2>> {
    grid_parallel::<2>(64, VerifyConfig::fuzz(1000, 64, 0x5EED))
}
