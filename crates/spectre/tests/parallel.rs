#![cfg(feature = "verify")]

use spectre::verify::engine::{self, verify_parallel as verify_parallel_from_seeds};
use spectre::verify::rules::ensure;
use spectre::verify::{RuleSet, VerifyConfig, VerifyResult, ViolationKind};
use spectre::{HasPhase, Machine, MachinePhase};

fn verify<M, F>(
    init: &M::State,
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: VerifyConfig,
) -> VerifyResult<M>
where
    M: Machine,
    M::State: core::hash::Hash,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    engine::verify(core::slice::from_ref(init), ctx, rules, events, config)
}

fn verify_parallel<M, F>(
    init: &M::State,
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: VerifyConfig,
) -> VerifyResult<M>
where
    M: Machine,
    M::State: core::hash::Hash + Send + Sync,
    M::Event: Send + Sync,
    M::Ctx: Sync,
    MachinePhase<M>: Send + Sync,
    F: Fn(&M::State) -> Vec<M::Event> + Sync,
{
    engine::verify_parallel(core::slice::from_ref(init), ctx, rules, events, config)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum VaultPhase {
    Locked,
    Unlocked,
    Alarm,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct VaultState {
    phase: VaultPhase,
    balance: u32,
    failed_attempts: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VaultEvent {
    Unlock,
    BadPin,
    Deposit(u32),
    Withdraw(u32),
    Lock,
    Noop,
}

struct VaultCtx {
    max_balance: u32,
    allow_bug: bool,
}

struct VaultMachine;

impl HasPhase for VaultState {
    type Phase = VaultPhase;

    fn phase(&self) -> Self::Phase {
        self.phase
    }

    fn is_terminal(&self) -> bool {
        self.phase == VaultPhase::Alarm
    }
}

impl Machine for VaultMachine {
    type State = VaultState;
    type Event = VaultEvent;
    type Effect = ();
    type Ctx = VaultCtx;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        if state.phase == VaultPhase::Alarm {
            return None;
        }

        let mut next = state.clone();
        match (state.phase, event) {
            (VaultPhase::Locked, VaultEvent::Unlock) => {
                next.phase = VaultPhase::Unlocked;
                next.failed_attempts = 0;
            }
            (VaultPhase::Locked, VaultEvent::BadPin) => {
                next.failed_attempts = next.failed_attempts.saturating_add(1);
                if next.failed_attempts >= 3 {
                    next.phase = VaultPhase::Alarm;
                }
            }
            (VaultPhase::Unlocked, VaultEvent::Deposit(amt)) => {
                if ctx.allow_bug {
                    next.balance = next.balance.saturating_add(*amt);
                } else {
                    next.balance = next.balance.saturating_add(*amt).min(ctx.max_balance);
                }
            }
            (VaultPhase::Unlocked, VaultEvent::Withdraw(amt)) => {
                next.balance = next.balance.saturating_sub(*amt);
            }
            (VaultPhase::Unlocked, VaultEvent::Lock) => {
                next.phase = VaultPhase::Locked;
            }
            _ => {}
        }

        Some((next, Vec::new()))
    }
}

fn vault_rules(ctx: &VaultCtx) -> RuleSet<VaultMachine> {
    let max_balance = ctx.max_balance;
    RuleSet::<VaultMachine>::new()
        .invariant("balance_bounded", move |s| {
            ensure(
                s.balance <= 10,
                format!("balance {} exceeded 10", s.balance),
            )
        })
        .pre("positive_max_balance", move |_s, _ev| {
            ensure(max_balance > 0, "max_balance must be positive")
        })
        .post("alarm_is_terminal", |old, _ev, next, effects| {
            ensure(
                !old.is_terminal() || (next == old && effects.is_empty()),
                "terminal alarm state changed",
            )
        })
}

fn vault_events(_state: &VaultState) -> Vec<VaultEvent> {
    vec![
        VaultEvent::Noop,
        VaultEvent::Unlock,
        VaultEvent::BadPin,
        VaultEvent::Deposit(4),
        VaultEvent::Deposit(7),
        VaultEvent::Withdraw(3),
        VaultEvent::Lock,
    ]
}

fn init_vault() -> VaultState {
    VaultState {
        phase: VaultPhase::Locked,
        balance: 0,
        failed_attempts: 0,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct GridCoord([u8; 3]);

impl HasPhase for GridCoord {
    type Phase = [u8; 3];
    fn phase(&self) -> Self::Phase {
        self.0
    }
}

struct WideGrid;

impl Machine for WideGrid {
    type State = GridCoord;
    type Event = usize;
    type Effect = ();
    type Ctx = u8;

    fn transition(state: &Self::State, axis: &usize, side: &u8) -> Option<(Self::State, Vec<()>)> {
        let mut next = state.0;
        next[*axis] = (next[*axis] + 1) % side;
        Some((GridCoord(next), Vec::new()))
    }
}

#[test]
fn parallel_bfs_matches_single_threaded_counts() {
    let ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };
    let seq = verify(
        &init_vault(),
        &ctx,
        &vault_rules(&ctx),
        vault_events,
        VerifyConfig::exhaustive(5_000),
    )
    .expect("single-threaded vault BFS must pass");
    let par = verify_parallel(
        &init_vault(),
        &ctx,
        &vault_rules(&ctx),
        vault_events,
        VerifyConfig::exhaustive(5_000),
    )
    .expect("parallel vault BFS must pass");
    assert_eq!(par, seq);

    // Wide frontier (14^3 = 2,744 states) exercises multi-threaded chunk expansion.
    let side = 14u8;
    let seq_grid = verify::<WideGrid, _>(
        &GridCoord([0, 0, 0]),
        &side,
        &RuleSet::new(),
        |_| vec![0, 1, 2],
        VerifyConfig::exhaustive(3_000),
    )
    .expect("single-threaded grid BFS must pass");
    let par_grid = verify_parallel::<WideGrid, _>(
        &GridCoord([0, 0, 0]),
        &side,
        &RuleSet::new(),
        |_| vec![0, 1, 2],
        VerifyConfig::exhaustive(3_000),
    )
    .expect("parallel grid BFS must pass");
    assert_eq!(par_grid, seq_grid);
    assert!(par_grid.exhaustive);
    assert_eq!(par_grid.states_explored, 14 * 14 * 14);
    assert_eq!(par_grid.transitions_explored, 14 * 14 * 14 * 3);
    assert_eq!(par_grid.phases_reached, 14 * 14 * 14);

    // Bounded depth must also match single-threaded BFS.
    let bounded_cfg = VerifyConfig::exhaustive(3_000).with_max_depth(10);
    let seq_bounded = verify::<WideGrid, _>(
        &GridCoord([0, 0, 0]),
        &side,
        &RuleSet::new(),
        |_| vec![0, 1, 2],
        bounded_cfg,
    )
    .expect("single-threaded depth-bounded BFS must pass");
    let par_bounded = verify_parallel::<WideGrid, _>(
        &GridCoord([0, 0, 0]),
        &side,
        &RuleSet::new(),
        |_| vec![0, 1, 2],
        bounded_cfg,
    )
    .expect("parallel depth-bounded BFS must pass");
    assert_eq!(par_bounded, seq_bounded);
    assert!(!par_bounded.exhaustive);
}

#[test]
fn parallel_bfs_and_fuzz_catch_and_shrink_all_violation_kinds() {
    let bfs_cfg = VerifyConfig::exhaustive(5_000);
    let fuzz_cfg = VerifyConfig::fuzz(400, 24, 0x5EED);

    // 1. Invariant violation (BFS + Fuzz)
    let buggy_ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    let buggy_rules = vault_rules(&buggy_ctx);
    let bfs_inv = verify_parallel(
        &init_vault(),
        &buggy_ctx,
        &buggy_rules,
        vault_events,
        bfs_cfg,
    )
    .expect_err("parallel BFS must catch invariant violation");
    assert_eq!(bfs_inv.kind, ViolationKind::Invariant);
    assert_eq!(bfs_inv.rule, "balance_bounded");
    assert_eq!(bfs_inv.trace.len(), 3);

    let fuzz_inv = verify_parallel(
        &init_vault(),
        &buggy_ctx,
        &buggy_rules,
        vault_events,
        fuzz_cfg,
    )
    .expect_err("parallel fuzz must catch invariant violation");
    assert_eq!(fuzz_inv.kind, ViolationKind::Invariant);
    assert_eq!(fuzz_inv.rule, "balance_bounded");
    // Minimal failing traces are either Unlock+Deposit(4/7)+Deposit(7) (3 steps)
    // or Unlock+Deposit(4)*3 (4 steps), both irreducible under ddmin.
    assert!((3..=4).contains(&fuzz_inv.trace.len()));
    let replayed = buggy_rules
        .check_trace(&init_vault(), &fuzz_inv.trace, &buggy_ctx)
        .expect_err("shrunk fuzz trace must still violate invariant");
    assert_eq!(replayed.kind, ViolationKind::Invariant);
    assert_eq!(replayed.rule, "balance_bounded");

    // 2. Pre-condition violation (BFS + Fuzz)
    let zero_ctx = VaultCtx {
        max_balance: 0,
        allow_bug: false,
    };
    for cfg in [bfs_cfg, fuzz_cfg] {
        let violation = verify_parallel(
            &init_vault(),
            &zero_ctx,
            &vault_rules(&zero_ctx),
            vault_events,
            cfg,
        )
        .expect_err("parallel verifier must catch pre-condition violation");
        assert_eq!(violation.kind, ViolationKind::PreCondition);
        assert_eq!(violation.rule, "positive_max_balance");
        assert_eq!(violation.trace.len(), 1);
    }

    // 3. Post-condition violation (BFS + Fuzz)
    let valid_ctx = VaultCtx {
        max_balance: 10,
        allow_bug: false,
    };
    let post_rules =
        RuleSet::<VaultMachine>::new().post("no_large_deposit", |old, ev, next, _effects| {
            ensure(
                !(old.phase == VaultPhase::Unlocked
                    && *ev == VaultEvent::Deposit(7)
                    && next.balance >= 7),
                "deposit of 7 is forbidden",
            )
        });
    for cfg in [bfs_cfg, fuzz_cfg] {
        let violation = verify_parallel(&init_vault(), &valid_ctx, &post_rules, vault_events, cfg)
            .expect_err("parallel verifier must catch post-condition violation");
        assert_eq!(violation.kind, ViolationKind::PostCondition);
        assert_eq!(violation.rule, "no_large_deposit");
        assert_eq!(
            violation.trace,
            vec![VaultEvent::Unlock, VaultEvent::Deposit(7)]
        );
    }

    // 4. Wide-frontier multi-threaded BFS violation catches and shrinks cleanly.
    let side = 14u8;
    let wide_rules = RuleSet::<WideGrid>::new().invariant("avoid_target", |s| {
        ensure(s.0 != [5, 5, 5], "reached forbidden coordinate [5, 5, 5]")
    });
    let violation = verify_parallel::<WideGrid, _>(
        &GridCoord([0, 0, 0]),
        &side,
        &wide_rules,
        |_| vec![0, 1, 2],
        VerifyConfig::exhaustive(3_000),
    )
    .expect_err("wide parallel BFS must catch forbidden coordinate");
    assert_eq!(violation.kind, ViolationKind::Invariant);
    assert_eq!(violation.rule, "avoid_target");
    assert_eq!(violation.trace.len(), 15);
    assert_eq!(*violation.state, GridCoord([5, 5, 5]));
}

#[test]
fn parallel_verify_from_seeds_preserves_failing_seed_index() {
    let safe_alarm = VaultState {
        phase: VaultPhase::Alarm,
        balance: 0,
        failed_attempts: 0,
    };
    let safe_locked = VaultState {
        phase: VaultPhase::Locked,
        balance: 0,
        failed_attempts: 0,
    };
    let near_limit = VaultState {
        phase: VaultPhase::Unlocked,
        balance: 8,
        failed_attempts: 0,
    };

    let buggy_ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    let events_for_seed_test = |s: &VaultState| match s.phase {
        VaultPhase::Unlocked => vec![VaultEvent::Deposit(4)],
        _ => Vec::new(),
    };
    let seeds = [safe_alarm, safe_locked, near_limit];

    for cfg in [
        VerifyConfig::exhaustive(500),
        VerifyConfig::fuzz(200, 10, 0x5EED),
    ] {
        let violation = verify_parallel_from_seeds(
            &seeds,
            &buggy_ctx,
            &vault_rules(&buggy_ctx),
            events_for_seed_test,
            cfg,
        )
        .expect_err("parallel verifier must preserve seed #2");
        assert_eq!(violation.seed_index, 2);
        assert_eq!(violation.trace, vec![VaultEvent::Deposit(4)]);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FanoutId(u16);

impl HasPhase for FanoutId {
    type Phase = u16;
    fn phase(&self) -> u16 {
        self.0
    }
}

struct WideFanout;

impl Machine for WideFanout {
    type State = FanoutId;
    type Event = u16;
    type Effect = ();
    type Ctx = ();

    fn transition(state: &FanoutId, event: &u16, _ctx: &()) -> Option<(FanoutId, Vec<()>)> {
        if state.0 == 0 {
            Some((FanoutId(*event), Vec::new()))
        } else {
            Some((FanoutId(state.0.saturating_add(1000)), Vec::new()))
        }
    }
}

#[test]
#[should_panic(expected = "boom")]
fn parallel_bfs_propagates_worker_panic_without_deadlock() {
    // Depth 0 expands 0 -> 1..=300 (frontier of 300 >= 256), guaranteeing
    // parallel worker handoff before depth 1 checks state 1200 and panics.
    let rules = RuleSet::<WideFanout>::new().invariant("panic_on_target", |s| {
        if s.0 == 1200 {
            panic!("boom");
        }
        Ok::<(), &'static str>(())
    });

    let _ = verify_parallel::<WideFanout, _>(
        &FanoutId(0),
        &(),
        &rules,
        |s| {
            if s.0 == 0 {
                (1..=300).collect()
            } else {
                vec![0]
            }
        },
        VerifyConfig::exhaustive(2_000),
    );
}

#[test]
fn deterministic_parallel_fuzz_matches_sequential_violation_and_trace() {
    let buggy_ctx = VaultCtx {
        max_balance: 10,
        allow_bug: true,
    };
    let rules = vault_rules(&buggy_ctx);

    for seed in [0x5EED_C0DEu64, 0xCAFE_BABEu64, 0x1234_5678u64, 42u64] {
        // Use >= 256 iterations so verify_parallel spawns multiple fuzz workers.
        let cfg = VerifyConfig::fuzz(512, 32, seed);
        let seq = verify(&init_vault(), &buggy_ctx, &rules, vault_events, cfg)
            .expect_err("sequential fuzz must find violation");
        let par = verify_parallel(&init_vault(), &buggy_ctx, &rules, vault_events, cfg)
            .expect_err("parallel fuzz must find violation");

        assert_eq!(seq.kind, par.kind, "seed={seed:#x}");
        assert_eq!(seq.rule, par.rule, "seed={seed:#x}");
        assert_eq!(seq.message, par.message, "seed={seed:#x}");
        assert_eq!(seq.trace, par.trace, "seed={seed:#x}");
        assert_eq!(seq.steps, par.steps, "seed={seed:#x}");
        assert_eq!(seq.state, par.state, "seed={seed:#x}");
        assert_eq!(seq.seed_index, par.seed_index, "seed={seed:#x}");
        assert_eq!(seq.shrunk_from, par.shrunk_from, "seed={seed:#x}");
        assert_eq!(
            seq.fuzz_repro.map(|r| (r.runs, r.max_steps, r.seed)),
            Some((512, 32, seed))
        );
        assert_eq!(seq.fuzz_repro, par.fuzz_repro, "seed={seed:#x}");
    }

    // Multi-seed deterministic equivalence as well.
    let seeds = vec![
        VaultState {
            phase: VaultPhase::Alarm,
            balance: 0,
            failed_attempts: 0,
        },
        init_vault(),
        VaultState {
            phase: VaultPhase::Unlocked,
            balance: 5,
            failed_attempts: 0,
        },
    ];
    let cfg = VerifyConfig::fuzz(512, 24, 0x9999_AAAA);
    let seq = engine::verify(&seeds, &buggy_ctx, &rules, vault_events, cfg)
        .expect_err("sequential multi-seed fuzz must find violation");
    let par = verify_parallel_from_seeds(&seeds, &buggy_ctx, &rules, vault_events, cfg)
        .expect_err("parallel multi-seed fuzz must find violation");

    assert_eq!(seq.kind, par.kind);
    assert_eq!(seq.rule, par.rule);
    assert_eq!(seq.message, par.message);
    assert_eq!(seq.trace, par.trace);
    assert_eq!(seq.steps, par.steps);
    assert_eq!(seq.seed_index, par.seed_index);
    assert_eq!(seq.shrunk_from, par.shrunk_from);
    assert_eq!(
        seq.fuzz_repro.map(|r| (r.runs, r.max_steps, r.seed)),
        Some((512, 24, 0x9999_AAAA))
    );
    assert_eq!(seq.fuzz_repro, par.fuzz_repro);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum WideReachabilityState {
    Root,
    Branch(u16),
    CycleA,
    CycleB,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WideReachabilityEvent {
    Fanout(u16),
    Finish,
    EnterCycle,
    Flip,
}

struct WideReachabilityMachine;

impl HasPhase for WideReachabilityState {
    type Phase = u8;

    fn phase(&self) -> Self::Phase {
        match self {
            WideReachabilityState::Root => 0,
            WideReachabilityState::Branch(_) => 1,
            WideReachabilityState::CycleA => 2,
            WideReachabilityState::CycleB => 3,
            WideReachabilityState::Done => 4,
        }
    }

    fn is_terminal(&self) -> bool {
        *self == WideReachabilityState::Done
    }
}

impl Machine for WideReachabilityMachine {
    type State = WideReachabilityState;
    type Event = WideReachabilityEvent;
    type Effect = ();
    type Ctx = bool; // true => attach A <-> B livelock cycle behind a wide-frontier branch

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        inject_cycle: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        match (*state, *event) {
            (WideReachabilityState::Root, WideReachabilityEvent::Fanout(i)) => {
                Some((WideReachabilityState::Branch(i), vec![]))
            }
            (WideReachabilityState::Branch(_), WideReachabilityEvent::Finish) => {
                Some((WideReachabilityState::Done, vec![]))
            }
            (WideReachabilityState::Branch(150), WideReachabilityEvent::EnterCycle)
                if *inject_cycle =>
            {
                Some((WideReachabilityState::CycleA, vec![]))
            }
            (WideReachabilityState::CycleA, WideReachabilityEvent::Flip) => {
                Some((WideReachabilityState::CycleB, vec![]))
            }
            (WideReachabilityState::CycleB, WideReachabilityEvent::Flip) => {
                Some((WideReachabilityState::CycleA, vec![]))
            }
            _ => None,
        }
    }
}

fn wide_reachability_events(state: &WideReachabilityState) -> Vec<WideReachabilityEvent> {
    match state {
        // Fanout of 256 >= PARALLEL_MIN_FRONTIER (128) forces sharded parallel worker handoff.
        WideReachabilityState::Root => (0..256).map(WideReachabilityEvent::Fanout).collect(),
        WideReachabilityState::Branch(150) => {
            vec![
                WideReachabilityEvent::Finish,
                WideReachabilityEvent::EnterCycle,
            ]
        }
        WideReachabilityState::Branch(_) => vec![WideReachabilityEvent::Finish],
        WideReachabilityState::CycleA | WideReachabilityState::CycleB => {
            vec![WideReachabilityEvent::Flip]
        }
        WideReachabilityState::Done => vec![],
    }
}

#[test]
fn parallel_bfs_can_always_reach_terminal_wide_frontier() {
    let rules = RuleSet::<WideReachabilityMachine>::new().can_always_reach_terminal();

    // 1. Clean wide frontier: every state reaches Done.
    let seq_ok = verify(
        &WideReachabilityState::Root,
        &false,
        &rules,
        wide_reachability_events,
        VerifyConfig::exhaustive(2_000),
    )
    .expect("sequential wide reachability check must pass");
    let par_ok = verify_parallel(
        &WideReachabilityState::Root,
        &false,
        &rules,
        wide_reachability_events,
        VerifyConfig::exhaustive(2_000),
    )
    .expect("parallel wide reachability check must pass");
    assert_eq!(seq_ok, par_ok);
    assert!(par_ok.exhaustive);
    assert!(!par_ok.has_lints());

    // 2. Wide frontier with CycleA <-> CycleB discovered inside parallel workers.
    let seq_err = verify(
        &WideReachabilityState::Root,
        &true,
        &rules,
        wide_reachability_events,
        VerifyConfig::exhaustive(2_000),
    )
    .expect_err("sequential BFS must catch wide livelock cycle");
    let par_err = verify_parallel(
        &WideReachabilityState::Root,
        &true,
        &rules,
        wide_reachability_events,
        VerifyConfig::exhaustive(2_000),
    )
    .expect_err("parallel BFS must catch wide livelock cycle");

    for (label, err) in [("seq", &seq_err), ("par", &par_err)] {
        assert_eq!(err.kind, ViolationKind::Reachability, "{label}");
        assert_eq!(err.rule, "can_always_reach_terminal", "{label}");
        assert_eq!(*err.state, WideReachabilityState::CycleA, "{label}");
        assert_eq!(
            err.trace,
            vec![
                WideReachabilityEvent::Fanout(150),
                WideReachabilityEvent::EnterCycle,
            ],
            "{label}"
        );
        assert_eq!(err.steps.len(), 2, "{label}");
    }

    // 3. Bounded wide frontier: non-exhaustive emits advisory lint in both seq and parallel.
    let seq_bounded = verify(
        &WideReachabilityState::Root,
        &true,
        &rules,
        wide_reachability_events,
        VerifyConfig::exhaustive(200),
    )
    .expect("bounded seq must not emit false reachability failure");
    let par_bounded = verify_parallel(
        &WideReachabilityState::Root,
        &true,
        &rules,
        wide_reachability_events,
        VerifyConfig::exhaustive(200),
    )
    .expect("bounded par must not emit false reachability failure");
    assert!(!seq_bounded.exhaustive);
    assert!(!par_bounded.exhaustive);
    assert_eq!(seq_bounded.lints, par_bounded.lints);
    assert_eq!(par_bounded.lints.len(), 1);
    assert_eq!(par_bounded.lints[0].rule, "can_always_reach_terminal");
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SkewedState {
    Root,
    Fan(u16),
    Hot,
    Leaf(u16, u64),
}

// Valid Hash implementation (equal states always hash identically) that places the
// single duplicate-flooded Hot state on one shard and concentrates all Leaf states
// onto a shard controlled by `tag`.
impl core::hash::Hash for SkewedState {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        match *self {
            SkewedState::Root => 0u64.hash(state),
            SkewedState::Fan(i) => (100u64 + u64::from(i)).hash(state),
            SkewedState::Hot => 0x1111_1111_1111_1111u64.hash(state),
            SkewedState::Leaf(_, tag) => tag.hash(state),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SkewedEvent {
    ToFan(u16),
    ToHot,
    ToLeaf(u16),
    CheckLeaf,
}

struct SkewedShardMachine;

impl HasPhase for SkewedState {
    type Phase = u8;

    fn phase(&self) -> Self::Phase {
        match self {
            SkewedState::Root => 0,
            SkewedState::Fan(_) => 1,
            SkewedState::Hot => 2,
            SkewedState::Leaf(_, _) => 3,
        }
    }

    fn is_terminal(&self) -> bool {
        matches!(self, SkewedState::Hot | SkewedState::Leaf(_, _))
    }
}

impl Machine for SkewedShardMachine {
    type State = SkewedState;
    type Event = SkewedEvent;
    type Effect = ();
    type Ctx = u64; // hash tag for Leaf states

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        leaf_tag: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        match (*state, *event) {
            (SkewedState::Root, SkewedEvent::ToFan(i)) => Some((SkewedState::Fan(i), vec![])),
            (SkewedState::Fan(_), SkewedEvent::ToHot) => Some((SkewedState::Hot, vec![])),
            (SkewedState::Fan(_), SkewedEvent::ToLeaf(j)) => {
                Some((SkewedState::Leaf(j, *leaf_tag), vec![]))
            }
            (SkewedState::Leaf(j, tag), SkewedEvent::CheckLeaf) => {
                Some((SkewedState::Leaf(j, tag), vec![]))
            }
            _ => None,
        }
    }
}

fn skewed_events(state: &SkewedState) -> Vec<SkewedEvent> {
    match *state {
        // 256 >= PARALLEL_MIN_FRONTIER (128) forces parallel handoff at depth 1.
        SkewedState::Root => (0..256).map(SkewedEvent::ToFan).collect(),
        // Each Fan state floods the single Hot shard with 256 duplicates (65,536 total)
        // while emitting 128 unique Leaf states total on a single fast shard.
        SkewedState::Fan(i) => {
            let mut evs = Vec::with_capacity(257);
            evs.resize(256, SkewedEvent::ToHot);
            if i < 128 {
                evs.push(SkewedEvent::ToLeaf(i));
            }
            evs
        }
        SkewedState::Hot => vec![],
        SkewedState::Leaf(_, _) => vec![SkewedEvent::CheckLeaf],
    }
}

#[test]
fn parallel_bfs_exact_max_states_saturation_under_skewed_shard_load() {
    // Exact reachable states: 1 (Root) + 256 (Fan) + 1 (Hot) + 128 (Leaf) = 386.
    const EXACT_STATES: usize = 1 + 256 + 1 + 128;
    let cfg = VerifyConfig::exhaustive(EXACT_STATES);

    // Try 4 distinct Leaf hash tags so at least one is guaranteed to land on a different
    // shard from Hot regardless of worker count, ensuring the Leaf shard has zero Hot
    // duplicates and finishes far ahead of the Hot shard.
    for leaf_tag in [1u64, 2, 3, 4] {
        // 1. Exact-budget run with Set visited table must be exhaustive and match sequential BFS.
        let seq = verify::<SkewedShardMachine, _>(
            &SkewedState::Root,
            &leaf_tag,
            &RuleSet::new(),
            skewed_events,
            cfg,
        )
        .expect("sequential BFS must pass at exact state budget");
        let par = verify_parallel::<SkewedShardMachine, _>(
            &SkewedState::Root,
            &leaf_tag,
            &RuleSet::new(),
            skewed_events,
            cfg,
        )
        .expect("parallel BFS must pass at exact state budget");

        assert_eq!(par, seq, "leaf_tag={leaf_tag}");
        assert!(
            par.exhaustive,
            "parallel BFS falsely marked exhaustive=false (leaf_tag={leaf_tag})"
        );
        assert_eq!(par.states_explored, EXACT_STATES, "leaf_tag={leaf_tag}");

        // 2. Exact-budget run with reachability (Map visited table) must also be exhaustive and lint-free.
        let reachability_rules = RuleSet::<SkewedShardMachine>::new().can_always_reach_terminal();
        let seq_live = verify::<SkewedShardMachine, _>(
            &SkewedState::Root,
            &leaf_tag,
            &reachability_rules,
            skewed_events,
            cfg,
        )
        .expect("sequential reachability BFS must pass at exact state budget");
        let par_live = verify_parallel::<SkewedShardMachine, _>(
            &SkewedState::Root,
            &leaf_tag,
            &reachability_rules,
            skewed_events,
            cfg,
        )
        .expect("parallel reachability BFS must pass at exact state budget");

        assert_eq!(par_live, seq_live, "leaf_tag={leaf_tag}");
        assert!(par_live.exhaustive, "leaf_tag={leaf_tag}");
        assert!(!par_live.has_lints(), "leaf_tag={leaf_tag}");

        // 3. Violation reachable only when expanding depth-2 Leaf states must never be missed
        //    due to another shard holding speculative unused quota.
        let target = 127u16;
        let rules =
            RuleSet::<SkewedShardMachine>::new().pre("forbid_target_leaf_check", move |s, ev| {
                ensure(
                    !(*s == SkewedState::Leaf(target, leaf_tag) && *ev == SkewedEvent::CheckLeaf),
                    format!("reached forbidden check on Leaf({target})"),
                )
            });
        let err = verify_parallel::<SkewedShardMachine, _>(
            &SkewedState::Root,
            &leaf_tag,
            &rules,
            skewed_events,
            cfg,
        )
        .expect_err(&format!(
            "expected violation for Leaf({target}) with leaf_tag={leaf_tag}"
        ));
        assert_eq!(err.kind, ViolationKind::PreCondition);
        assert_eq!(err.rule, "forbid_target_leaf_check");
        assert_eq!(
            err.trace,
            vec![
                SkewedEvent::ToFan(target),
                SkewedEvent::ToLeaf(target),
                SkewedEvent::CheckLeaf,
            ]
        );
    }
}
