#![cfg(all(feature = "smt", feature = "derive"))]

use std::process::Command;
use std::time::Duration;

use spectre::smt::backend::{
    BuiltIn, Cvc5, Z3, solve_via_incremental_smtlib_command, solve_via_smtlib_command,
};
use spectre::smt::{
    self, Bool, Enum, I32, I64, Int, SmtBackend, SmtConfig, SmtEnum, SmtEvent, SmtOutcome,
    SmtPhase, SmtProof, SmtReport, SmtState, Step, Symbolic, U32, U64,
};
use spectre::{HasPhase, Machine};

fn has_binary(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

// ============================================================================
// Billion-Scale Bounded Counter (BuiltIn Proved & Counterexample)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
struct OrdersState {
    orders: U64,
}

impl HasPhase for OrdersState {
    type Phase = ();
    fn phase(&self) {}
}

#[derive(Clone, Debug, SmtEvent)]
enum OrdersEvent {
    Submit,
    Fill,
}

struct BillionOrdersMachine;

impl Symbolic for BillionOrdersMachine {
    fn step(s: &OrdersState, e: &OrdersEvent) -> Step<OrdersState> {
        match e {
            OrdersEvent::Submit => smt::when(
                s.orders.lt(1_000_000_000),
                OrdersState {
                    orders: &s.orders + 1,
                },
            ),
            OrdersEvent::Fill => smt::when(
                s.orders.gt(0),
                OrdersState {
                    orders: &s.orders - 1,
                },
            ),
        }
    }
}

impl Machine for BillionOrdersMachine {
    type State = OrdersState;
    type Event = OrdersEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &OrdersState, e: &OrdersEvent, _: &()) -> Option<(OrdersState, Vec<()>)> {
        smt::run(Self::step(s, e))
    }
}

#[test]
fn proves_billion_order_bound_via_interval_refinement() {
    let init = OrdersState {
        orders: U64::new(0),
    };
    let report = SmtProof::for_machine::<BillionOrdersMachine>(&init)
        .invariant("within_cap", |s| s.orders.le(1_000_000_000))
        .verify::<BuiltIn>()
        .assert_ok();

    assert!(report.is_proved());
    assert!(report.obligations_checked >= 2);
}

struct OffByOneOrdersMachine;

impl Symbolic for OffByOneOrdersMachine {
    fn step(s: &OrdersState, e: &OrdersEvent) -> Step<OrdersState> {
        match e {
            // Bug: allows orders == 1_000_000_000 to increment to 1_000_000_001!
            OrdersEvent::Submit => smt::when(
                s.orders.le(1_000_000_000),
                OrdersState {
                    orders: &s.orders + 1,
                },
            ),
            OrdersEvent::Fill => smt::when(
                s.orders.gt(0),
                OrdersState {
                    orders: &s.orders - 1,
                },
            ),
        }
    }
}

impl Machine for OffByOneOrdersMachine {
    type State = OrdersState;
    type Event = OrdersEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &OrdersState, e: &OrdersEvent, _: &()) -> Option<(OrdersState, Vec<()>)> {
        smt::run(Self::step(s, e))
    }
}

#[test]
fn catches_subtle_billion_scale_off_by_one_bug() {
    let init = OrdersState {
        orders: U64::new(0),
    };
    let report = SmtProof::for_machine::<OffByOneOrdersMachine>(&init)
        .invariant("within_cap", |s| s.orders.le(1_000_000_000))
        .verify::<BuiltIn>();

    assert!(report.is_counterexample());
    assert!(report.is_inductive_step());
    match &report.outcome {
        SmtOutcome::Counterexample {
            phase,
            invariant,
            values,
            ..
        } => {
            assert_eq!(*phase, SmtPhase::Step("Submit".to_string()));
            assert_eq!(invariant, "within_cap");
            assert_eq!(values.get("orders"), Some(&1_000_000_000));
        }
        other => panic!("expected step counterexample, got {other:?}"),
    }
}

#[test]
fn catches_base_case_violation() {
    let init = OrdersState {
        orders: U64::new(500),
    };
    let report = SmtProof::for_machine::<BillionOrdersMachine>(&init)
        .invariant("small_cap", |s| s.orders.le(100))
        .verify::<BuiltIn>();

    assert!(report.is_counterexample());
    assert!(!report.is_inductive_step());
    match &report.outcome {
        SmtOutcome::Counterexample {
            phase,
            invariant,
            values,
            ..
        } => {
            assert_eq!(*phase, SmtPhase::Base);
            assert_eq!(invariant, "small_cap");
            assert_eq!(values.get("orders"), Some(&500));
        }
        other => panic!("expected base counterexample, got {other:?}"),
    }
}

// ============================================================================
// Relational Conservation (Ledger: BuiltIn Unknown, Z3 & Cvc5 Proved / Refuted)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
struct LedgerState {
    available: U64,
    reserved: U64,
}

impl HasPhase for LedgerState {
    type Phase = ();
    fn phase(&self) {}
}

#[derive(Clone, Debug, SmtEvent)]
enum LedgerEvent {
    Reserve { amount: U64 },
    Release { amount: U64 },
}

struct LedgerMachine;

impl Symbolic for LedgerMachine {
    fn step(s: &LedgerState, e: &LedgerEvent) -> Step<LedgerState> {
        match e {
            LedgerEvent::Reserve { amount } => smt::when(
                amount.gt(0) & s.available.ge(amount) & (&s.reserved + amount).le(1_000_000_000),
                LedgerState {
                    available: &s.available - amount,
                    reserved: &s.reserved + amount,
                },
            ),
            LedgerEvent::Release { amount } => smt::when(
                amount.gt(0) & s.reserved.ge(amount) & (&s.available + amount).le(1_000_000_000),
                LedgerState {
                    available: &s.available + amount,
                    reserved: &s.reserved - amount,
                },
            ),
        }
    }
}

impl Machine for LedgerMachine {
    type State = LedgerState;
    type Event = LedgerEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &LedgerState, e: &LedgerEvent, _: &()) -> Option<(LedgerState, Vec<()>)> {
        smt::run(Self::step(s, e))
    }
}

struct BuggyLedgerMachine;

impl Symbolic for BuggyLedgerMachine {
    fn step(s: &LedgerState, e: &LedgerEvent) -> Step<LedgerState> {
        match e {
            // Bug: mints +1 on every reserve!
            LedgerEvent::Reserve { amount } => smt::when(
                amount.gt(0)
                    & s.available.ge(amount)
                    & (&s.reserved + amount + 1).le(1_000_000_000),
                LedgerState {
                    available: &s.available - amount,
                    reserved: &s.reserved + amount + 1,
                },
            ),
            LedgerEvent::Release { amount } => smt::when(
                amount.gt(0) & s.reserved.ge(amount) & (&s.available + amount).le(1_000_000_000),
                LedgerState {
                    available: &s.available + amount,
                    reserved: &s.reserved - amount,
                },
            ),
        }
    }
}

impl Machine for BuggyLedgerMachine {
    type State = LedgerState;
    type Event = LedgerEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &LedgerState, e: &LedgerEvent, _: &()) -> Option<(LedgerState, Vec<()>)> {
        smt::run(Self::step(s, e))
    }
}

#[test]
fn built_in_returns_unknown_on_relational_invariant() {
    let init = LedgerState {
        available: U64::new(1_000_000),
        reserved: U64::new(0),
    };
    let report = SmtProof::for_machine::<LedgerMachine>(&init)
        .invariant("conservation", |s| {
            (&s.available + &s.reserved).eq(1_000_000)
        })
        .verify::<BuiltIn>();

    assert!(report.is_unknown(), "got: {}", report.format_pretty());
}

#[test]
fn z3_and_cvc5_prove_conservation_and_refute_buggy_ledger() {
    let init = LedgerState {
        available: U64::new(1_000_000),
        reserved: U64::new(0),
    };

    if has_binary("z3") {
        let proved = SmtProof::for_machine::<LedgerMachine>(&init)
            .invariant("conservation", |s| {
                (&s.available + &s.reserved).eq(1_000_000)
            })
            .verify::<Z3>()
            .assert_ok();
        assert!(proved.is_proved());

        let refuted = SmtProof::for_machine::<BuggyLedgerMachine>(&init)
            .invariant("conservation", |s| {
                (&s.available + &s.reserved).eq(1_000_000)
            })
            .verify::<Z3>();
        assert!(refuted.is_counterexample());
        assert!(refuted.is_inductive_step());
    }

    if has_binary("cvc5") {
        let proved = SmtProof::for_machine::<LedgerMachine>(&init)
            .invariant("conservation", |s| {
                (&s.available + &s.reserved).eq(1_000_000)
            })
            .verify::<Cvc5>()
            .assert_ok();
        assert!(proved.is_proved());

        let refuted = SmtProof::for_machine::<BuggyLedgerMachine>(&init)
            .invariant("conservation", |s| {
                (&s.available + &s.reserved).eq(1_000_000)
            })
            .verify::<Cvc5>();
        assert!(refuted.is_counterexample());
    }
}

// ============================================================================
// Div / Rem (Mod) and Parameterized Events
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
struct QuotaState {
    credits: U64,
    buckets: U64,
}

impl HasPhase for QuotaState {
    type Phase = ();
    fn phase(&self) {}
}

#[derive(Clone, Debug, SmtEvent)]
enum QuotaEvent {
    Add { amount: U64 },
}

struct QuotaMachine;

impl Symbolic for QuotaMachine {
    fn step(s: &QuotaState, e: &QuotaEvent) -> Step<QuotaState> {
        match e {
            QuotaEvent::Add { amount } => smt::when(
                amount.gt(0) & amount.le(1_000) & s.credits.le(1_000_000),
                QuotaState {
                    credits: &s.credits + amount,
                    buckets: (&s.credits + amount).div(10),
                },
            ),
        }
    }
}

impl Machine for QuotaMachine {
    type State = QuotaState;
    type Event = QuotaEvent;
    type Effect = ();
    type Ctx = ();

    fn transition(s: &QuotaState, e: &QuotaEvent, _: &()) -> Option<(QuotaState, Vec<()>)> {
        smt::run(Self::step(s, e))
    }
}

#[test]
fn div_rem_and_params_work_with_smtlib2_z3_and_cvc5() {
    let init = QuotaState {
        credits: U64::new(0),
        buckets: U64::new(0),
    };
    let builder = SmtProof::for_machine::<QuotaMachine>(&init)
        .invariant("buckets_exact", |s| s.buckets.eq(s.credits.div(10)))
        .invariant("rem_bounded", |s| s.credits.rem(10).lt(10));

    let step_smt = builder.to_smtlib2_step(0);
    assert!(step_smt.contains("div"), "expected div in:\n{step_smt}");
    assert!(step_smt.contains("mod"), "expected mod in:\n{step_smt}");

    if has_binary("z3") {
        let rep = builder.verify::<Z3>().assert_ok();
        assert!(rep.is_proved());
    }
    if has_binary("cvc5") {
        let rep = builder.verify::<Cvc5>().assert_ok();
        assert!(rep.is_proved());
    }
}

// ============================================================================
// Assumptions, Vacuous Detection, Zero-Invariant Guard, Formatters
// ============================================================================

#[test]
fn assume_constrains_proof_records_names_and_detects_vacuous() {
    let init = OrdersState {
        orders: U64::new(0),
    };

    // Valid assumption recorded in report.assumptions()
    let proved = SmtProof::for_machine::<BillionOrdersMachine>(&init)
        .assume("cap_assumption", |s| s.orders.le(1_000_000_000))
        .invariant("within_cap", |s| s.orders.le(1_000_000_000))
        .verify::<BuiltIn>()
        .assert_ok();
    assert!(proved.is_proved());
    assert_eq!(proved.assumptions(), &["cap_assumption".to_string()]);
    assert!(proved.format_pretty().contains("cap_assumption"));
    assert!(proved.format_json().contains("\"assumptions\""));

    // Contradictory assumption makes init unsatisfiable -> Vacuous
    let vacuous = SmtProof::for_machine::<BillionOrdersMachine>(&init)
        .assume("impossible", |s| s.orders.gt(10))
        .invariant("within_cap", |s| s.orders.le(1_000_000_000))
        .verify::<BuiltIn>();
    assert!(vacuous.is_vacuous(), "got: {}", vacuous.format_pretty());
}

#[test]
#[should_panic(expected = "vacuous")]
fn assert_ok_panics_loudly_on_vacuous_init() {
    let init = OrdersState {
        orders: U64::new(0),
    };
    let _ = SmtProof::for_machine::<BillionOrdersMachine>(&init)
        .assume("contradiction", |s| s.orders.gt(0))
        .invariant("within_cap", |s| s.orders.le(1_000_000_000))
        .verify::<BuiltIn>()
        .assert_ok();
}

#[test]
fn zero_invariant_proof_does_not_report_proved() {
    #[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
    struct UnboundedState {
        x: Int,
    }
    impl HasPhase for UnboundedState {
        type Phase = ();
        fn phase(&self) {}
    }
    #[derive(Clone, Debug, SmtEvent)]
    enum UnboundedEvent {
        Noop,
    }
    struct UnboundedMachine;
    impl Symbolic for UnboundedMachine {
        fn step(s: &UnboundedState, _e: &UnboundedEvent) -> Step<UnboundedState> {
            smt::when(true, s.clone())
        }
    }
    impl Machine for UnboundedMachine {
        type State = UnboundedState;
        type Event = UnboundedEvent;
        type Effect = ();
        type Ctx = ();
        fn transition(
            s: &UnboundedState,
            e: &UnboundedEvent,
            _: &(),
        ) -> Option<(UnboundedState, Vec<()>)> {
            smt::run(Self::step(s, e))
        }
    }

    let report = SmtProof::for_machine::<UnboundedMachine>(&UnboundedState { x: Int::new(0) })
        .verify::<BuiltIn>();
    assert!(
        !report.is_proved() && report.is_vacuous(),
        "proof with zero invariants and no bounds must not report Proved, got: {:?}",
        report.outcome
    );
}

#[test]
fn smt_report_formatters_and_smtlib2_emission() {
    let init = OrdersState {
        orders: U64::new(0),
    };
    let builder = SmtProof::for_machine::<BillionOrdersMachine>(&init)
        .invariant("within_cap", |s| s.orders.le(1_000_000_000));

    let base_smt = builder.to_smtlib2_base();
    assert!(base_smt.contains("orders") && base_smt.contains("Int"));
    assert!(base_smt.contains("(check-sat)"));

    let step_smt = builder.to_smtlib2_step(0);
    assert!(step_smt.contains("orders") && step_smt.contains("Int"));
    assert!(step_smt.contains("(check-sat)"));

    let proved = builder.verify::<BuiltIn>();
    assert!(proved.format_pretty().contains("proved"));
    assert!(proved.format_compact().contains("PASS [smt]"));
    assert!(proved.format_json().contains("\"status\":\"proved\""));

    let cex = SmtProof::for_machine::<OffByOneOrdersMachine>(&init)
        .invariant("within_cap", |s| s.orders.le(1_000_000_000))
        .verify::<BuiltIn>();
    assert!(cex.format_pretty().contains("error[smt]: within_cap"));
    assert!(cex.format_compact().contains("FAIL [smt]"));
    assert!(cex.format_json().contains("\"status\":\"counterexample\""));

    let unk = SmtProof::for_machine::<LedgerMachine>(&LedgerState {
        available: U64::new(100),
        reserved: U64::new(0),
    })
    .invariant("conservation", |s| (&s.available + &s.reserved).eq(100))
    .verify::<BuiltIn>();
    assert!(unk.format_pretty().contains("warning[smt]: conservation"));
    assert!(unk.format_compact().contains("UNKNOWN [smt]"));
    assert!(unk.format_json().contains("\"status\":\"unknown\""));
}

// ============================================================================
// Custom SmtBackend, Missing Binary, and Fake External Solver Scripts
// ============================================================================

#[test]
fn custom_smt_backend_and_missing_binary_return_unknown_cleanly() {
    struct CustomBackend;

    impl SmtBackend for CustomBackend {
        fn name(&self) -> &'static str {
            "custom-test-solver"
        }

        fn solve(&self, proof: &SmtProof, config: &SmtConfig) -> SmtReport {
            solve_via_smtlib_command(
                self.name(),
                "nonexistent-spectre-solver-binary-xyz",
                &[],
                proof,
                config,
            )
        }
    }

    let init = LedgerState {
        available: U64::new(100),
        reserved: U64::new(0),
    };
    let builder = SmtProof::for_machine::<LedgerMachine>(&init)
        .invariant("conservation", |s| (&s.available + &s.reserved).eq(100));

    let missing_z3 = builder.verify_with(
        &Z3::with_binary("nonexistent-z3-binary-xyz"),
        SmtConfig::default().with_timeout(Duration::from_secs(2)),
    );
    assert!(missing_z3.is_unknown());

    let custom_res = builder.verify_with(&CustomBackend, SmtConfig::default());
    assert!(custom_res.is_unknown());
}

#[cfg(unix)]
#[test]
fn fake_external_solver_unsat_and_incremental_session() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "spectre_smt_fake_solver_{}_{}",
        std::process::id(),
        id
    ));
    fs::create_dir_all(&dir).unwrap();
    let script = dir.join("fake_solver.sh");
    fs::write(
        &script,
        "#!/bin/sh\nwhile IFS= read -r line; do\n  case \"$line\" in\n    *check-sat*) echo \"unsat\" ;;\n    *exit*) break ;;\n  esac\ndone\n",
    )
    .unwrap();
    let mut perms = fs::metadata(&script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script, perms).unwrap();

    struct FakeIncrementalBackend(String);

    impl SmtBackend for FakeIncrementalBackend {
        fn name(&self) -> &'static str {
            "fake-incremental"
        }

        fn solve(&self, proof: &SmtProof, config: &SmtConfig) -> SmtReport {
            solve_via_incremental_smtlib_command(self.name(), &self.0, &[], proof, config)
        }
    }

    let init = LedgerState {
        available: U64::new(100),
        reserved: U64::new(0),
    };
    let report = SmtProof::for_machine::<LedgerMachine>(&init)
        .invariant("conservation", |s| (&s.available + &s.reserved).eq(100))
        .verify_with(
            &FakeIncrementalBackend(script.to_string_lossy().into_owned()),
            SmtConfig::default().with_timeout(Duration::from_secs(2)),
        );

    let _ = fs::remove_dir_all(&dir);

    assert!(report.is_proved(), "got: {}", report.format_pretty());
    assert_eq!(
        report.outcome,
        SmtOutcome::Proved {
            method: "fake-incremental"
        }
    );
}

// ============================================================================
// Dual-Mode Machine Types: Actor + BFS + Fuzz + System + SMT
// ============================================================================

#[test]
fn smt_machine_types_work_in_actor_bfs_fuzz_system_and_smt_proof() {
    use spectre::verify::{Proof, RuleSet, VerifyConfig};
    use spectre::{Actor, Network, System, SystemContext, VerifyResultExt};

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, SmtEnum)]
    enum OrderPhase {
        Draft,
        Open,
        Closed,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
    struct OrderState {
        phase: Enum<OrderPhase>,
        balance: U64,
        reserved: U64,
        frozen: Bool,
    }

    impl HasPhase for OrderState {
        type Phase = OrderPhase;

        fn phase(&self) -> OrderPhase {
            self.phase.get()
        }

        fn is_terminal(&self) -> bool {
            self.phase.get() == OrderPhase::Closed
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Hash, SmtEvent)]
    enum OrderEvent {
        Open,
        Deposit { amount: U64 },
        Reserve { amount: U64 },
        Freeze,
        Close,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum OrderEffect {
        Opened,
        Deposited,
        Closed,
    }

    const MAX_BALANCE: u64 = 1_000_000;

    struct OrderMachine;

    impl Symbolic for OrderMachine {
        fn step(s: &Self::State, e: &Self::Event) -> Step<Self::State, Self::Effect> {
            match e {
                OrderEvent::Open => smt::when_with(
                    s.phase.is(OrderPhase::Draft),
                    OrderState {
                        phase: Enum::new(OrderPhase::Open),
                        ..s.clone()
                    },
                    vec![OrderEffect::Opened],
                ),
                OrderEvent::Deposit { amount } => smt::when_with(
                    s.phase.is(OrderPhase::Open)
                        & !&s.frozen
                        & amount.gt(0)
                        & amount.le(MAX_BALANCE / 2)
                        & s.balance.le(MAX_BALANCE / 2),
                    OrderState {
                        balance: &s.balance + amount,
                        ..s.clone()
                    },
                    vec![OrderEffect::Deposited],
                ),
                OrderEvent::Reserve { amount } => smt::when(
                    s.phase.is(OrderPhase::Open)
                        & !&s.frozen
                        & amount.gt(0)
                        & amount.le(10)
                        & s.balance.ge(10)
                        & s.reserved.le(MAX_BALANCE / 2),
                    OrderState {
                        balance: &s.balance - amount,
                        reserved: &s.reserved + amount,
                        ..s.clone()
                    },
                ),
                OrderEvent::Freeze => smt::when(
                    s.phase.is(OrderPhase::Open) & !&s.frozen,
                    OrderState {
                        frozen: Bool::new(true),
                        ..s.clone()
                    },
                ),
                OrderEvent::Close => smt::when_with(
                    s.phase.is(OrderPhase::Open) & s.balance.eq(0) & s.reserved.eq(0),
                    OrderState {
                        phase: Enum::new(OrderPhase::Closed),
                        ..s.clone()
                    },
                    vec![OrderEffect::Closed],
                ),
            }
        }
    }

    impl Machine for OrderMachine {
        type State = OrderState;
        type Event = OrderEvent;
        type Effect = OrderEffect;
        type Ctx = ();

        fn transition(
            state: &Self::State,
            event: &Self::Event,
            _ctx: &(),
        ) -> Option<(Self::State, Vec<Self::Effect>)> {
            smt::run(Self::step(state, event))
        }
    }

    let init = OrderState {
        phase: Enum::new(OrderPhase::Draft),
        balance: U64::new(0),
        reserved: U64::new(0),
        frozen: Bool::new(false),
    };

    // 1. Production Actor execution (including rejected branch with potential underflow).
    let mut actor = Actor::<OrderMachine>::standalone(init.clone(), ());
    let r1 = actor.step(&OrderEvent::Open);
    assert!(r1.accepted);
    assert_eq!(r1.effects.into_vec(), vec![OrderEffect::Opened]);
    let r_underflow_rejected = actor.step(&OrderEvent::Reserve {
        amount: U64::new(50),
    });
    assert!(!r_underflow_rejected.accepted);
    assert_eq!(actor.state().balance.get(), 0);
    let r2 = actor.step(&OrderEvent::Deposit {
        amount: U64::new(100),
    });
    assert!(r2.accepted);
    assert_eq!(r2.effects.into_vec(), vec![OrderEffect::Deposited]);
    assert_eq!(actor.state().balance.get(), 100);
    let r3 = actor.step(&OrderEvent::Reserve {
        amount: U64::new(10),
    });
    assert!(r3.accepted);
    assert_eq!(actor.state().balance.get(), 90);
    assert_eq!(actor.state().reserved.get(), 10);

    // 2. Concrete BFS Proof works identically on the same Machine.
    let bfs_events = |_s: &OrderState| {
        vec![
            OrderEvent::Open,
            OrderEvent::Deposit {
                amount: U64::new(10),
            },
            OrderEvent::Reserve {
                amount: U64::new(10),
            },
            OrderEvent::Freeze,
            OrderEvent::Close,
        ]
    };
    let bfs_rules = RuleSet::<OrderMachine>::new().invariant("total_bounded", |s| {
        s.balance.get() + s.reserved.get() <= MAX_BALANCE
    });
    let bfs_report = Proof::<OrderMachine, _>::new(init.clone(), bfs_events, bfs_rules)
        .verify(VerifyConfig::exhaustive(50))
        .assert_ok_bounded();
    assert!(bfs_report.states_explored > 1);

    // 3. Fuzz mode works identically.
    let fuzz_rules = RuleSet::<OrderMachine>::new()
        .invariant("balance_bounded", |s| s.balance.get() <= MAX_BALANCE);
    let fuzz_report = Proof::<OrderMachine, _>::new(init.clone(), bfs_events, fuzz_rules)
        .verify(VerifyConfig::fuzz(10, 20, 42))
        .assert_ok_bounded();
    assert!(fuzz_report.states_explored >= 1);

    // 4. System composer works with OrderMachine.
    let sys_init = System::<OrderMachine>::init_state([("a", init.clone()), ("b", init.clone())]);
    let sys_ctx = SystemContext::<OrderMachine>::new(
        (),
        Network::new().max_in_flight(2),
        |_from, _fx| vec![],
    );
    let sys_rules = RuleSet::<System<OrderMachine>>::new().invariant("nodes_bounded", |st| {
        st.nodes
            .values()
            .all(|n| n.state.balance.get() <= MAX_BALANCE)
    });
    let sys_report = Proof::<System<OrderMachine>, _>::with_ctx(
        sys_init,
        sys_ctx.clone(),
        |st| {
            System::<OrderMachine>::events_for(
                st,
                &sys_ctx,
                &[
                    ("a".to_string(), OrderEvent::Open),
                    (
                        "a".to_string(),
                        OrderEvent::Deposit {
                            amount: U64::new(5),
                        },
                    ),
                ],
            )
        },
        sys_rules,
    )
    .verify(VerifyConfig::exhaustive(20))
    .assert_ok_bounded();
    assert!(sys_report.states_explored >= 1);

    // 5. Symbolic inductive proof via SmtProof::for_machine::<OrderMachine>(&init).
    let smt_report = SmtProof::for_machine::<OrderMachine>(&init)
        .invariant("balance_bounded", |s| s.balance.le(MAX_BALANCE))
        .invariant("reserved_bounded", |s| s.reserved.le(MAX_BALANCE))
        .invariant("closed_empty", |s| {
            s.phase
                .is(OrderPhase::Closed)
                .implies(s.balance.eq(0) & s.reserved.eq(0))
        })
        .verify::<BuiltIn>()
        .assert_ok();
    assert!(smt_report.is_proved());
}

#[test]
fn smt_machine_types_automatically_catch_u64_overflow() {
    #[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
    struct CounterState {
        count: U64,
    }

    impl HasPhase for CounterState {
        type Phase = ();
        fn phase(&self) {}
    }

    #[derive(Clone, Debug, SmtEvent)]
    enum CounterEvent {
        // Missing overflow guard on `count + delta`!
        Add { delta: U64 },
    }

    struct LeakyCounter;

    impl Symbolic for LeakyCounter {
        fn step(s: &Self::State, e: &Self::Event) -> Step<Self::State> {
            match e {
                CounterEvent::Add { delta } => smt::when(
                    delta.gt(0),
                    CounterState {
                        count: &s.count + delta,
                    },
                ),
            }
        }
    }

    impl Machine for LeakyCounter {
        type State = CounterState;
        type Event = CounterEvent;
        type Effect = ();
        type Ctx = ();

        fn transition(
            s: &Self::State,
            e: &Self::Event,
            _ctx: &(),
        ) -> Option<(Self::State, Vec<()>)> {
            smt::run(Self::step(s, e))
        }
    }

    let init = CounterState { count: U64::new(0) };
    let report = SmtProof::for_machine::<LeakyCounter>(&init)
        .invariant("non_neg", |s| s.count.ge(0))
        .verify::<BuiltIn>();
    assert!(
        report.is_counterexample(),
        "expected automatic U64 upper-bound overflow counterexample, got: {}",
        report.format_pretty()
    );
}

#[test]
fn smt_machine_types_all_integer_widths_and_step_or() {
    #[derive(Clone, Debug, PartialEq, Eq, Hash, SmtState)]
    struct WideState {
        a: I32,
        b: U32,
        c: I64,
        d: Int,
    }

    impl HasPhase for WideState {
        type Phase = ();
        fn phase(&self) {}
    }

    #[derive(Clone, Debug, SmtEvent)]
    enum WideEvent {
        Bump,
        Reset,
    }

    struct WideMachine;

    impl Symbolic for WideMachine {
        fn step(s: &Self::State, e: &Self::Event) -> Step<Self::State> {
            match e {
                WideEvent::Bump => smt::when(
                    s.a.lt(100) & s.b.lt(100) & s.c.lt(100),
                    WideState {
                        a: &s.a + 1,
                        b: &s.b + 1,
                        c: &s.c + 1,
                        d: &s.d + 1,
                    },
                )
                .or(smt::when(
                    s.a.ge(100),
                    WideState {
                        a: I32::new(0),
                        b: U32::new(0),
                        c: I64::new(0),
                        d: &s.d + 1,
                    },
                )),
                WideEvent::Reset => Step::reject(),
            }
        }
    }

    impl Machine for WideMachine {
        type State = WideState;
        type Event = WideEvent;
        type Effect = ();
        type Ctx = ();

        fn transition(
            s: &Self::State,
            e: &Self::Event,
            _ctx: &(),
        ) -> Option<(Self::State, Vec<()>)> {
            smt::run(Self::step(s, e))
        }
    }

    let init = WideState {
        a: I32::new(0),
        b: U32::new(0),
        c: I64::new(0),
        d: Int::new(0),
    };

    let report = SmtProof::for_machine::<WideMachine>(&init)
        .invariant("a_range", |s| s.a.ge(0) & s.a.le(100))
        .invariant("b_range", |s| s.b.le(100))
        .invariant("c_range", |s| s.c.ge(0) & s.c.le(100))
        .invariant("d_non_neg", |s| s.d.ge(0))
        .verify::<BuiltIn>()
        .assert_ok();
    assert!(report.is_proved());
}
