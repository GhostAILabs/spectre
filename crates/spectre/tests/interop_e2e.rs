#![cfg(all(feature = "derive", feature = "verify", feature = "interop"))]

//! End-to-end cross-language verification tests for `spectre::interop` (`spectre-worker/v1`):
//! - Rust backend + real TypeScript Electron client under `flaky()` network + crash recovery
//! - Buggy TS client counterexample, legitimate `null` init, equal-state phase consistency,
//!   and strict JS soundness rejections (`-0`, `{x:undefined}`, expando, forgotten `return`)
//! - Fail-closed transport poisoning, RPC timeout, decode mismatch, and unbound `Default`
//! - Rust ↔ Python worker end-to-end verification

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use spectre::interop::{Remote, RemoteError, Worker};
use spectre::prelude::*;
use spectre::util::network as net_presets;

fn has_tool(bin: &str, require_env: &str) -> bool {
    if Command::new(bin)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return true;
    }
    if std::env::var(require_env).as_deref() == Ok("1") {
        panic!("{require_env}=1 is set, but `{bin}` was not found on PATH");
    }
    false
}

fn spawn_ts_worker() -> Option<Worker> {
    if !has_tool("node", "SPECTRE_REQUIRE_NODE") {
        return None;
    }
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/support/electron_worker.js");
    Some(Worker::spawn("node", [script.as_os_str()]).expect("spawn node worker"))
}

#[derive(Clone, Debug, Deserialize)]
struct ClientView {
    pending_order: Option<u8>,
    confirmed_orders: Vec<u8>,
    retries: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "type")]
enum ClientEvent {
    SubmitOrder { order_id: u8 },
    RetryTimeout,
    BackendAck { order_id: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "type")]
enum ClientEffect {
    SendOrder { order_id: u8 },
}

type ElectronClient = Remote<ClientView, ClientEvent, ClientEffect>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct BackendState {
    processed: Vec<u8>,
    acks_sent: u8,
}

impl HasPhase for BackendState {
    type Phase = &'static str;
    fn phase(&self) -> Self::Phase {
        match self.processed.len() {
            0 => "empty",
            2.. => "complete",
            _ => "partial",
        }
    }
    fn is_terminal(&self) -> bool {
        self.processed.len() >= 2
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum BackendEvent {
    ReceiveOrder { order_id: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BackendEffect {
    AckOrder { order_id: u8 },
}

struct OrderBackend;

impl Machine for OrderBackend {
    type State = BackendState;
    type Event = BackendEvent;
    type Effect = BackendEffect;
    type Ctx = ();

    fn transition(
        s: &BackendState,
        e: &BackendEvent,
        _: &(),
    ) -> Option<(BackendState, Vec<BackendEffect>)> {
        let BackendEvent::ReceiveOrder { order_id } = e;
        if s.acks_sent >= 6 {
            return None;
        }
        let mut processed = s.processed.clone();
        if !processed.contains(order_id) {
            processed.push(*order_id);
            processed.sort_unstable();
        }
        Some((
            BackendState {
                processed,
                acks_sent: s.acks_sent + 1,
            },
            vec![BackendEffect::AckOrder {
                order_id: *order_id,
            }],
        ))
    }
}

#[allow(dead_code)]
#[derive(Machine)]
enum CheckoutApp {
    Backend(OrderBackend),
    Frontend(ElectronClient),
}

fn route(_from: &str, fx: &CheckoutAppEffect) -> Vec<(String, CheckoutAppEvent)> {
    match fx {
        CheckoutAppEffect::Frontend(ClientEffect::SendOrder { order_id }) => vec![(
            "backend".into(),
            CheckoutAppEvent::Backend(BackendEvent::ReceiveOrder {
                order_id: *order_id,
            }),
        )],
        CheckoutAppEffect::Backend(BackendEffect::AckOrder { order_id }) => vec![(
            "frontend".into(),
            CheckoutAppEvent::Frontend(ClientEvent::BackendAck {
                order_id: *order_id,
            }),
        )],
    }
}

fn checkout_rules() -> RuleSet<System<CheckoutApp>> {
    RuleSet::<System<CheckoutApp>>::new()
        .invariant("no_phantom_confirmations", |sys| {
            let CheckoutAppState::Backend(b) = sys.node_state("backend").unwrap() else {
                unreachable!()
            };
            let CheckoutAppState::Frontend(f) = sys.node_state("frontend").unwrap() else {
                unreachable!()
            };
            for id in &f.confirmed_orders {
                if !b.processed.contains(id) {
                    return Err(format!("confirmed unreceived order #{id}"));
                }
            }
            Ok(())
        })
        .invariant("no_duplicate_confirmations", |sys| {
            let CheckoutAppState::Frontend(f) = sys.node_state("frontend").unwrap() else {
                unreachable!()
            };
            let mut seen = f.confirmed_orders.clone();
            seen.sort_unstable();
            seen.dedup();
            if seen.len() != f.confirmed_orders.len() {
                return Err(format!("duplicate confirmation: {:?}", f.confirmed_orders));
            }
            Ok(())
        })
        .invariant("retries_bounded", |sys| {
            let CheckoutAppState::Frontend(f) = sys.node_state("frontend").unwrap() else {
                unreachable!()
            };
            if f.retries > 1 {
                return Err(format!("retries exceeded bound: {}", f.retries));
            }
            Ok(())
        })
}

fn external_events() -> Vec<(&'static str, CheckoutAppEvent)> {
    vec![
        (
            "frontend",
            CheckoutAppEvent::Frontend(ClientEvent::SubmitOrder { order_id: 1 }),
        ),
        (
            "frontend",
            CheckoutAppEvent::Frontend(ClientEvent::SubmitOrder { order_id: 2 }),
        ),
        (
            "frontend",
            CheckoutAppEvent::Frontend(ClientEvent::RetryTimeout),
        ),
    ]
}

#[test]
fn rust_backend_and_ts_electron_client_verified_under_flaky_network_and_crash() {
    let Some(worker) = spawn_ts_worker() else {
        return;
    };
    assert!(worker.machines().iter().any(|m| m == "electron_client"));

    let frontend: ElectronClient = worker.machine("electron_client").unwrap();
    let f_init = frontend.init().unwrap();
    assert!(f_init.pending_order.is_none());
    assert!(f_init.raw_json().contains("\"_uiToast\""));

    let init = System::<CheckoutApp>::init_state([
        (
            "backend",
            CheckoutAppState::Backend(BackendState {
                processed: vec![],
                acks_sent: 0,
            }),
        ),
        ("frontend", CheckoutAppState::Frontend(f_init)),
    ]);

    let crash_handle = frontend.clone();
    let ctx = SystemContext::new(
        CheckoutAppCtx {
            backend: (),
            frontend,
        },
        net_presets::flaky()
            .crash(0.02)
            .max_faults(1)
            .max_in_flight(4),
        route,
    )
    .with_on_crash(move |s| match s {
        CheckoutAppState::Frontend(rs) => CheckoutAppState::Frontend(crash_handle.crash(rs)),
        other => other.clone(),
    });

    let report = System::proof(init, ctx, external_events(), checkout_rules())
        .verify(15_000)
        .assert_ok();
    assert!(report.exhaustive);
    assert!(report.states_explored > 50);
}

#[test]
fn buggy_ts_client_produces_cross_language_counterexample() {
    let Some(worker) = spawn_ts_worker() else {
        return;
    };
    let frontend: ElectronClient = worker.machine("buggy_client").unwrap();
    let init = System::<CheckoutApp>::init_state([
        (
            "backend",
            CheckoutAppState::Backend(BackendState {
                processed: vec![],
                acks_sent: 0,
            }),
        ),
        (
            "frontend",
            CheckoutAppState::Frontend(frontend.init().unwrap()),
        ),
    ]);
    let ctx = SystemContext::new(
        CheckoutAppCtx {
            backend: (),
            frontend,
        },
        Network::new().duplicate(0.1).max_faults(1).max_in_flight(4),
        route,
    );
    let err = System::proof(init, ctx, external_events(), checkout_rules())
        .verify(5_000)
        .expect_err("buggy TS client must fail no_duplicate_confirmations");
    assert_eq!(err.rule, "no_duplicate_confirmations");
    assert!(!err.trace.is_empty());
}

#[test]
fn ts_null_init_phase_consistency_and_strict_soundness_rejections() {
    let Some(worker) = spawn_ts_worker() else {
        return;
    };
    let edge: Remote<serde_json::Value, &str, ClientEffect> = worker.machine("edge_cases").unwrap();

    // Legitimate JSON null initial state
    let init = edge.init().unwrap();
    assert_eq!(init.raw_json(), "null");
    assert_eq!(init.phase().as_ref(), "null_init");

    // Equal canonical wire states report identical phase & terminal
    let (s1, _) = edge.try_step(&init, &"to_unsorted").unwrap().unwrap();
    let (s2, _) = edge.try_step(&init, &"to_sorted").unwrap().unwrap();
    assert_eq!(s1, s2);
    assert_eq!(s1.phase(), s2.phase());
    assert_eq!(s1.is_terminal(), s2.is_terminal());

    // Strict JS wire domain rejections
    for (ev, needle) in [
        ("neg_zero", "-0"),
        ("undef_prop", "undefined"),
        ("expando", "expando"),
        ("forgot_return", "undefined"),
    ] {
        let err = edge.try_step(&init, &ev).unwrap_err();
        match err {
            RemoteError::Worker {
                op: "step",
                message,
                ..
            } => {
                assert!(
                    message.to_lowercase().contains(needle),
                    "ev={ev} msg={message}"
                );
            }
            other => panic!("expected Worker error for {ev}, got {other:?}"),
        }
    }

    // Effect decode mismatch
    assert!(matches!(
        edge.try_step(&init, &"bad_effect"),
        Err(RemoteError::Decode {
            target: "effects",
            ..
        })
    ));
}

#[test]
fn fail_closed_poisoning_timeout_unknown_unbound_and_unsafe_int() {
    // Unbound Default handle fails closed
    let unbound: Remote<serde_json::Value, i64, serde_json::Value> = Remote::default();
    assert!(matches!(
        unbound.init(),
        Err(RemoteError::Worker { op: "init", .. })
    ));

    let Some(worker) = spawn_ts_worker() else {
        return;
    };
    assert!(matches!(
        worker.machine::<serde_json::Value, &str, serde_json::Value>("nope"),
        Err(RemoteError::UnknownMachine { .. })
    ));

    // Unsafe Rust integer and non-finite / -0.0 floats in events rejected before hitting wire
    let int_edge: Remote<serde_json::Value, i64, serde_json::Value> =
        worker.machine("edge_cases").unwrap();
    let init = int_edge.init().unwrap();
    assert!(matches!(
        int_edge.try_step(&init, &i64::MAX),
        Err(RemoteError::Decode {
            target: "event",
            ..
        })
    ));

    let float_edge: Remote<serde_json::Value, f64, serde_json::Value> =
        worker.machine("edge_cases").unwrap();
    for bad in [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -0.0_f64,
        9_007_199_254_740_992.0_f64,
    ] {
        assert!(
            matches!(
                float_edge.try_step(&init, &bad),
                Err(RemoteError::Decode {
                    target: "event",
                    ..
                })
            ),
            "expected Decode error for {bad:?}"
        );
    }

    let raw_edge: Remote<serde_json::Value, Box<serde_json::value::RawValue>, serde_json::Value> =
        worker.machine("edge_cases").unwrap();
    for raw_str in ["{\"a\":1}", "{\n  \"a\": 1\n}"] {
        let raw_val = serde_json::value::RawValue::from_string(raw_str.into()).unwrap();
        assert!(matches!(
            raw_edge.try_step(&init, &raw_val),
            Err(RemoteError::Decode {
                target: "event",
                ..
            })
        ));
    }

    // Unrepresentable Duration::MAX timeout returns RemoteError instead of panicking
    let max_timeout_worker = spawn_ts_worker().unwrap().with_timeout(Duration::MAX);
    let max_edge: Remote<serde_json::Value, &str, serde_json::Value> =
        max_timeout_worker.machine("edge_cases").unwrap();
    assert!(matches!(
        max_edge.init(),
        Err(RemoteError::Worker { op: "init", .. })
    ));

    // Worker crash -> EOF poisons transport; next call fails immediately with poisoned
    let edge: Remote<serde_json::Value, &str, serde_json::Value> =
        worker.machine("edge_cases").unwrap();
    let err = edge.try_step(&init, &"crash_proc").unwrap_err();
    assert!(matches!(err, RemoteError::Worker { op: "step", .. }));
    let err2 = edge.try_step(&init, &"to_sorted").unwrap_err();
    assert!(err2.to_string().contains("poisoned"), "got: {err2}");

    // Timeout -> kills worker & poisons transport; subsequent call fails immediately
    let slow_worker = spawn_ts_worker()
        .unwrap()
        .with_timeout(Duration::from_millis(150));
    let slow: Remote<serde_json::Value, &str, serde_json::Value> =
        slow_worker.machine("edge_cases").unwrap();
    let s0 = slow.init().unwrap();
    let t_err = slow.try_step(&s0, &"hang").unwrap_err();
    assert!(t_err.to_string().contains("timed out"), "got: {t_err}");

    let t0 = Instant::now();
    let p_err = slow.try_step(&s0, &"to_sorted").unwrap_err();
    assert!(p_err.to_string().contains("poisoned"), "got: {p_err}");
    assert!(
        t0.elapsed() < Duration::from_millis(100),
        "poisoned call must fail immediately"
    );
}

#[test]
fn rust_verifies_python_worker_end_to_end() {
    if !has_tool("python3", "SPECTRE_REQUIRE_PYTHON") {
        return;
    }
    let worker_py = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../bindings/python/python/spectre/worker.py");
    let script = r#"
import importlib.util, sys
spec = importlib.util.spec_from_file_location("spectre_worker", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
class Counter:
    init = {"n": 0, "_hidden": 0}
    def phase(self, s): return "done" if s["n"] >= 2 else "counting"
    def terminal(self, s): return s["n"] >= 2
    def transition(self, s, e):
        print("stray stdout", e)
        if e == "inc" and s["n"] < 2:
            return ({"n": s["n"] + 1, "_hidden": s["_hidden"] + 1}, [s["n"] + 1])
        return None
mod.serve({"counter": {"machine": Counter(), "on_crash": lambda s: {"n": s["n"], "_hidden": 0}}})
"#;
    let mut cmd = Command::new("python3");
    cmd.arg("-c").arg(script).arg(&worker_py);
    let worker = Worker::spawn_command(&mut cmd).expect("spawn python3 worker");

    #[derive(Clone, Debug, Deserialize)]
    struct CounterView {
        n: u8,
    }
    let counter: Remote<CounterView, &str, u8> = worker.machine("counter").unwrap();
    let init = counter.init().unwrap();
    assert_eq!(init.n, 0);
    assert!(init.raw_json().contains("\"_hidden\":0"));

    let rules = RuleSet::<Remote<CounterView, &str, u8>>::new()
        .invariant("bounded", |s| s.n <= 2)
        .can_always_reach_terminal();
    let report = Proof::with_ctx(
        init.clone(),
        counter.clone(),
        |_| vec!["inc", "noop"],
        rules,
    )
    .verify(100)
    .assert_ok();
    assert!(report.exhaustive);
    assert_eq!(report.states_explored, 3);

    let (s1, fx) = counter.try_step(&init, &"inc").unwrap().unwrap();
    assert_eq!(fx, vec![1]);
    let crashed = counter.crash(&s1);
    assert_eq!(crashed.n, 1);
    assert!(crashed.raw_json().contains("\"_hidden\":0"));
}

#[test]
fn non_deterministic_worker_detected_by_sampled_recheck_and_proof_verify() {
    if !has_tool("python3", "SPECTRE_REQUIRE_PYTHON") {
        return;
    }
    let worker_py = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../bindings/python/python/spectre/worker.py");
    let script = r#"
import importlib.util, sys
spec = importlib.util.spec_from_file_location("spectre_worker", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class FlipOnSecond:
    init = {"n": 0}
    def __init__(self):
        self.calls = 0
    def phase(self, s): return "p"
    def terminal(self, s): return False
    def transition(self, s, e):
        if e == "flip":
            self.calls += 1
            return ({"n": self.calls}, [self.calls])
        return None

class FlipOnThird:
    init = {"n": 0}
    def __init__(self):
        self.calls = 0
    def phase(self, s): return "p"
    def terminal(self, s): return False
    def transition(self, s, e):
        if e == "flip":
            self.calls += 1
            val = 1 if self.calls <= 2 else 99
            return ({"n": val}, [val])
        return None

class ThrowOnSecond:
    init = {"n": 0}
    def __init__(self):
        self.calls = 0
    def phase(self, s): return "p"
    def terminal(self, s): return False
    def transition(self, s, e):
        if e == "flip":
            self.calls += 1
            if self.calls >= 2:
                raise RuntimeError("transient error on re-check")
            return ({"n": 1}, [1])
        return None

mod.serve({
    "flip_second": {"machine": FlipOnSecond()},
    "flip_third": {"machine": FlipOnThird()},
    "throw_second": {"machine": ThrowOnSecond()},
})
"#;

    let spawn_flaky = || {
        let mut cmd = Command::new("python3");
        cmd.arg("-c").arg(script).arg(&worker_py);
        Worker::spawn_command(&mut cmd).expect("spawn non-deterministic python3 worker")
    };

    #[derive(Clone, Debug, Deserialize)]
    struct FlipView {
        n: u8,
    }

    // 1. Direct try_step: 1st cache hit (hit_index == 0) triggers re-check, detects
    //    mismatch, poisons transport, and fails closed on subsequent cached hits.
    let worker = spawn_flaky();
    let flaky: Remote<FlipView, &str, u8> = worker.machine("flip_second").unwrap();
    let init = flaky.init().unwrap();
    let (s1, fx1) = flaky.try_step(&init, &"flip").unwrap().unwrap();
    assert_eq!(s1.n, 1);
    assert_eq!(fx1, vec![1]);

    let err = flaky.try_step(&init, &"flip").unwrap_err();
    match &err {
        RemoteError::Worker {
            op: "step",
            message,
            ..
        } => {
            assert!(
                message.contains("non-deterministic"),
                "expected non-determinism error, got: {message}"
            );
        }
        other => panic!("expected Worker error on non-deterministic re-check, got: {other:?}"),
    }

    // Subsequent cache hit must fail closed because transport is now poisoned.
    let err2 = flaky.try_step(&init, &"flip").unwrap_err();
    assert!(
        err2.to_string().contains("poisoned"),
        "expected poisoned error after non-determinism detection, got: {err2}"
    );

    // 2. Periodic re-check: worker agrees on the 1st cache hit (hit_index == 0)
    //    and diverges on the 17th cache hit (hit_index == 16).
    let worker2 = spawn_flaky();
    let delayed: Remote<FlipView, &str, u8> = worker2.machine("flip_third").unwrap();
    let init2 = delayed.init().unwrap();
    let _ = delayed.try_step(&init2, &"flip").unwrap().unwrap(); // cache miss (worker call 1)
    for _ in 0..16 {
        // hit_index 0 (worker call 2, agrees) and hit_index 1..=15 (served from cache)
        let (s, fx) = delayed.try_step(&init2, &"flip").unwrap().unwrap();
        assert_eq!(s.n, 1);
        assert_eq!(fx, vec![1]);
    }
    // hit_index 16 triggers periodic re-check (worker call 3 -> returns 99 != 1)
    let delayed_err = delayed.try_step(&init2, &"flip").unwrap_err();
    assert!(
        delayed_err.to_string().contains("non-deterministic"),
        "expected periodic re-check to catch non-determinism, got: {delayed_err}"
    );

    // 3. Proof::verify aborts loudly (panics) with non-determinism + offline-verification notice.
    let worker3 = spawn_flaky();
    let flaky_proof: Remote<FlipView, &str, u8> = worker3.machine("flip_second").unwrap();
    let init3 = flaky_proof.init().unwrap();
    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let rules = RuleSet::<Remote<FlipView, &str, u8>>::new().invariant("always_ok", |_| true);
        let _ = Proof::with_ctx(init3, flaky_proof, |_| vec!["flip", "flip"], rules).verify(100);
    }));
    let payload =
        panic_res.expect_err("Proof::verify must abort loudly on non-deterministic worker");
    let msg = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied())
        .unwrap_or("");
    assert!(
        msg.contains("non-deterministic"),
        "expected panic to mention non-determinism, got: {msg}"
    );
    assert!(
        msg.contains("offline verification only"),
        "expected panic to mention offline-verification-only guard, got: {msg}"
    );

    // 4. Worker returns ok:false (exception) on re-check after succeeding initially:
    //    must poison the transport so subsequent unsampled cache hits fail closed.
    let worker4 = spawn_flaky();
    let flaky_err: Remote<FlipView, &str, u8> = worker4.machine("throw_second").unwrap();
    let init4 = flaky_err.init().unwrap();
    let (s4, fx4) = flaky_err.try_step(&init4, &"flip").unwrap().unwrap();
    assert_eq!(s4.n, 1);
    assert_eq!(fx4, vec![1]);

    let recheck_err = flaky_err.try_step(&init4, &"flip").unwrap_err();
    assert!(
        recheck_err.to_string().contains("non-deterministic"),
        "expected non-determinism error on failing re-check, got: {recheck_err}"
    );
    let after_err = flaky_err.try_step(&init4, &"flip").unwrap_err();
    assert!(
        after_err.to_string().contains("poisoned"),
        "expected subsequent unsampled cache hit to fail closed as poisoned, got: {after_err}"
    );
}
