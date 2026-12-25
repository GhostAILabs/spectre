#![cfg(all(feature = "derive", feature = "verify"))]

//! Integration tests for `System<M>`, `#[derive(Machine)]`, and tunable `Network`:
//! 1. Dynamic 3-node Raft cluster (`System<RaftMachine>`) catching split-brain under
//!    partition and preserving durable term across crash/restart via `on_crash`.
//! 2. Mixed heterogeneous + multi-instance topology (`2 Clients + 1 Order + 1 Ledger` via
//!    `#[derive(Machine)]` + `System<Service>`) passing on `util::network::clean()`, catching
//!    non-idempotent double-debit on `Network::new().duplicate(0.1).max_faults(1)`, and
//!    preserving durable state on crash.
//! 3. Canonical sorted-bag BFS state-space deduplication when `reorder(true)`.
//! 4. `max_faults` budget & soundness regressions (crashed != terminal, lossless `max_in_flight`).
//! 5. Weighted Fuzz/DST sampling obeying configured fault rates.
//! 6. `Network` rate validation & `spectre::util::network::{clean, flaky, chaos}` presets.

use spectre::prelude::*;
use spectre::util::network as net_presets;
use spectre::verify::Mode;

// ============================================================================
// 1. Dynamic 3-Node Raft Cluster (Split-Brain + Durable Crash Recovery)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Role {
    Follower,
    Leader,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct RaftNode {
    term: u8,
    role: Role,
}

impl HasPhase for RaftNode {
    type Phase = Role;
    fn phase(&self) -> Role {
        self.role
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum RaftEvent {
    Elect,
    StepDown(u8),
}

struct RaftMachine;

impl Machine for RaftMachine {
    type State = RaftNode;
    type Event = RaftEvent;
    type Effect = u8;
    type Ctx = ();

    fn transition(s: &RaftNode, e: &RaftEvent, _: &()) -> Option<(RaftNode, Vec<u8>)> {
        match e {
            RaftEvent::Elect if s.role == Role::Follower && s.term < 2 => {
                let next_term = s.term + 1;
                Some((
                    RaftNode {
                        term: next_term,
                        role: Role::Leader,
                    },
                    vec![next_term],
                ))
            }
            RaftEvent::StepDown(t) if *t >= s.term => Some((
                RaftNode {
                    term: *t,
                    role: Role::Follower,
                },
                vec![],
            )),
            _ => None,
        }
    }
}

fn raft_3node_init() -> SystemState<RaftNode, RaftEvent> {
    let follower = RaftNode {
        term: 0,
        role: Role::Follower,
    };
    System::<RaftMachine>::init_state([("n1", follower), ("n2", follower), ("n3", follower)])
}

fn raft_3node_route(from: &str, term: &u8) -> Vec<(String, RaftEvent)> {
    ["n1", "n2", "n3"]
        .into_iter()
        .filter(|&peer| peer != from)
        .map(|peer| (peer.to_string(), RaftEvent::StepDown(*term)))
        .collect()
}

#[test]
fn three_node_raft_partition_catches_split_brain_and_heal_recovers() {
    let init = raft_3node_init();
    let net = Network::new()
        .partition(0.05)
        .max_in_flight(6)
        .max_faults(1);
    let ctx = SystemContext::<RaftMachine>::new((), net, raft_3node_route);

    // Without quorum fencing, a partition lets two nodes elect themselves concurrently.
    let violation = System::proof(
        init.clone(),
        ctx.clone(),
        [
            ("n1", RaftEvent::Elect),
            ("n2", RaftEvent::Elect),
            ("n3", RaftEvent::Elect),
        ],
        RuleSet::<System<RaftMachine>>::new().invariant("at_most_one_leader", |sys| {
            let leaders = sys
                .nodes
                .values()
                .filter(|n| n.alive && n.state.role == Role::Leader)
                .count();
            if leaders > 1 {
                return Err(format!("split-brain: {leaders} simultaneous leaders"));
            }
            Ok(())
        }),
    )
    .verify(2_000)
    .expect_err("partitioned 3-node cluster without quorum must trigger split-brain");
    assert_eq!(violation.rule, "at_most_one_leader");

    // Verify partition blocks delivery until Heal is applied via standalone Actor.
    let mut actor = Actor::<System<RaftMachine>>::standalone(init, ctx);
    assert!(
        actor
            .step(&SystemEvent::Partition("n1".to_string(), "n2".to_string()))
            .accepted
    );
    assert!(actor.state().is_partitioned("n1", "n2"));
    assert!(actor.state().is_partitioned("n2", "n1"));
    assert_eq!(actor.state().phase(), "partitioned");

    // n1 elects itself and broadcasts StepDown(1) to n2 and n3.
    assert!(
        actor
            .step(&SystemEvent::Inject {
                to: "n1".to_string(),
                event: RaftEvent::Elect,
            })
            .accepted
    );
    assert_eq!(actor.state().in_flight(), 2);
    // Delivery to partitioned peer n2 (index 0) is blocked; delivery to n3 (index 1) succeeds.
    assert!(!actor.step(&SystemEvent::Deliver(0)).accepted);
    assert!(actor.step(&SystemEvent::Deliver(1)).accepted);
    assert_eq!(actor.state().node_state("n3").unwrap().term, 1);

    // Heal restores delivery to n2 (does not consume fault budget).
    assert!(
        actor
            .step(&SystemEvent::Heal("n2".to_string(), "n1".to_string()))
            .accepted
    );
    assert!(!actor.state().is_partitioned("n1", "n2"));
    assert!(actor.step(&SystemEvent::Deliver(0)).accepted);
    assert!(actor.state().network.is_empty());
    assert_eq!(actor.state().node_state("n2").unwrap().term, 1);
}

#[test]
fn three_node_raft_crash_restart_preserves_durable_term() {
    let init = raft_3node_init();
    let net = Network::new().crash(0.05).max_in_flight(6).max_faults(1);
    let ctx = SystemContext::<RaftMachine>::new((), net, raft_3node_route).with_on_crash(|s| {
        RaftNode {
            term: s.term,         // durable storage preserved
            role: Role::Follower, // volatile leadership cleared on crash
        }
    });

    let rules = RuleSet::<System<RaftMachine>>::new()
        .invariant("crashed_nodes_are_not_leaders", |sys| {
            for (id, node) in &sys.nodes {
                if !node.alive && node.state.role == Role::Leader {
                    return Err(format!("crashed node {id} retained volatile Leader role"));
                }
            }
            Ok(())
        })
        .post("term_never_decreases", |prev, _ev, next, _fx| {
            for (id, prev_node) in &prev.nodes {
                let next_node = &next.nodes[id];
                if next_node.state.term < prev_node.state.term {
                    return Err(format!(
                        "node {id} term regressed from {} to {}",
                        prev_node.state.term, next_node.state.term
                    ));
                }
            }
            Ok(())
        })
        .can_always_reach("all_nodes_alive", |sys| sys.nodes.values().all(|n| n.alive));

    let report = System::proof(
        init,
        ctx,
        [("n1", RaftEvent::Elect), ("n2", RaftEvent::Elect)],
        rules,
    )
    .verify(5_000)
    .assert_ok();

    assert!(report.exhaustive);
    assert!(report.reached_phases.contains(&"crashed".to_string()));
}

// ============================================================================
// 2. Heterogeneous + Multi-Instance (`#[derive(Machine)]` + `System<Service>`)
//    Topology: 2 Clients (c1, c2) + 1 Order (order) + 1 Ledger (ledger)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Hash, Phase)]
enum ClientState {
    Idle,
    Waiting,
    #[terminal]
    Done,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ClientEvent {
    PlaceOrder,
    OrderConfirmed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClientEffect {
    SendCreateOrder,
}

struct ClientMachine;

impl Machine for ClientMachine {
    type State = ClientState;
    type Event = ClientEvent;
    type Effect = ClientEffect;
    type Ctx = ();

    fn transition(
        s: &ClientState,
        e: &ClientEvent,
        _: &(),
    ) -> Option<(ClientState, Vec<ClientEffect>)> {
        match (s, e) {
            (ClientState::Idle, ClientEvent::PlaceOrder) => {
                Some((ClientState::Waiting, vec![ClientEffect::SendCreateOrder]))
            }
            (ClientState::Waiting, ClientEvent::OrderConfirmed) => {
                Some((ClientState::Done, vec![]))
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct OrderState {
    created: u8,
    confirmed: u8,
}

impl HasPhase for OrderState {
    type Phase = &'static str;
    fn phase(&self) -> Self::Phase {
        match (self.created, self.confirmed) {
            (0, 0) => "empty",
            (_, 2) => "all_confirmed",
            _ => "in_progress",
        }
    }
    fn is_terminal(&self) -> bool {
        self.confirmed == 2
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum OrderEvent {
    Create(u8),
    LedgerDebited(u8),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum OrderEffect {
    RequestDebit { client: u8, amount: u8 },
    NotifyClient(u8),
}

struct OrderMachine;

impl Machine for OrderMachine {
    type State = OrderState;
    type Event = OrderEvent;
    type Effect = OrderEffect;
    type Ctx = ();

    fn transition(
        s: &OrderState,
        e: &OrderEvent,
        _: &(),
    ) -> Option<(OrderState, Vec<OrderEffect>)> {
        match e {
            OrderEvent::Create(client) if s.created < 2 => Some((
                OrderState {
                    created: s.created + 1,
                    confirmed: s.confirmed,
                },
                vec![OrderEffect::RequestDebit {
                    client: *client,
                    amount: 10,
                }],
            )),
            OrderEvent::LedgerDebited(client) if s.confirmed < s.created => Some((
                OrderState {
                    created: s.created,
                    confirmed: s.confirmed + 1,
                },
                vec![OrderEffect::NotifyClient(*client)],
            )),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct LedgerState {
    balance: u8,
    debits: u8,
    volatile_cache_warm: bool,
}

impl HasPhase for LedgerState {
    type Phase = &'static str;
    fn phase(&self) -> Self::Phase {
        if self.debits > 0 { "debited" } else { "idle" }
    }
    fn is_terminal(&self) -> bool {
        self.debits == 2
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum LedgerEvent {
    Debit { client: u8, amount: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LedgerEffect {
    DebitAck(u8),
}

struct LedgerMachine;

impl Machine for LedgerMachine {
    type State = LedgerState;
    type Event = LedgerEvent;
    type Effect = LedgerEffect;
    type Ctx = ();

    fn transition(
        s: &LedgerState,
        e: &LedgerEvent,
        _: &(),
    ) -> Option<(LedgerState, Vec<LedgerEffect>)> {
        match e {
            LedgerEvent::Debit { client, amount } if s.balance >= *amount => Some((
                LedgerState {
                    balance: s.balance - *amount,
                    debits: s.debits + 1,
                    volatile_cache_warm: true,
                },
                vec![LedgerEffect::DebitAck(*client)],
            )),
            _ => None,
        }
    }
}

#[allow(dead_code)]
#[derive(Machine)]
enum Service {
    Client(ClientMachine),
    Order(OrderMachine),
    Ledger(LedgerMachine),
}

fn service_init() -> SystemState<ServiceState, ServiceEvent> {
    System::<Service>::init_state([
        ("c1", ServiceState::Client(ClientState::Idle)),
        ("c2", ServiceState::Client(ClientState::Idle)),
        (
            "order",
            ServiceState::Order(OrderState {
                created: 0,
                confirmed: 0,
            }),
        ),
        (
            "ledger",
            ServiceState::Ledger(LedgerState {
                balance: 100,
                debits: 0,
                volatile_cache_warm: true,
            }),
        ),
    ])
}

fn service_ctx(network: Network) -> SystemContext<Service> {
    SystemContext::<Service>::new(ServiceCtx::default(), network, |from, eff| match eff {
        ServiceEffect::Client(ClientEffect::SendCreateOrder) => {
            let client_id = if from == "c1" { 1 } else { 2 };
            vec![(
                "order".to_string(),
                ServiceEvent::Order(OrderEvent::Create(client_id)),
            )]
        }
        ServiceEffect::Order(OrderEffect::RequestDebit { client, amount }) => vec![(
            "ledger".to_string(),
            ServiceEvent::Ledger(LedgerEvent::Debit {
                client: *client,
                amount: *amount,
            }),
        )],
        ServiceEffect::Order(OrderEffect::NotifyClient(client)) => {
            let dst = if *client == 1 { "c1" } else { "c2" };
            vec![(
                dst.to_string(),
                ServiceEvent::Client(ClientEvent::OrderConfirmed),
            )]
        }
        ServiceEffect::Ledger(LedgerEffect::DebitAck(client)) => vec![(
            "order".to_string(),
            ServiceEvent::Order(OrderEvent::LedgerDebited(*client)),
        )],
    })
    .with_on_crash(|state| match state {
        ServiceState::Ledger(s) => ServiceState::Ledger(LedgerState {
            balance: s.balance,         // durable
            debits: s.debits,           // durable
            volatile_cache_warm: false, // wiped on crash
        }),
        other => other.clone(),
    })
}

fn ledger_of(sys: &SystemState<ServiceState, ServiceEvent>) -> &LedgerState {
    match sys.node_state("ledger") {
        Some(ServiceState::Ledger(l)) => l,
        other => panic!("expected ledger state, got {other:?}"),
    }
}

#[test]
fn heterogeneous_multi_instance_checkout_passes_clean_and_catches_duplicate_debit() {
    let init = service_init();
    let external = [
        ("c1", ServiceEvent::Client(ClientEvent::PlaceOrder)),
        ("c2", ServiceEvent::Client(ClientEvent::PlaceOrder)),
    ];

    // 1. Clean FIFO network: both clients finish, ledger debited exactly twice, terminal reached.
    let report = System::proof(
        init.clone(),
        service_ctx(net_presets::clean()),
        external.clone(),
        RuleSet::<System<Service>>::new()
            .invariant("no_double_debit", |sys| {
                let l = ledger_of(sys);
                if l.debits > 2 {
                    return Err(format!(
                        "ledger debited {} times (balance={})",
                        l.debits, l.balance
                    ));
                }
                Ok(())
            })
            .invariant("balance_conserved", |sys| {
                let l = ledger_of(sys);
                l.balance + l.debits * 10 == 100
            })
            .can_always_reach_terminal(),
    )
    .verify(5_000)
    .assert_ok();
    assert!(report.exhaustive);
    assert!(report.reached_phases.contains(&"terminal".to_string()));

    // 2. Duplicate network: catches non-idempotent extra debit on LedgerMachine!
    let violation = System::proof(
        init.clone(),
        service_ctx(Network::new().duplicate(0.1).max_faults(1)),
        external.clone(),
        RuleSet::<System<Service>>::new()
            .invariant("no_double_debit", |sys| ledger_of(sys).debits <= 2),
    )
    .verify(5_000)
    .expect_err("duplicate network must catch double debit in heterogeneous system");
    assert_eq!(violation.rule, "no_double_debit");

    // 3. Crash recovery on ledger preserves durable balance/debits and clears volatile cache.
    let crash_report = System::proof(
        init,
        service_ctx(Network::new().crash(0.1).max_faults(1)),
        external,
        RuleSet::<System<Service>>::new()
            .invariant("crashed_ledger_clears_cache", |sys| {
                if !sys.is_alive("ledger") && ledger_of(sys).volatile_cache_warm {
                    return Err("crashed ledger kept warm volatile cache".to_string());
                }
                Ok(())
            })
            .invariant("balance_conserved", |sys| {
                let l = ledger_of(sys);
                l.balance + l.debits * 10 == 100
            })
            .can_always_reach_terminal(),
    )
    .verify(10_000)
    .assert_ok();
    assert!(crash_report.exhaustive);
    assert!(crash_report.reached_phases.contains(&"crashed".to_string()));
}

// ============================================================================
// 3. Canonical Sorted-Bag BFS State-Space Deduplication (`reorder(true)`)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct BagNode {
    sum: u8,
}

impl HasPhase for BagNode {
    type Phase = u8;
    fn phase(&self) -> u8 {
        self.sum
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum BagEvent {
    Send(u8),
    Recv(u8),
}

struct BagMachine;

impl Machine for BagMachine {
    type State = BagNode;
    type Event = BagEvent;
    type Effect = u8;
    type Ctx = ();

    fn transition(s: &BagNode, e: &BagEvent, _: &()) -> Option<(BagNode, Vec<u8>)> {
        match e {
            BagEvent::Send(v) if s.sum < 2 => Some((BagNode { sum: s.sum + 1 }, vec![*v])),
            BagEvent::Recv(v) => Some((
                BagNode {
                    sum: s.sum.saturating_add(*v),
                },
                vec![],
            )),
            _ => None,
        }
    }
}

#[test]
fn canonical_sorted_bag_deduplicates_reordered_envelopes_in_bfs() {
    let init = System::<BagMachine>::init_state([
        ("s1", BagNode { sum: 0 }),
        ("s2", BagNode { sum: 0 }),
        ("dst", BagNode { sum: 0 }),
    ]);

    let make_ctx = |reorder: bool| {
        SystemContext::<BagMachine>::new(
            (),
            Network::new().reorder(reorder).max_in_flight(3),
            |_from, v| vec![("dst".to_string(), BagEvent::Recv(*v))],
        )
    };

    // Injecting msg1 then msg2 produces the exact same state as msg2 then msg1 under reorder(true).
    let ctx_bag = make_ctx(true);
    let mut a1 = Actor::<System<BagMachine>>::standalone(init.clone(), ctx_bag.clone());
    assert!(
        a1.step(&SystemEvent::Inject {
            to: "s1".to_string(),
            event: BagEvent::Send(1),
        })
        .accepted
    );
    assert!(
        a1.step(&SystemEvent::Inject {
            to: "s2".to_string(),
            event: BagEvent::Send(2),
        })
        .accepted
    );

    let mut a2 = Actor::<System<BagMachine>>::standalone(init.clone(), ctx_bag.clone());
    assert!(
        a2.step(&SystemEvent::Inject {
            to: "s2".to_string(),
            event: BagEvent::Send(2),
        })
        .accepted
    );
    assert!(
        a2.step(&SystemEvent::Inject {
            to: "s1".to_string(),
            event: BagEvent::Send(1),
        })
        .accepted
    );
    assert_eq!(
        a1.state(),
        a2.state(),
        "reorder(true) must canonicalize [msgA, msgB] and [msgB, msgA] to identical states"
    );

    // BFS with canonical sorted bag explores strictly fewer states than ordered FIFO queue.
    let external = [
        ("s1", BagEvent::Send(1)),
        ("s2", BagEvent::Send(2)),
        ("s1", BagEvent::Send(3)),
    ];
    let fifo_report = System::proof(
        init.clone(),
        make_ctx(false),
        external,
        RuleSet::<System<BagMachine>>::new()
            .invariant("bounded", |s| s.node_state("dst").unwrap().sum <= 20),
    )
    .verify(5_000)
    .assert_ok();

    let bag_report = System::proof(
        init,
        ctx_bag,
        external,
        RuleSet::<System<BagMachine>>::new()
            .invariant("bounded", |s| s.node_state("dst").unwrap().sum <= 20),
    )
    .verify(5_000)
    .assert_ok();

    assert!(bag_report.exhaustive);
    assert!(
        bag_report.states_explored < fifo_report.states_explored,
        "canonical bag ({}) should explore fewer states than ordered queue ({})",
        bag_report.states_explored,
        fifo_report.states_explored
    );
}

// ============================================================================
// 4. `max_faults` Budget, Soundness Regressions & Weighted Fuzz/DST
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct KvNode {
    version: u8,
}

impl HasPhase for KvNode {
    type Phase = u8;
    fn phase(&self) -> u8 {
        self.version
    }
    fn is_terminal(&self) -> bool {
        self.version == 2
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum KvEvent {
    Write,
    Sync(u8),
}

struct KvMachine;

impl Machine for KvMachine {
    type State = KvNode;
    type Event = KvEvent;
    type Effect = u8;
    type Ctx = ();

    fn transition(s: &KvNode, e: &KvEvent, _: &()) -> Option<(KvNode, Vec<u8>)> {
        match e {
            KvEvent::Write if s.version < 2 => {
                let v = s.version + 1;
                Some((KvNode { version: v }, vec![v]))
            }
            KvEvent::Sync(v) if *v > s.version => Some((KvNode { version: *v }, vec![])),
            _ => None,
        }
    }
}

#[test]
fn max_faults_caps_fault_steps_while_allowing_recovery() {
    let init = System::<KvMachine>::init_state([
        ("a", KvNode { version: 0 }),
        ("b", KvNode { version: 0 }),
    ]);

    let net = Network::new()
        .drop(0.1)
        .duplicate(0.1)
        .crash(0.1)
        .partition(0.1)
        .max_in_flight(3)
        .max_faults(1);

    let ctx = SystemContext::<KvMachine>::new((), net, |from, v| {
        let peer = if from == "a" { "b" } else { "a" };
        vec![(peer.to_string(), KvEvent::Sync(*v))]
    });

    let report = System::proof(
        init,
        ctx,
        [("a", KvEvent::Write)],
        RuleSet::<System<KvMachine>>::new()
            .invariant("faults_within_budget", |s| s.faults_used() <= 1)
            .can_always_reach("all_alive_and_healed", |s| {
                s.is_alive("a") && s.is_alive("b") && !s.is_partitioned("a", "b")
            }),
    )
    .verify(5_000)
    .assert_ok();

    assert!(report.exhaustive);
    assert!(report.reached_phases.contains(&"crashed".to_string()));
    assert!(report.reached_phases.contains(&"partitioned".to_string()));
}

#[test]
fn crashed_node_is_never_terminal_and_max_in_flight_is_lossless() {
    // 1. Crashed / partitioned nodes are never terminal.
    let init = System::<KvMachine>::init_state([
        ("a", KvNode { version: 2 }),
        ("b", KvNode { version: 2 }),
    ]);
    assert!(init.is_terminal());
    assert_eq!(init.phase(), "terminal");

    let ctx = SystemContext::<KvMachine>::new(
        (),
        Network::new().crash(0.1).partition(0.1).max_in_flight(4),
        |_, _| vec![],
    );
    let mut actor = Actor::<System<KvMachine>>::standalone(init, ctx);

    assert!(actor.step(&SystemEvent::Crash("a".to_string())).accepted);
    assert!(!actor.state().is_terminal());
    assert_eq!(actor.state().phase(), "crashed");

    assert!(
        actor
            .step(&SystemEvent::Partition("a".to_string(), "b".to_string()))
            .accepted
    );
    assert!(!actor.state().is_terminal());
    assert_eq!(actor.state().phase(), "degraded");

    assert!(actor.step(&SystemEvent::Restart("a".to_string())).accepted);
    assert!(
        actor
            .step(&SystemEvent::Heal("a".to_string(), "b".to_string()))
            .accepted
    );
    assert!(actor.state().is_terminal());
    assert_eq!(actor.state().phase(), "terminal");

    // 2. Exceeding max_in_flight rejects the transition instead of silently dropping messages.
    let init_cap = System::<KvMachine>::init_state([
        ("a", KvNode { version: 0 }),
        ("b", KvNode { version: 0 }),
    ]);
    let ctx_cap =
        SystemContext::<KvMachine>::new((), Network::new().max_in_flight(1), |from, v| {
            let peer = if from == "a" { "b" } else { "a" };
            vec![(peer.to_string(), KvEvent::Sync(*v))]
        });
    let mut cap_actor = Actor::<System<KvMachine>>::standalone(init_cap, ctx_cap);
    assert!(
        cap_actor
            .step(&SystemEvent::Inject {
                to: "a".to_string(),
                event: KvEvent::Write,
            })
            .accepted
    );
    assert!(
        !cap_actor
            .step(&SystemEvent::Inject {
                to: "a".to_string(),
                event: KvEvent::Write,
            })
            .accepted
    );
    assert_eq!(cap_actor.state().node_state("a").unwrap().version, 1);
    assert!(cap_actor.step(&SystemEvent::Deliver(0)).accepted);
    assert!(
        cap_actor
            .step(&SystemEvent::Inject {
                to: "a".to_string(),
                event: KvEvent::Write,
            })
            .accepted
    );
}

#[test]
fn weighted_fuzz_sampling_obeys_fault_rates_instead_of_uniform_flat_vec() {
    // 4-node cluster: 4 Crash + 6 Partition = 10 fault candidates vs 1 Inject.
    // Weighted sampling with crash=0.01, partition=0.02 keeps fault ratio low (~3-5%).
    let init = System::<KvMachine>::init_state([
        ("n1", KvNode { version: 0 }),
        ("n2", KvNode { version: 0 }),
        ("n3", KvNode { version: 0 }),
        ("n4", KvNode { version: 0 }),
    ]);

    let net = Network::new().crash(0.01).partition(0.02).max_in_flight(8);
    let ctx = SystemContext::<KvMachine>::new((), net, |from, v| {
        let peer = if from == "n1" { "n2" } else { "n1" };
        vec![(peer.to_string(), KvEvent::Sync(*v))]
    });

    let rules = RuleSet::<System<KvMachine>>::new()
        .count_transitions("fault_steps", |_prev, ev, _next, _fx| {
            matches!(
                ev,
                SystemEvent::Drop(_)
                    | SystemEvent::Duplicate(_)
                    | SystemEvent::Crash(_)
                    | SystemEvent::Partition(_, _)
            )
        })
        .count_transitions("normal_steps", |_prev, ev, _next, _fx| {
            matches!(
                ev,
                SystemEvent::Inject { .. }
                    | SystemEvent::Deliver(_)
                    | SystemEvent::Restart(_)
                    | SystemEvent::Heal(_, _)
            )
        });

    let report = System::proof(init, ctx, [("n1", KvEvent::Write)], rules)
        .verify(Mode::Fuzz {
            iterations: 400,
            max_steps: 25,
            rng_seed: 42,
        })
        .assert_ok_bounded();

    let faults = *report.counters.get("fault_steps").unwrap_or(&0);
    let normal = *report.counters.get("normal_steps").unwrap_or(&0);
    let total = faults + normal;
    assert!(total > 200, "expected substantial fuzz steps, got {total}");
    let fault_ratio = (faults as f64) / (total as f64);
    assert!(
        fault_ratio < 0.20,
        "weighted fuzz should keep fault ratio low (~3-5%), got {:.1}% ({faults}/{total})",
        fault_ratio * 100.0
    );
}

// ============================================================================
// 5. Rate Validation & `util::network` Presets
// ============================================================================

#[test]
fn network_presets_have_expected_values() {
    let clean = net_presets::clean();
    assert_eq!(clean, Network::new());
    assert_eq!(clean.drop_rate, 0.0);
    assert_eq!(clean.duplicate_rate, 0.0);
    assert!(!clean.reorder);
    assert_eq!(clean.crash_rate, 0.0);
    assert_eq!(clean.partition_rate, 0.0);
    assert_eq!(clean.max_in_flight, 8);
    assert_eq!(clean.max_faults, None);

    let flaky = net_presets::flaky();
    assert_eq!(flaky.drop_rate, 0.05);
    assert_eq!(flaky.duplicate_rate, 0.02);
    assert!(flaky.reorder);
    assert_eq!(flaky.crash_rate, 0.0);
    assert_eq!(flaky.partition_rate, 0.0);

    let chaos = net_presets::chaos();
    assert_eq!(chaos.drop_rate, 0.05);
    assert_eq!(chaos.duplicate_rate, 0.02);
    assert!(chaos.reorder);
    assert_eq!(chaos.crash_rate, 0.01);
    assert_eq!(chaos.partition_rate, 0.02);
}

#[test]
#[should_panic(expected = "rate must be finite and in 0.0..=1.0")]
fn system_verify_rejects_network_literal_with_nan_rate() {
    let network = Network {
        drop_rate: f64::NAN,
        ..Network::new()
    };
    let no_events: [(&str, ServiceEvent); 0] = [];
    let rules = RuleSet::<System<Service>>::new();
    let _ = System::proof(service_init(), service_ctx(network), no_events, rules).verify(10);
}

#[test]
#[should_panic(expected = "rate must be finite and in 0.0..=1.0")]
fn system_step_rejects_network_literal_with_out_of_range_rate() {
    let network = Network {
        crash_rate: 1.5,
        ..Network::new()
    };
    let event = SystemEvent::Crash("order".to_string());
    let _ = System::<Service>::transition(&service_init(), &event, &service_ctx(network));
}

#[test]
#[should_panic(expected = "rate must be finite and in 0.0..=1.0")]
fn network_rejects_negative_drop_rate() {
    let _ = Network::new().drop(-0.01);
}

#[test]
#[should_panic(expected = "rate must be finite and in 0.0..=1.0")]
fn network_rejects_over_one_duplicate_rate() {
    let _ = Network::new().duplicate(1.01);
}

#[test]
#[should_panic(expected = "rate must be finite and in 0.0..=1.0")]
fn network_rejects_nan_crash_rate() {
    let _ = Network::new().crash(f64::NAN);
}

#[test]
#[should_panic(expected = "rate must be finite and in 0.0..=1.0")]
fn network_rejects_inf_partition_rate() {
    let _ = Network::new().partition(f64::INFINITY);
}
