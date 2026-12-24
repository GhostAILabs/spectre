#![cfg(all(feature = "derive", feature = "verify"))]

//! Integration tests for `System` + `Network`:
//! 1. Order + Payment saga passing under `Network::fifo` and failing with a minimal shrunk
//!    counterexample under `Network::unreliable` (duplicate / drop).
//! 2. Crash + Restart with `on_crash` durable-state preservation (Raft-style term vs volatile role).
//! 3. Network partition + heal split-brain detection.
//! 4. Homogeneous 2-node cluster replication.

use spectre::prelude::*;

// ============================================================================
// 1. Order + Payment Saga (FIFO passes, Unreliable finds duplicate/drop bug)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Hash, Phase)]
enum SagaNode {
    OrderIdle,
    OrderCharging,
    #[terminal]
    OrderPaid,
    PaymentIdle,
    PaymentCharged(u8),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum SagaEvent {
    SubmitOrder,
    Charge,
    ChargeOk,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SagaEffect {
    SendCharge,
    SendChargeOk,
}

struct SagaMachine;

impl Machine for SagaMachine {
    type State = SagaNode;
    type Event = SagaEvent;
    type Effect = SagaEffect;
    type Ctx = ();

    fn transition(s: &SagaNode, e: &SagaEvent, _: &()) -> Option<(SagaNode, Vec<SagaEffect>)> {
        match (s, e) {
            (SagaNode::OrderIdle, SagaEvent::SubmitOrder) => {
                Some((SagaNode::OrderCharging, vec![SagaEffect::SendCharge]))
            }
            (SagaNode::OrderCharging, SagaEvent::ChargeOk) => Some((SagaNode::OrderPaid, vec![])),
            // Non-idempotent payment service: charges every time `Charge` arrives!
            (SagaNode::PaymentIdle, SagaEvent::Charge) => {
                Some((SagaNode::PaymentCharged(1), vec![SagaEffect::SendChargeOk]))
            }
            (SagaNode::PaymentCharged(n), SagaEvent::Charge) if *n < 3 => Some((
                SagaNode::PaymentCharged(n + 1),
                vec![SagaEffect::SendChargeOk],
            )),
            _ => None,
        }
    }
}

fn saga_route(_from: &str, eff: &SagaEffect) -> Vec<(String, SagaEvent)> {
    match eff {
        SagaEffect::SendCharge => vec![("payment".to_string(), SagaEvent::Charge)],
        SagaEffect::SendChargeOk => vec![("order".to_string(), SagaEvent::ChargeOk)],
    }
}

#[test]
fn order_payment_saga_passes_fifo_and_fails_unreliable_with_shrunk_counterexample() {
    let init = System::<SagaMachine>::init_state([
        ("order", SagaNode::OrderIdle),
        ("payment", SagaNode::PaymentIdle),
    ]);

    let make_rules = || {
        RuleSet::<System<SagaMachine>>::new()
            .invariant("no_double_charge", |sys| {
                if let Some(SagaNode::PaymentCharged(n)) = sys.node_state("payment")
                    && *n > 1
                {
                    return Err(format!("payment charged {n} times"));
                }
                Ok(())
            })
            .can_always_reach("order_reaches_paid", |sys| {
                matches!(sys.node_state("order"), Some(SagaNode::OrderPaid))
            })
    };

    // Under reliable FIFO network, no double charge occurs and the order can always reach Paid.
    let fifo_ctx = SystemContext::<SagaMachine>::new((), Network::fifo(4), saga_route);
    let fifo_report = System::proof(
        init.clone(),
        fifo_ctx,
        [("order", SagaEvent::SubmitOrder)],
        make_rules(),
    )
    .verify(500)
    .assert_ok();
    assert!(fifo_report.exhaustive);
    assert!(fifo_report.states_explored >= 4);

    // Under unreliable network (duplicate + drop + reorder), verification finds a minimal
    // counterexample (either duplicate -> double charge or drop -> order stuck).
    let unreliable_ctx = SystemContext::<SagaMachine>::new((), Network::unreliable(4), saga_route);
    let violation = System::proof(
        init.clone(),
        unreliable_ctx,
        [("order", SagaEvent::SubmitOrder)],
        make_rules(),
    )
    .verify(2_000)
    .expect_err("unreliable network must expose saga fault");
    assert!(
        violation.rule == "no_double_charge" || violation.rule == "order_reaches_paid",
        "unexpected violated rule: {}",
        violation.rule
    );
    assert!(
        !violation.trace.is_empty() && violation.trace.len() <= 5,
        "expected minimal counterexample trace, got len {}: {:?}",
        violation.trace.len(),
        violation.trace
    );

    // Specifically with duplicate-only, we must hit `no_double_charge` directly!
    let dup_ctx =
        SystemContext::<SagaMachine>::new((), Network::fifo(4).with_duplicate(true), saga_route);
    let dup_violation = System::proof(
        init,
        dup_ctx,
        [("order", SagaEvent::SubmitOrder)],
        RuleSet::<System<SagaMachine>>::new().invariant("no_double_charge", |sys| {
            if let Some(SagaNode::PaymentCharged(n)) = sys.node_state("payment")
                && *n > 1
            {
                return Err(format!("payment charged {n} times"));
            }
            Ok(())
        }),
    )
    .verify(2_000)
    .expect_err("duplicate network must catch double charge");
    assert_eq!(dup_violation.rule, "no_double_charge");
    // Minimal trace: Inject(SubmitOrder) -> Duplicate(0) -> Deliver(0) -> Deliver(0)
    assert_eq!(dup_violation.trace.len(), 4);
}

// ============================================================================
// 2. Crash + Restart with `on_crash` durable-state preservation (Raft-style)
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

#[test]
fn crash_restart_preserves_durable_term_and_resets_volatile_role() {
    let init = System::<RaftMachine>::init_state([
        (
            "n1",
            RaftNode {
                term: 0,
                role: Role::Follower,
            },
        ),
        (
            "n2",
            RaftNode {
                term: 0,
                role: Role::Follower,
            },
        ),
    ]);

    let net = Network::fifo(4).with_crash(true);
    let ctx = SystemContext::<RaftMachine>::new((), net, |from, term| {
        let peer = if from == "n1" { "n2" } else { "n1" };
        vec![(peer.to_string(), RaftEvent::StepDown(*term))]
    })
    .with_on_crash(|s| RaftNode {
        term: s.term,         // durable storage preserved
        role: Role::Follower, // volatile leadership cleared on crash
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
    assert!(report.reached_phases.contains(&"running".to_string()));
}

// ============================================================================
// 3. Network Partition + Heal Split-Brain Detection
// ============================================================================

#[test]
fn partition_causes_split_brain_two_leaders_and_heal_recovers() {
    let init = System::<RaftMachine>::init_state([
        (
            "n1",
            RaftNode {
                term: 0,
                role: Role::Follower,
            },
        ),
        (
            "n2",
            RaftNode {
                term: 0,
                role: Role::Follower,
            },
        ),
    ]);

    let net = Network::fifo(4).with_partition(true);
    let ctx = SystemContext::<RaftMachine>::new((), net, |from, term| {
        let peer = if from == "n1" { "n2" } else { "n1" };
        vec![(peer.to_string(), RaftEvent::StepDown(*term))]
    });

    // Without quorum fencing, both nodes can elect themselves in the same term under partition!
    let violation = System::proof(
        init.clone(),
        ctx.clone(),
        [("n1", RaftEvent::Elect), ("n2", RaftEvent::Elect)],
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
    .expect_err("partitioned cluster without quorum must trigger split-brain");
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

    // n1 elects itself and enqueues StepDown(1) to n2.
    assert!(
        actor
            .step(&SystemEvent::Inject {
                to: "n1".to_string(),
                event: RaftEvent::Elect,
            })
            .accepted
    );
    assert_eq!(actor.state().network.len(), 1);
    // Delivery is blocked while partitioned.
    assert!(!actor.step(&SystemEvent::Deliver(0)).accepted);
    assert_eq!(actor.state().network.len(), 1);

    // Heal restores delivery.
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

// ============================================================================
// 4. Homogeneous 2-Node Cluster Replication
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
fn homogeneous_two_node_cluster_converges_and_reaches_terminal() {
    let init = System::<KvMachine>::init_state([
        ("a", KvNode { version: 0 }),
        ("b", KvNode { version: 0 }),
    ]);

    let ctx = SystemContext::<KvMachine>::new((), Network::fifo(4), |from, v| {
        let peer = if from == "a" { "b" } else { "a" };
        vec![(peer.to_string(), KvEvent::Sync(*v))]
    });

    let rules = RuleSet::<System<KvMachine>>::new()
        .invariant("versions_bounded", |sys| {
            sys.nodes.values().all(|n| n.state.version <= 2)
        })
        .invariant("quiescent_nodes_converge", |sys| {
            if sys.network.is_empty() {
                let va = sys.node_state("a").unwrap().version;
                let vb = sys.node_state("b").unwrap().version;
                if va != vb {
                    return Err(format!("diverged while quiescent: a={va}, b={vb}"));
                }
            }
            Ok(())
        })
        .can_always_reach_terminal();

    let report = System::proof(init, ctx, [("a", KvEvent::Write)], rules)
        .verify(1_000)
        .assert_ok();

    assert!(report.exhaustive);
    assert!(report.reached_phases.contains(&"terminal".to_string()));
}

// ============================================================================
// 5. Soundness Regressions: Crashed != Terminal & Lossless max_in_flight
// ============================================================================

#[test]
fn crashed_node_is_never_terminal_and_phase_reflects_crash() {
    let init = System::<KvMachine>::init_state([
        ("a", KvNode { version: 2 }), // already terminal
        ("b", KvNode { version: 2 }), // already terminal
    ]);
    assert!(init.is_terminal());
    assert_eq!(init.phase(), "terminal");

    let ctx = SystemContext::<KvMachine>::new(
        (),
        Network::fifo(4).with_crash(true).with_partition(true),
        |_, _| vec![],
    );
    let mut actor = Actor::<System<KvMachine>>::standalone(init, ctx);

    // Crash node "a": system must NOT be terminal even though all nodes have version == 2.
    assert!(actor.step(&SystemEvent::Crash("a".to_string())).accepted);
    assert!(!actor.state().is_terminal());
    assert_eq!(actor.state().phase(), "crashed");

    // Partition while crashed -> phase is "degraded", still not terminal.
    assert!(
        actor
            .step(&SystemEvent::Partition("a".to_string(), "b".to_string()))
            .accepted
    );
    assert!(!actor.state().is_terminal());
    assert_eq!(actor.state().phase(), "degraded");

    // Restart + Heal -> back to terminal.
    assert!(actor.step(&SystemEvent::Restart("a".to_string())).accepted);
    assert!(
        actor
            .step(&SystemEvent::Heal("a".to_string(), "b".to_string()))
            .accepted
    );
    assert!(actor.state().is_terminal());
    assert_eq!(actor.state().phase(), "terminal");
}

#[test]
fn fifo_network_rejects_transition_instead_of_silently_dropping_over_max_in_flight() {
    let init = System::<KvMachine>::init_state([
        ("a", KvNode { version: 0 }),
        ("b", KvNode { version: 0 }),
    ]);

    // Capacity = 1 in-flight envelope.
    let ctx = SystemContext::<KvMachine>::new((), Network::fifo(1), |from, v| {
        let peer = if from == "a" { "b" } else { "a" };
        vec![(peer.to_string(), KvEvent::Sync(*v))]
    });
    let mut actor = Actor::<System<KvMachine>>::standalone(init, ctx);

    // First write enqueues 1 envelope (fills capacity 1/1).
    let s1 = actor.step(&SystemEvent::Inject {
        to: "a".to_string(),
        event: KvEvent::Write,
    });
    assert!(s1.accepted);
    assert_eq!(actor.state().network.len(), 1);
    assert_eq!(actor.state().node_state("a").unwrap().version, 1);

    // Second write would exceed max_in_flight (1 + 1 > 1): MUST be rejected, not silently dropped!
    let s2 = actor.step(&SystemEvent::Inject {
        to: "a".to_string(),
        event: KvEvent::Write,
    });
    assert!(!s2.accepted);
    assert_eq!(actor.state().network.len(), 1);
    assert_eq!(actor.state().node_state("a").unwrap().version, 1);

    // Deliver frees the slot, allowing the second write to succeed cleanly.
    assert!(actor.step(&SystemEvent::Deliver(0)).accepted);
    assert!(actor.state().network.is_empty());
    let s3 = actor.step(&SystemEvent::Inject {
        to: "a".to_string(),
        event: KvEvent::Write,
    });
    assert!(s3.accepted);
    assert_eq!(actor.state().network.len(), 1);
    assert_eq!(actor.state().node_state("a").unwrap().version, 2);
}
