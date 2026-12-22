//! Multi-worker distributed lock cluster verified with `spectre::verify::{world, concurrency}`.
//!
//! Models contending workers acquiring `(Accounts, Ledger)` through a fenced `LockServer`
//! over an asynchronous network with message reordering and bounded duplication.

use std::collections::{BTreeMap, BTreeSet};

use spectre::verify::concurrency::{Cycle, WaitGraph, check_deadlock_free};
use spectre::verify::world::{Envelope, Faults, System, World, WorldCtx, WorldEvent, WorldState};
use spectre::verify::{
    BfsConfig, FuzzConfig, HybridConfig, RuleSet, VerifyReport, Violation, ensure, verify_bfs,
    verify_hybrid,
};
use spectre::{HasPhase, Phase};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Res {
    Accounts,
    Ledger,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum NodeId {
    LockServer,
    Worker(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Phase)]
#[phase(name = WorkerPhase)]
enum WorkerState {
    Idle,
    WantFirst,
    HoldFirst(Res, u64),
    CriticalSection(Res, u64, Res, u64),
    #[terminal]
    Done,
}

impl WorkerState {
    fn held(self) -> Vec<Res> {
        match self {
            Self::HoldFirst(r1, _) => vec![r1],
            Self::CriticalSection(r1, _, r2, _) => vec![r1, r2],
            _ => Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct ServerState {
    owners: BTreeMap<Res, (u8, u64)>,
    completed: BTreeSet<(u8, Res)>,
    next_token: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum NodeState {
    Server(ServerState),
    Worker(WorkerState),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Msg {
    Acquire(Res),
    Grant(Res, u64),
    Release(Res, u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Input {
    Step,
    Finish,
}

struct Cluster;

type ClusterState = WorldState<NodeId, NodeState, Msg>;
type ClusterEvent = WorldEvent<NodeId, Input, Msg>;

const fn order(w: u8, reverse_b: bool) -> (Res, Res) {
    if reverse_b && w == 2 {
        (Res::Ledger, Res::Accounts)
    } else {
        (Res::Accounts, Res::Ledger)
    }
}

const fn env(from: NodeId, to: NodeId, msg: Msg) -> Envelope<NodeId, Msg> {
    Envelope { from, to, msg }
}

impl System for Cluster {
    type Id = NodeId;
    type NodeState = NodeState;
    type Input = Input;
    type Msg = Msg;
    type Phase = Vec<WorkerPhase>;
    type Ctx = bool; // true => WorkerB acquires Ledger -> Accounts (deadlock test)

    fn step_input(
        id: &NodeId,
        st: &NodeState,
        input: &Input,
        &reverse_b: &bool,
    ) -> (NodeState, Vec<Envelope<NodeId, Msg>>) {
        use {NodeId::LockServer as Srv, NodeState::Worker as Nw, WorkerState as W};
        let (NodeId::Worker(w), Nw(ws)) = (*id, st) else {
            return (st.clone(), Vec::new());
        };
        let (r1, r2) = order(w, reverse_b);
        match (*ws, input) {
            (W::Idle | W::WantFirst, Input::Step) => {
                (Nw(W::WantFirst), vec![env(*id, Srv, Msg::Acquire(r1))])
            }
            (W::HoldFirst(..), Input::Step) => (st.clone(), vec![env(*id, Srv, Msg::Acquire(r2))]),
            (W::CriticalSection(a, ta, b, tb), Input::Finish) => (
                Nw(W::Done),
                vec![
                    env(*id, Srv, Msg::Release(b, tb)),
                    env(*id, Srv, Msg::Release(a, ta)),
                ],
            ),
            _ => (st.clone(), Vec::new()),
        }
    }

    fn step_msg(
        id: &NodeId,
        st: &NodeState,
        from: &NodeId,
        msg: &Msg,
        &reverse_b: &bool,
    ) -> (NodeState, Vec<Envelope<NodeId, Msg>>) {
        use {NodeId as Id, NodeState as N, WorkerState as W};
        match (*id, st, *from, *msg) {
            (Id::LockServer, N::Server(srv), Id::Worker(w), Msg::Acquire(res))
                if !srv.completed.contains(&(w, res)) =>
            {
                if let Some(&(owner, tok)) = srv.owners.get(&res) {
                    let out = (owner == w)
                        .then(|| env(Id::LockServer, *from, Msg::Grant(res, tok)))
                        .into_iter()
                        .collect();
                    return (st.clone(), out);
                }
                let mut next = srv.clone();
                next.next_token += 1;
                let tok = next.next_token;
                next.owners.insert(res, (w, tok));
                (
                    N::Server(next),
                    vec![env(Id::LockServer, *from, Msg::Grant(res, tok))],
                )
            }
            (Id::LockServer, N::Server(srv), Id::Worker(w), Msg::Release(r, t))
                if srv.owners.get(&r) == Some(&(w, t)) =>
            {
                let mut next = srv.clone();
                next.owners.remove(&r);
                next.completed.insert((w, r));
                (N::Server(next), Vec::new())
            }
            (Id::Worker(w), N::Worker(ws), Id::LockServer, Msg::Grant(r, tok)) => {
                let (r1, r2) = order(w, reverse_b);
                match *ws {
                    W::WantFirst if r == r1 => (
                        N::Worker(W::HoldFirst(r, tok)),
                        vec![env(*id, Id::LockServer, Msg::Acquire(r2))],
                    ),
                    W::HoldFirst(a, ta) if r == r2 => {
                        (N::Worker(W::CriticalSection(a, ta, r, tok)), Vec::new())
                    }
                    _ => (st.clone(), Vec::new()),
                }
            }
            _ => (st.clone(), Vec::new()),
        }
    }

    fn phase(state: &ClusterState) -> Vec<WorkerPhase> {
        state
            .nodes
            .values()
            .filter_map(|n| match n {
                NodeState::Worker(w) => Some(w.phase()),
                NodeState::Server(_) => None,
            })
            .collect()
    }
}

fn init_cluster(n: u8) -> ClusterState {
    let mut nodes = BTreeMap::from([(NodeId::LockServer, NodeState::Server(Default::default()))]);
    nodes.extend((1..=n).map(|w| (NodeId::Worker(w), NodeState::Worker(WorkerState::Idle))));
    WorldState::new(nodes)
}

fn worker_inputs(state: &ClusterState) -> Vec<(NodeId, Input)> {
    use WorkerState as W;
    state
        .nodes
        .iter()
        .filter_map(|(&id, node)| match node {
            NodeState::Worker(W::Idle | W::WantFirst | W::HoldFirst(..)) => Some((id, Input::Step)),
            NodeState::Worker(W::CriticalSection(..)) => Some((id, Input::Finish)),
            _ => None,
        })
        .collect()
}

fn rules() -> RuleSet<World<Cluster>> {
    RuleSet::<World<Cluster>>::new()
        .invariant("mutual_exclusion", |state| {
            let in_cs = state
                .nodes
                .values()
                .filter(|n| matches!(n, NodeState::Worker(WorkerState::CriticalSection(..))))
                .count();
            ensure(in_cs <= 1, "more than one worker in CriticalSection")
        })
        .invariant("no_dual_ownership", |state| {
            let Some(NodeState::Server(srv)) = state.nodes.get(&NodeId::LockServer) else {
                return Err("missing LockServer");
            };
            let mut claimed = BTreeMap::new();
            for (&id, node) in &state.nodes {
                if let (NodeId::Worker(w), NodeState::Worker(ws)) = (id, node) {
                    for res in ws.held() {
                        let ok = srv.owners.get(&res).map(|&(o, _)| o) == Some(w);
                        ensure(ok, "worker holds resource not owned on LockServer")?;
                        ensure(claimed.insert(res, w).is_none(), "dual resource ownership")?;
                    }
                }
            }
            Ok(())
        })
}

fn verify_cluster(hybrid_seed: Option<u64>) -> Result<VerifyReport, Violation<World<Cluster>>> {
    let f = Faults::reorder_and_dup(2);
    let ctx = WorldCtx {
        inner: false,
        faults: f,
    };
    let ev = move |s: &ClusterState| World::<Cluster>::events(s, f, worker_inputs);
    match hybrid_seed {
        None => verify_bfs(&rules(), init_cluster(2), ev, &ctx, BfsConfig::new(4_000)),
        Some(seed) => verify_hybrid(
            &rules(),
            init_cluster(2),
            ev,
            &ctx,
            HybridConfig {
                bfs: BfsConfig::new(2_000),
                fuzz: FuzzConfig {
                    seed,
                    iterations: 400,
                    max_steps: 40,
                },
            },
        ),
    }
}

fn verify_deadlock(
    n: u8,
    reverse_b: bool,
    max_states: usize,
) -> Result<WaitGraph<Res>, Cycle<Res>> {
    let f = Faults::none();
    let ctx = WorldCtx {
        inner: reverse_b,
        faults: f,
    };
    let acq = |ev: &ClusterEvent| match ev {
        ClusterEvent::Deliver(Envelope {
            from: id @ NodeId::Worker(_),
            to: NodeId::LockServer,
            msg: Msg::Acquire(res),
        }) => Some((*id, *res)),
        _ => None,
    };
    let held = |s: &ClusterState, id| match s.nodes.get(&id) {
        Some(NodeState::Worker(ws)) => ws.held(),
        _ => Vec::new(),
    };
    check_deadlock_free::<World<Cluster>, Res, _, _, _>(
        &init_cluster(n),
        &ctx,
        move |s| World::<Cluster>::events(s, f, worker_inputs),
        move |s, ev| acq(ev).map(|(id, _)| held(s, id)).unwrap_or_default(),
        move |s, ev| {
            acq(ev)
                .filter(|&(id, r)| !held(s, id).contains(&r))
                .map(|(_, r)| vec![r])
                .unwrap_or_default()
        },
        max_states,
    )
}

fn main() {
    let (bfs, hyb) = (
        verify_cluster(None).expect("BFS failed"),
        verify_cluster(Some(0x5EED_3003)).expect("Hybrid failed"),
    );
    println!("BFS (reorder+dup): PASS ({bfs:?})");
    println!("Hybrid (reorder+dup): PASS ({hyb:?})");
    for n in [2u8, 3u8] {
        let g = verify_deadlock(n, false, 10_000).expect("must be deadlock-free");
        let edges: Vec<_> = g.edges().collect();
        println!("Deadlock freedom (N={n}): PASS ({edges:?})");
    }
    let cycle = verify_deadlock(2, true, 5_000).expect_err("reversed order must deadlock");
    println!("Negative test (reversed WorkerB): CAUGHT `{cycle}`");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bfs_and_hybrid_prove_mutual_exclusion_under_reorder_and_dups() {
        let bfs = verify_cluster(None).expect("BFS must pass");
        assert!(bfs.states_explored >= 1_000 && bfs.transitions_checked >= 5_000);
        let hyb = verify_cluster(Some(0xCAFE_0001)).expect("Hybrid must pass");
        assert!(hyb.transitions_checked >= 5_000);
    }

    #[test]
    fn deadlock_free_for_dynamic_n_workers() {
        for n in [2u8, 3u8, 4u8] {
            let g = verify_deadlock(n, false, 5_000).expect("must be deadlock-free");
            assert_eq!(
                g.edges().collect::<Vec<_>>(),
                vec![(&Res::Accounts, &Res::Ledger)]
            );
        }
    }

    #[test]
    fn reversed_worker_b_catches_exact_deadlock_cycle() {
        let cycle = verify_deadlock(2, true, 5_000).expect_err("must detect deadlock");
        assert_eq!(cycle.path, vec![Res::Accounts, Res::Ledger, Res::Accounts]);
    }
}
