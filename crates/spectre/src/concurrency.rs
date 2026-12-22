//! Lock-order verification via directed resource acquisition graph cycle detection.

use core::fmt;
use core::hash::Hash;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::Machine;
use crate::verify::engine::fxhash::FxHashSet;

/// Directed resource acquisition cycle (e.g. `[A, B, A]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cycle<R> {
    pub path: Vec<R>,
}

impl<R: fmt::Debug> fmt::Display for Cycle<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (idx, res) in self.path.iter().enumerate() {
            if idx > 0 {
                f.write_str(" -> ")?;
            }
            write!(f, "{res:?}")?;
        }
        Ok(())
    }
}

impl<R: fmt::Debug> std::error::Error for Cycle<R> {}

/// Directed resource acquisition graph (`held -> requested`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockOrderGraph<R> {
    adj: BTreeMap<R, BTreeSet<R>>,
    states_explored: usize,
    exhaustive: bool,
}

impl<R: Ord> Default for LockOrderGraph<R> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: Ord> LockOrderGraph<R> {
    /// Create an empty lock-order graph.
    #[must_use]
    pub fn new() -> Self {
        Self {
            adj: BTreeMap::new(),
            states_explored: 0,
            exhaustive: true,
        }
    }

    /// Record a directed edge `held -> requested`.
    pub fn add_edge(&mut self, held: R, requested: R) {
        self.adj.entry(held).or_default().insert(requested);
    }

    /// Iterate over all directed edges `(held, requested)` in deterministic order.
    pub fn edges(&self) -> impl Iterator<Item = (&R, &R)> {
        self.adj
            .iter()
            .flat_map(|(from, targets)| targets.iter().map(move |to| (from, to)))
    }

    /// Number of unique states explored while building this graph via [`check_lock_order`].
    #[must_use]
    pub const fn states_explored(&self) -> usize {
        self.states_explored
    }

    /// Returns `true` if [`check_lock_order`] saturated the reachable state space before
    /// hitting `max_states`, or `false` if exploration was truncated.
    #[must_use]
    pub const fn is_exhaustive(&self) -> bool {
        self.exhaustive
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Color {
    Visiting,
    Visited,
}

impl<R: Clone + Ord> LockOrderGraph<R> {
    /// Verify the graph is acyclic using deterministic DFS.
    ///
    /// Returns `Err(Cycle { path })` with the exact cycle `[A, B, ..., A]` if a cycle exists.
    pub fn check_acyclic(&self) -> Result<(), Cycle<R>> {
        let mut colors: BTreeMap<R, Color> = BTreeMap::new();
        let mut stack: Vec<R> = Vec::new();

        for node in self.adj.keys() {
            if !colors.contains_key(node) {
                self.dfs(node, &mut colors, &mut stack)?;
            }
        }
        Ok(())
    }

    fn dfs(
        &self,
        node: &R,
        colors: &mut BTreeMap<R, Color>,
        stack: &mut Vec<R>,
    ) -> Result<(), Cycle<R>> {
        colors.insert(node.clone(), Color::Visiting);
        stack.push(node.clone());

        if let Some(neighbors) = self.adj.get(node) {
            for next in neighbors {
                match colors.get(next) {
                    Some(Color::Visiting) => {
                        let start = stack
                            .iter()
                            .position(|r| r == next)
                            .expect("visiting node must be on DFS stack");
                        let mut path = stack[start..].to_vec();
                        path.push(next.clone());
                        return Err(Cycle { path });
                    }
                    Some(Color::Visited) => {}
                    None => {
                        self.dfs(next, colors, stack)?;
                    }
                }
            }
        }

        stack.pop();
        colors.insert(node.clone(), Color::Visited);
        Ok(())
    }
}

/// Check lock acquisition ordering by walking reachable transitions via bounded BFS
/// (up to `max_states`), recording every `(held -> requested)` resource edge, and
/// verifying the resulting [`LockOrderGraph`] is acyclic.
pub fn check_lock_order<M, R, FEvents, FHeld, FReq>(
    init: &M::State,
    ctx: &M::Ctx,
    events: FEvents,
    held: FHeld,
    requested: FReq,
    max_states: usize,
) -> Result<LockOrderGraph<R>, Cycle<R>>
where
    M: Machine,
    M::State: Hash,
    R: Clone + Ord,
    FEvents: Fn(&M::State) -> Vec<M::Event>,
    FHeld: Fn(&M::State, &M::Event) -> Vec<R>,
    FReq: Fn(&M::State, &M::Event) -> Vec<R>,
{
    let mut graph = LockOrderGraph::new();
    if max_states == 0 {
        graph.exhaustive = false;
        return Ok(graph);
    }

    let initial_cap = max_states.min(4096);
    let mut visited: FxHashSet<M::State> =
        FxHashSet::with_capacity_and_hasher(initial_cap, Default::default());
    let mut queue: VecDeque<M::State> = VecDeque::with_capacity(initial_cap.min(1024));
    let mut exhaustive = true;

    visited.insert(init.clone());
    queue.push_back(init.clone());

    let mut states_explored = 0usize;
    while let Some(state) = queue.pop_front() {
        states_explored += 1;
        for event in events(&state) {
            let held_res = held(&state, &event);
            if !held_res.is_empty() {
                let req_res = requested(&state, &event);
                for h in &held_res {
                    for req in &req_res {
                        graph.add_edge(h.clone(), req.clone());
                    }
                }
            }

            let (next, _effects) = M::transition(&state, &event, ctx);
            if visited.len() < max_states {
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            } else if !visited.contains(&next) {
                exhaustive = false;
            }
        }
    }

    graph.states_explored = states_explored;
    graph.exhaustive = exhaustive;
    graph.check_acyclic()?;
    Ok(graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_order_graph_accepts_dag_and_detects_exact_cycle() {
        let mut dag = LockOrderGraph::new();
        dag.add_edge("A", "B");
        dag.add_edge("B", "C");
        dag.add_edge("A", "C");
        assert!(dag.check_acyclic().is_ok());
        assert_eq!(dag.edges().count(), 3);

        let mut cyclic = LockOrderGraph::new();
        cyclic.add_edge("A", "B");
        cyclic.add_edge("B", "A");
        let cycle = cyclic.check_acyclic().expect_err("must detect 2-cycle");
        assert_eq!(cycle.path, vec!["A", "B", "A"]);
        assert_eq!(cycle.to_string(), "\"A\" -> \"B\" -> \"A\"");
    }

    #[test]
    fn lock_order_graph_detects_self_loop() {
        let mut g = LockOrderGraph::new();
        g.add_edge(1u8, 1u8);
        let cycle = g.check_acyclic().expect_err("must detect self-loop");
        assert_eq!(cycle.path, vec![1, 1]);
    }
}
