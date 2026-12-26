//! Lock-order verification via directed resource acquisition graph cycle detection.

use core::fmt::{self, Write as _};
use core::hash::Hash;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::Machine;
use crate::fmt_util::write_json_str;
use crate::verify::engine::fxhash::FxHashSet;

/// Directed resource acquisition cycle (e.g. `[A, B, A]`).
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cycle<R> {
    /// Ordered sequence of resources forming the cycle, starting and ending with the same resource.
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

impl<R> LockOrderGraph<R> {
    /// Total number of directed resource edges recorded in this graph.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.adj.values().map(BTreeSet::len).sum()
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
    ///
    /// # Example
    ///
    /// ```
    /// use spectre::concurrency::LockOrderGraph;
    ///
    /// let mut graph = LockOrderGraph::new();
    /// graph.add_edge("A", "B");
    /// assert!(graph.check_acyclic().is_ok());
    ///
    /// graph.add_edge("B", "A"); // another path takes the locks in the opposite order
    /// let cycle = graph.check_acyclic().unwrap_err();
    /// assert_eq!(cycle.path.first(), cycle.path.last());
    /// ```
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
                        // INVARIANT: A node is marked `Color::Visiting` immediately
                        // before `stack.push(node.clone())` and only transitioned to
                        // `Color::Visited` after the matching `stack.pop()`, so any
                        // `Color::Visiting` node is guaranteed to be present in `stack`.
                        #[allow(clippy::expect_used)]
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

/// Unified verification report for lock-order cycle checking.
///
/// Shares the same diagnostic API (`format_pretty`, `format_compact`, `format_json`,
/// and `Display`) as `VerifyReport` and `SmtReport`.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockOrderReport<L> {
    /// Directed resource acquisition graph captured during lock-order checking.
    pub graph: Option<LockOrderGraph<L>>,
    /// Detected deadlock cycle, if any.
    pub cycle: Option<Cycle<L>>,
    /// Number of unique states explored while building the lock-order graph.
    pub states_explored: usize,
    /// `true` if exploration saturated the reachable state space before hitting `max_states`.
    pub exhaustive: bool,
}

impl<L> LockOrderReport<L> {
    /// Returns `true` when no lock-order cycle was detected.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        self.cycle.is_none()
    }

    /// Returns `true` if lock-order exploration saturated the reachable state space.
    #[must_use]
    pub const fn is_exhaustive(&self) -> bool {
        self.exhaustive
    }

    /// Number of unique states explored during lock-order verification.
    #[must_use]
    pub const fn states_explored(&self) -> usize {
        self.states_explored
    }

    /// Convert a `Result<LockOrderGraph<L>, Cycle<L>>` into a unified [`LockOrderReport`].
    #[must_use]
    pub fn from_result(result: Result<LockOrderGraph<L>, Cycle<L>>) -> Self {
        match result {
            Ok(graph) => {
                let states_explored = graph.states_explored();
                let exhaustive = graph.is_exhaustive();
                Self {
                    graph: Some(graph),
                    cycle: None,
                    states_explored,
                    exhaustive,
                }
            }
            Err(cycle) => Self {
                graph: None,
                cycle: Some(cycle),
                states_explored: 0,
                exhaustive: false,
            },
        }
    }

    /// Render a `rustc`-style human-readable diagnostic for this lock-order report.
    #[must_use]
    pub fn format_pretty(&self) -> String
    where
        L: fmt::Debug,
    {
        let mode = if self.exhaustive {
            "exhaustive"
        } else {
            "bounded"
        };
        if let Some(ref cycle) = self.cycle {
            let mut out = format!("error[lock-order]: deadlock cycle detected\n  = cycle: {cycle}");
            if self.states_explored > 0 {
                let _ = write!(
                    out,
                    "\n  = note: {} states explored ({mode})",
                    self.states_explored
                );
            }
            return out;
        }

        let edges = self.graph.as_ref().map_or(0, LockOrderGraph::edge_count);
        format!(
            "ok[lock-order]: acyclic ({edges} edges, {} states explored, {mode})",
            self.states_explored
        )
    }

    /// Render a single-line compact CI summary for this lock-order report.
    #[must_use]
    pub fn format_compact(&self) -> String
    where
        L: fmt::Debug,
    {
        if let Some(ref cycle) = self.cycle {
            return format!("FAIL [lock-order] deadlock cycle: {cycle}");
        }

        let mode = if self.exhaustive {
            "exhaustive"
        } else {
            "bounded"
        };
        let edges = self.graph.as_ref().map_or(0, LockOrderGraph::edge_count);
        format!(
            "PASS [lock-order] acyclic ({edges} edges, {} states, {mode})",
            self.states_explored
        )
    }

    /// Render a valid, zero-dependency, properly escaped JSON summary of this report.
    #[must_use]
    pub fn format_json(&self) -> String
    where
        L: fmt::Debug,
    {
        let mut out = String::with_capacity(160);
        let _ = write!(
            out,
            "{{\"ok\":{},\"exhaustive\":{},\"states_explored\":{},\"edges\":[",
            self.is_ok(),
            self.exhaustive,
            self.states_explored
        );
        if let Some(ref graph) = self.graph {
            let mut first = true;
            for (from, targets) in &graph.adj {
                for to in targets {
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    out.push('[');
                    let from_str = format!("{from:?}");
                    write_json_str(&from_str, &mut out);
                    out.push(',');
                    let to_str = format!("{to:?}");
                    write_json_str(&to_str, &mut out);
                    out.push(']');
                }
            }
        }
        out.push_str("],\"cycle\":");
        match self.cycle {
            Some(ref cycle) => {
                out.push('[');
                for (idx, res) in cycle.path.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    let res_str = format!("{res:?}");
                    write_json_str(&res_str, &mut out);
                }
                out.push(']');
            }
            None => out.push_str("null"),
        }
        out.push('}');
        out
    }
}

impl<L> From<Result<LockOrderGraph<L>, Cycle<L>>> for LockOrderReport<L> {
    fn from(result: Result<LockOrderGraph<L>, Cycle<L>>) -> Self {
        Self::from_result(result)
    }
}

impl<L: fmt::Debug> fmt::Display for LockOrderReport<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_pretty())
    }
}

fn build_lock_order_graph<M, R, FEvents, FHeld, FReq>(
    init: &M::State,
    ctx: &M::Ctx,
    events: FEvents,
    held: FHeld,
    requested: FReq,
    max_states: usize,
) -> LockOrderGraph<R>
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
        return graph;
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

            let Some((next, _effects)) = M::transition(&state, &event, ctx) else {
                continue;
            };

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
    graph
}

/// Check lock acquisition ordering by walking reachable transitions via bounded BFS
/// (up to `max_states`), recording every `(held -> requested)` resource edge, and
/// returning a unified [`LockOrderReport`] preserving `states_explored`, `exhaustive`,
/// the captured [`LockOrderGraph`], and any detected deadlock [`Cycle`].
///
/// # Example
///
/// ```
/// use spectre::{HasPhase, Machine};
/// use spectre::concurrency::check_lock_order;
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
/// enum LockState { Free, HoldA, HoldAB }
///
/// impl HasPhase for LockState {
///     type Phase = Self;
///     fn phase(&self) -> Self { *self }
/// }
///
/// #[derive(Clone, Copy, Debug)]
/// enum LockEvent { AcquireA, AcquireB, ReleaseAll }
///
/// struct LockMachine;
/// impl Machine for LockMachine {
///     type State = LockState;
///     type Event = LockEvent;
///     type Effect = ();
///     type Ctx = ();
///
///     fn transition(s: &LockState, e: &LockEvent, _: &()) -> Option<(LockState, Vec<()>)> {
///         match (s, e) {
///             (LockState::Free, LockEvent::AcquireA) => Some((LockState::HoldA, vec![])),
///             (LockState::HoldA, LockEvent::AcquireB) => Some((LockState::HoldAB, vec![])),
///             (LockState::HoldAB, LockEvent::ReleaseAll) => Some((LockState::Free, vec![])),
///             _ => None,
///         }
///     }
/// }
///
/// let report = check_lock_order::<LockMachine, &str, _, _, _>(
///     &LockState::Free,
///     &(),
///     |_| vec![LockEvent::AcquireA, LockEvent::AcquireB, LockEvent::ReleaseAll],
///     |s, _| match s {
///         LockState::HoldA => vec!["A"],
///         LockState::HoldAB => vec!["A", "B"],
///         LockState::Free => vec![],
///     },
///     |s, e| match (s, e) {
///         (LockState::HoldA, LockEvent::AcquireB) => vec!["B"],
///         _ => vec![],
///     },
///     100,
/// );
/// assert!(report.is_ok());
/// assert!(report.is_exhaustive());
/// ```
pub fn check_lock_order<M, R, FEvents, FHeld, FReq>(
    init: &M::State,
    ctx: &M::Ctx,
    events: FEvents,
    held: FHeld,
    requested: FReq,
    max_states: usize,
) -> LockOrderReport<R>
where
    M: Machine,
    M::State: Hash,
    R: Clone + Ord,
    FEvents: Fn(&M::State) -> Vec<M::Event>,
    FHeld: Fn(&M::State, &M::Event) -> Vec<R>,
    FReq: Fn(&M::State, &M::Event) -> Vec<R>,
{
    let graph =
        build_lock_order_graph::<M, R, _, _, _>(init, ctx, events, held, requested, max_states);
    let states_explored = graph.states_explored();
    let exhaustive = graph.is_exhaustive();
    let cycle = graph.check_acyclic().err();
    LockOrderReport {
        graph: Some(graph),
        cycle,
        states_explored,
        exhaustive,
    }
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
