//! Pure, deterministic multi-machine composition over a configurable [`Network`].
//!
//! [`System`] composes a collection of named nodes running a [`Machine`] over an
//! explicit in-flight message queue ([`Envelope`]) with optional network faults:
//! message drop, duplication, reordering, node crash/restart (with optional
//! durable-state recovery via [`SystemContext::on_crash`]), and link partitions.
//!
//! Because `System<M>` implements [`Machine`], it plugs directly into [`crate::Actor`],
//! `verify::Proof`, `verify::RuleSet`, and `graph::PhaseGraph` (when the `verify` feature is enabled).

use core::fmt;
use core::marker::PhantomData;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::{HasPhase, Machine};

#[cfg(feature = "verify")]
use crate::verify::{Proof, RuleSet};

/// Routing callback mapping `(sender_node_id, emitted_effect)` to zero or more
/// `(destination_node_id, event)` network messages.
pub type RouteFn<M> = Arc<
    dyn Fn(&str, &<M as Machine>::Effect) -> Vec<(String, <M as Machine>::Event)> + Send + Sync,
>;

/// Crash recovery callback transforming a node's state when it crashes
/// (for example, resetting volatile memory while preserving durable storage).
pub type OnCrashFn<M> = Arc<dyn Fn(&<M as Machine>::State) -> <M as Machine>::State + Send + Sync>;

/// Fault model and capacity bounds for a [`System`] network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Network {
    /// Maximum number of envelopes allowed in flight simultaneously.
    pub max_in_flight: usize,
    /// Whether in-flight envelopes may be dropped.
    pub drop: bool,
    /// Whether in-flight envelopes may be duplicated (up to `max_in_flight`).
    pub duplicate: bool,
    /// Whether envelopes may be delivered out of per-`(from, to)` FIFO order.
    pub reorder: bool,
    /// Whether nodes may crash and restart.
    pub crash: bool,
    /// Whether links between node pairs may partition and heal.
    pub partition: bool,
}

impl Network {
    /// Reliable per-link FIFO network with no drops, duplicates, reordering, crashes, or partitions.
    #[must_use]
    pub const fn fifo(max_in_flight: usize) -> Self {
        Self {
            max_in_flight,
            drop: false,
            duplicate: false,
            reorder: false,
            crash: false,
            partition: false,
        }
    }

    /// Unreliable asynchronous network with drops, duplicates, and reordering enabled
    /// (crashes and partitions disabled by default; enable with [`Self::with_crash`] / [`Self::with_partition`]).
    #[must_use]
    pub const fn unreliable(max_in_flight: usize) -> Self {
        Self {
            max_in_flight,
            drop: true,
            duplicate: true,
            reorder: true,
            crash: false,
            partition: false,
        }
    }

    /// Toggle whether in-flight messages may be dropped.
    #[must_use]
    pub const fn with_drop(mut self, enabled: bool) -> Self {
        self.drop = enabled;
        self
    }

    /// Toggle whether in-flight messages may be duplicated.
    #[must_use]
    pub const fn with_duplicate(mut self, enabled: bool) -> Self {
        self.duplicate = enabled;
        self
    }

    /// Toggle whether in-flight messages may be delivered out of per-link FIFO order.
    #[must_use]
    pub const fn with_reorder(mut self, enabled: bool) -> Self {
        self.reorder = enabled;
        self
    }

    /// Toggle whether nodes may crash and restart.
    #[must_use]
    pub const fn with_crash(mut self, enabled: bool) -> Self {
        self.crash = enabled;
        self
    }

    /// Toggle whether links between node pairs may partition and heal.
    #[must_use]
    pub const fn with_partition(mut self, enabled: bool) -> Self {
        self.partition = enabled;
        self
    }
}

/// An in-flight network message from node `from` to node `to`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Envelope<E> {
    /// Sending node identifier.
    pub from: String,
    /// Destination node identifier.
    pub to: String,
    /// Event payload to deliver to `to`.
    pub event: E,
}

/// Local state and liveness flag of a single node in a [`System`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NodeState<S> {
    /// Current local state of the node's machine.
    pub state: S,
    /// `true` when the node is running; `false` while crashed.
    pub alive: bool,
}

/// Global snapshot of a multi-machine [`System`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SystemState<S, E> {
    /// Deterministic map from node ID to its [`NodeState`].
    pub nodes: BTreeMap<String, NodeState<S>>,
    /// In-flight network envelopes.
    pub network: Vec<Envelope<E>>,
    /// Currently partitioned node pairs, stored canonically with `a < b`.
    pub partitioned: BTreeSet<(String, String)>,
}

impl<S, E> SystemState<S, E> {
    /// Look up a node's [`NodeState`] by ID.
    #[must_use]
    pub fn node(&self, id: &str) -> Option<&NodeState<S>> {
        self.nodes.get(id)
    }

    /// Look up a node's inner machine state by ID.
    #[must_use]
    pub fn node_state(&self, id: &str) -> Option<&S> {
        self.nodes.get(id).map(|n| &n.state)
    }

    /// Returns `true` if node `id` exists and is currently alive.
    #[must_use]
    pub fn is_alive(&self, id: &str) -> bool {
        self.nodes.get(id).is_some_and(|n| n.alive)
    }

    /// Returns `true` if the link between `a` and `b` is currently partitioned.
    #[must_use]
    pub fn is_partitioned(&self, a: &str, b: &str) -> bool {
        is_partitioned_pair(&self.partitioned, a, b)
    }
}

impl<S: HasPhase, E> HasPhase for SystemState<S, E> {
    type Phase = String;

    fn phase(&self) -> Self::Phase {
        if self.is_terminal() {
            "terminal".to_string()
        } else {
            let any_crashed = self.nodes.values().any(|n| !n.alive);
            let any_partitioned = !self.partitioned.is_empty();
            match (any_crashed, any_partitioned) {
                (true, true) => "degraded".to_string(),
                (true, false) => "crashed".to_string(),
                (false, true) => "partitioned".to_string(),
                (false, false) => "running".to_string(),
            }
        }
    }

    fn is_terminal(&self) -> bool {
        self.network.is_empty()
            && self
                .nodes
                .values()
                .all(|n| n.alive && n.state.is_terminal())
    }
}

/// Event applied to a multi-machine [`System`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SystemEvent<E> {
    /// Inject an external event directly into node `to`.
    Inject {
        /// Destination node identifier.
        to: String,
        /// Event to apply to the destination node.
        event: E,
    },
    /// Deliver the in-flight envelope at the given index in [`SystemState::network`].
    Deliver(usize),
    /// Drop the in-flight envelope at the given index in [`SystemState::network`].
    Drop(usize),
    /// Duplicate the in-flight envelope at the given index in [`SystemState::network`].
    Duplicate(usize),
    /// Crash the node with the given identifier.
    Crash(String),
    /// Restart the crashed node with the given identifier.
    Restart(String),
    /// Partition the link between two distinct nodes.
    Partition(String, String),
    /// Heal a previously partitioned link between two distinct nodes.
    Heal(String, String),
}

/// Static configuration and routing context for [`System<M>`].
pub struct SystemContext<M: Machine> {
    /// Shared static context passed to every node's [`Machine::transition`].
    pub node_ctx: M::Ctx,
    /// Network fault model and capacity configuration.
    pub network: Network,
    /// Maps `(sender_node_id, effect)` to `(destination_node_id, event)` messages.
    pub route: RouteFn<M>,
    /// Optional crash state transformer (e.g. wipe volatile fields, keep durable fields).
    pub on_crash: Option<OnCrashFn<M>>,
}

impl<M: Machine> Clone for SystemContext<M>
where
    M::Ctx: Clone,
{
    fn clone(&self) -> Self {
        Self {
            node_ctx: self.node_ctx.clone(),
            network: self.network,
            route: Arc::clone(&self.route),
            on_crash: self.on_crash.as_ref().map(Arc::clone),
        }
    }
}

impl<M: Machine> fmt::Debug for SystemContext<M>
where
    M::Ctx: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemContext")
            .field("node_ctx", &self.node_ctx)
            .field("network", &self.network)
            .field("has_on_crash", &self.on_crash.is_some())
            .finish_non_exhaustive()
    }
}

impl<M: Machine> SystemContext<M> {
    /// Create a [`SystemContext`] with the given per-node context, [`Network`], and routing function.
    #[must_use]
    pub fn new(
        node_ctx: M::Ctx,
        network: Network,
        route: impl Fn(&str, &M::Effect) -> Vec<(String, M::Event)> + Send + Sync + 'static,
    ) -> Self {
        Self {
            node_ctx,
            network,
            route: Arc::new(route),
            on_crash: None,
        }
    }

    /// Attach a crash handler that transforms a node's state when [`SystemEvent::Crash`] occurs.
    #[must_use]
    pub fn with_on_crash(
        mut self,
        on_crash: impl Fn(&M::State) -> M::State + Send + Sync + 'static,
    ) -> Self {
        self.on_crash = Some(Arc::new(on_crash));
        self
    }
}

/// Pure, deterministic multi-machine composer implementing [`Machine`].
pub struct System<M: Machine>(PhantomData<fn() -> M>);

impl<M: Machine> System<M> {
    /// Build an initial [`SystemState`] with all provided nodes alive, an empty network,
    /// and no active partitions.
    #[must_use]
    pub fn init_state(
        nodes: impl IntoIterator<Item = (impl Into<String>, M::State)>,
    ) -> SystemState<M::State, M::Event> {
        let map = nodes
            .into_iter()
            .map(|(id, state)| (id.into(), NodeState { state, alive: true }))
            .collect();
        SystemState {
            nodes: map,
            network: Vec::new(),
            partitioned: BTreeSet::new(),
        }
    }

    /// Generate all enabled [`SystemEvent`]s for `state` under `ctx.network` and `external` events.
    #[must_use]
    pub fn events_for(
        state: &SystemState<M::State, M::Event>,
        ctx: &SystemContext<M>,
        external: &[(String, M::Event)],
    ) -> Vec<SystemEvent<M::Event>> {
        Self::events_for_network(state, ctx.network, external)
    }

    /// Generate all enabled [`SystemEvent`]s for `state` under a [`Network`] config and `external` events.
    #[must_use]
    pub fn events_for_network(
        state: &SystemState<M::State, M::Event>,
        network: Network,
        external: &[(String, M::Event)],
    ) -> Vec<SystemEvent<M::Event>> {
        let mut events = Vec::new();

        // 1. External injections into alive nodes
        for (to, ev) in external {
            if state.nodes.get(to).is_some_and(|n| n.alive) {
                events.push(SystemEvent::Inject {
                    to: to.clone(),
                    event: ev.clone(),
                });
            }
        }

        // 2. Network deliveries (all indices when reorder=true, per-link head only when FIFO)
        if network.reorder {
            for (idx, env) in state.network.iter().enumerate() {
                if !is_partitioned_pair(&state.partitioned, &env.from, &env.to)
                    && state.nodes.get(&env.to).is_some_and(|n| n.alive)
                {
                    events.push(SystemEvent::Deliver(idx));
                }
            }
        } else {
            let mut seen_links: BTreeSet<(&str, &str)> = BTreeSet::new();
            for (idx, env) in state.network.iter().enumerate() {
                if seen_links.insert((env.from.as_str(), env.to.as_str()))
                    && !is_partitioned_pair(&state.partitioned, &env.from, &env.to)
                    && state.nodes.get(&env.to).is_some_and(|n| n.alive)
                {
                    events.push(SystemEvent::Deliver(idx));
                }
            }
        }

        // 3. Message drops
        if network.drop {
            for idx in 0..state.network.len() {
                events.push(SystemEvent::Drop(idx));
            }
        }

        // 4. Message duplications (respecting max_in_flight)
        if network.duplicate && state.network.len() < network.max_in_flight {
            for idx in 0..state.network.len() {
                events.push(SystemEvent::Duplicate(idx));
            }
        }

        // 5. Node crashes and restarts
        if network.crash {
            for (id, node) in &state.nodes {
                if node.alive {
                    events.push(SystemEvent::Crash(id.clone()));
                } else {
                    events.push(SystemEvent::Restart(id.clone()));
                }
            }
        }

        // 6. Link partitions and heals
        if network.partition {
            let ids: Vec<&String> = state.nodes.keys().collect();
            for i in 0..ids.len() {
                for j in (i + 1)..ids.len() {
                    let pair = (ids[i].clone(), ids[j].clone());
                    if state.partitioned.contains(&pair) {
                        events.push(SystemEvent::Heal(pair.0, pair.1));
                    } else {
                        events.push(SystemEvent::Partition(pair.0, pair.1));
                    }
                }
            }
        }

        events
    }

    /// Construct a [`Proof`] for this [`System`] with automatic event generation.
    ///
    /// # Panics
    ///
    /// Panics if any `(node_id, event)` in `external_events` references a node ID
    /// not present in `init.nodes`.
    #[cfg(feature = "verify")]
    #[must_use]
    #[allow(clippy::type_complexity)]
    pub fn proof(
        init: SystemState<M::State, M::Event>,
        ctx: SystemContext<M>,
        external_events: impl IntoIterator<Item = (impl Into<String>, M::Event)>,
        rules: RuleSet<Self>,
    ) -> Proof<Self, impl Fn(&SystemState<M::State, M::Event>) -> Vec<SystemEvent<M::Event>>>
    where
        M::Event: Eq,
    {
        let network = ctx.network;
        let external: Vec<(String, M::Event)> = external_events
            .into_iter()
            .map(|(to, ev)| {
                let to = to.into();
                assert!(
                    init.nodes.contains_key(&to),
                    "System::proof external_events references unknown node {to:?}"
                );
                (to, ev)
            })
            .collect();
        Proof::with_ctx(
            init,
            ctx,
            move |state| Self::events_for_network(state, network, &external),
            rules,
        )
    }
}

impl<M: Machine> Machine for System<M>
where
    M::Event: Eq,
{
    type State = SystemState<M::State, M::Event>;
    type Event = SystemEvent<M::Event>;
    type Effect = (String, M::Effect);
    type Ctx = SystemContext<M>;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        match event {
            SystemEvent::Inject { to, event: ev } => {
                let node = state.nodes.get(to)?;
                if !node.alive {
                    return None;
                }
                let (next_node_state, effects) = M::transition(&node.state, ev, &ctx.node_ctx)?;
                let routed = collect_routed::<M>(&state.nodes, to, &effects, ctx);
                if state.network.len() + routed.len() > ctx.network.max_in_flight {
                    return None;
                }
                let mut next = state.clone();
                next.nodes.get_mut(to).expect("node verified present").state = next_node_state;
                next.network.extend(routed);
                let tagged = effects.into_iter().map(|e| (to.clone(), e)).collect();
                Some((next, tagged))
            }
            SystemEvent::Deliver(idx) => {
                let env = state.network.get(*idx)?;
                if !ctx.network.reorder
                    && state.network[..*idx]
                        .iter()
                        .any(|prev| prev.from == env.from && prev.to == env.to)
                {
                    return None;
                }
                if is_partitioned_pair(&state.partitioned, &env.from, &env.to) {
                    return None;
                }
                let node = state.nodes.get(&env.to)?;
                if !node.alive {
                    return None;
                }

                if let Some((next_node_state, effects)) =
                    M::transition(&node.state, &env.event, &ctx.node_ctx)
                {
                    let routed = collect_routed::<M>(&state.nodes, &env.to, &effects, ctx);
                    if (state.network.len() - 1) + routed.len() > ctx.network.max_in_flight {
                        return None;
                    }
                    let mut next = state.clone();
                    let delivered = next.network.remove(*idx);
                    next.nodes
                        .get_mut(&delivered.to)
                        .expect("destination node verified present")
                        .state = next_node_state;
                    next.network.extend(routed);
                    let tagged = effects
                        .into_iter()
                        .map(|e| (delivered.to.clone(), e))
                        .collect();
                    Some((next, tagged))
                } else {
                    // Envelope was delivered to an alive node which ignored/rejected it.
                    let mut next = state.clone();
                    next.network.remove(*idx);
                    Some((next, Vec::new()))
                }
            }
            SystemEvent::Drop(idx) => {
                if !ctx.network.drop || *idx >= state.network.len() {
                    return None;
                }
                let mut next = state.clone();
                next.network.remove(*idx);
                Some((next, Vec::new()))
            }
            SystemEvent::Duplicate(idx) => {
                if !ctx.network.duplicate
                    || *idx >= state.network.len()
                    || state.network.len() >= ctx.network.max_in_flight
                {
                    return None;
                }
                let mut next = state.clone();
                let dup = next.network[*idx].clone();
                next.network.insert(*idx + 1, dup);
                Some((next, Vec::new()))
            }
            SystemEvent::Crash(id) => {
                if !ctx.network.crash {
                    return None;
                }
                let node = state.nodes.get(id)?;
                if !node.alive {
                    return None;
                }
                let mut next = state.clone();
                let target = next.nodes.get_mut(id).expect("node verified present");
                target.alive = false;
                if let Some(on_crash) = &ctx.on_crash {
                    target.state = on_crash(&node.state);
                }
                Some((next, Vec::new()))
            }
            SystemEvent::Restart(id) => {
                if !ctx.network.crash {
                    return None;
                }
                let node = state.nodes.get(id)?;
                if node.alive {
                    return None;
                }
                let mut next = state.clone();
                next.nodes.get_mut(id).expect("node verified present").alive = true;
                Some((next, Vec::new()))
            }
            SystemEvent::Partition(a, b) => {
                if !ctx.network.partition
                    || a == b
                    || !state.nodes.contains_key(a)
                    || !state.nodes.contains_key(b)
                {
                    return None;
                }
                let pair = canonical_pair(a, b);
                if state.partitioned.contains(&pair) {
                    return None;
                }
                let mut next = state.clone();
                next.partitioned.insert(pair);
                Some((next, Vec::new()))
            }
            SystemEvent::Heal(a, b) => {
                if !ctx.network.partition || a == b {
                    return None;
                }
                let pair = canonical_pair(a, b);
                if !state.partitioned.contains(&pair) {
                    return None;
                }
                let mut next = state.clone();
                next.partitioned.remove(&pair);
                Some((next, Vec::new()))
            }
        }
    }
}

fn collect_routed<M: Machine>(
    nodes: &BTreeMap<String, NodeState<M::State>>,
    from: &str,
    effects: &[M::Effect],
    ctx: &SystemContext<M>,
) -> Vec<Envelope<M::Event>> {
    let mut routed = Vec::new();
    for eff in effects {
        for (to, event) in (ctx.route)(from, eff) {
            assert!(
                nodes.contains_key(&to),
                "System route returned unknown destination node {to:?}"
            );
            routed.push(Envelope {
                from: from.to_string(),
                to,
                event,
            });
        }
    }
    routed
}

fn canonical_pair(a: &str, b: &str) -> (String, String) {
    if a <= b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    }
}

fn is_partitioned_pair(partitioned: &BTreeSet<(String, String)>, a: &str, b: &str) -> bool {
    if a == b || partitioned.is_empty() {
        return false;
    }
    let pair = canonical_pair(a, b);
    partitioned.contains(&pair)
}
