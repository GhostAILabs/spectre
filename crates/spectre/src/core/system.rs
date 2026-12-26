//! Pure, deterministic multi-machine composition over a configurable [`Network`].
//!
//! [`System`] composes a collection of named nodes running a [`Machine`] over an
//! explicit in-flight message queue ([`Envelope`]) with tunable network fault rates:
//! message drop, duplication, out-of-order delivery (canonicalized as a sorted bag
//! when `reorder` is enabled), node crash/restart (with optional durable-state recovery
//! via [`SystemContext::with_on_crash`]), symmetric link partitions, and an optional
//! `max_faults` budget.
//!
//! For heterogeneous multi-machine systems (nodes running different [`Machine`] types
//! with zero manual wrapper boilerplate), derive `#[derive(Machine)]` on an enum whose
//! variants wrap each node's [`Machine`] type, then compose arbitrary topologies with
//! `System<Service>`.
//!
//! `System<M>` implements [`Machine`], so it plugs directly into [`crate::Actor`],
//! `verify::Proof` (BFS + category-weighted Fuzz/DST), `verify::RuleSet`, and
//! `graph::PhaseGraph` (when the `verify` feature is enabled).

use core::fmt;
use core::marker::PhantomData;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use crate::{HasPhase, Machine};

#[cfg(feature = "verify")]
use crate::verify::{Proof, RuleSet};

/// Default maximum number of in-flight network envelopes.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 8;

/// Routing callback mapping `(sender_node_id, emitted_effect)` to zero or more
/// `(destination_node_id, event)` network messages.
pub type RouteFn<M> = Arc<
    dyn Fn(&str, &<M as Machine>::Effect) -> Vec<(String, <M as Machine>::Event)> + Send + Sync,
>;

/// Crash recovery callback transforming a node's state when it crashes
/// (for example, resetting volatile memory while preserving durable storage).
pub type OnCrashFn<M> = Arc<dyn Fn(&<M as Machine>::State) -> <M as Machine>::State + Send + Sync>;

/// Validate that a fault rate is finite and in `0.0..=1.0`.
#[inline]
fn validate_rate(name: &str, rate: f64) -> f64 {
    assert!(
        rate.is_finite() && (0.0..=1.0).contains(&rate),
        "Network::{name} rate must be finite and in 0.0..=1.0, got {rate}"
    );
    rate
}

/// Fault model and capacity bounds for a [`System`] network.
///
/// Fault rates are values in `0.0..=1.0`:
/// - In exhaustive BFS mode, any rate `> 0.0` enables the corresponding fault transition.
/// - In Fuzz/DST mode, fault rates control category-weighted event sampling so fuzzing
///   does not spend the majority of steps crashing or partitioning nodes.
///
/// # Example
///
/// ```
/// use spectre::Network;
///
/// let net = Network::new().drop(0.05).reorder(true).max_faults(2).max_in_flight(4);
/// assert!(net.drop_rate() > 0.0 && net.crash_rate() == 0.0);
/// assert!(net.reorder_enabled());
/// assert_eq!((net.fault_limit(), net.in_flight_limit()), (Some(2), 4));
/// ```
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Network {
    drop_rate: f64,
    duplicate_rate: f64,
    reorder: bool,
    crash_rate: f64,
    partition_rate: f64,
    max_in_flight: usize,
    max_faults: Option<usize>,
}

impl Default for Network {
    fn default() -> Self {
        Self::new()
    }
}

impl Network {
    /// Reliable per-link FIFO network with all fault rates set to `0.0`,
    /// `reorder = false`, `max_in_flight = 8`, and `max_faults = None`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            drop_rate: 0.0,
            duplicate_rate: 0.0,
            reorder: false,
            crash_rate: 0.0,
            partition_rate: 0.0,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_faults: None,
        }
    }

    /// Set the message drop rate (`0.0..=1.0`).
    ///
    /// # Panics
    ///
    /// Panics if `rate` is NaN, infinite, `< 0.0`, or `> 1.0`.
    #[must_use]
    pub fn drop(mut self, rate: f64) -> Self {
        self.drop_rate = validate_rate("drop", rate);
        self
    }

    /// Set the message duplication rate (`0.0..=1.0`).
    ///
    /// # Panics
    ///
    /// Panics if `rate` is NaN, infinite, `< 0.0`, or `> 1.0`.
    #[must_use]
    pub fn duplicate(mut self, rate: f64) -> Self {
        self.duplicate_rate = validate_rate("duplicate", rate);
        self
    }

    /// Toggle whether in-flight messages may be delivered out of per-link FIFO order.
    ///
    /// When `true`, in-flight envelopes are canonicalized into a sorted bag for
    /// BFS state deduplication.
    #[must_use]
    pub const fn reorder(mut self, enabled: bool) -> Self {
        self.reorder = enabled;
        self
    }

    /// Set the node crash rate (`0.0..=1.0`).
    ///
    /// # Panics
    ///
    /// Panics if `rate` is NaN, infinite, `< 0.0`, or `> 1.0`.
    #[must_use]
    pub fn crash(mut self, rate: f64) -> Self {
        self.crash_rate = validate_rate("crash", rate);
        self
    }

    /// Set the symmetric link partition rate (`0.0..=1.0`).
    ///
    /// # Panics
    ///
    /// Panics if `rate` is NaN, infinite, `< 0.0`, or `> 1.0`.
    #[must_use]
    pub fn partition(mut self, rate: f64) -> Self {
        self.partition_rate = validate_rate("partition", rate);
        self
    }

    /// Cap the total number of fault steps (`Drop`, `Duplicate`, `Crash`, `Partition`)
    /// permitted along any trace.
    #[must_use]
    pub const fn max_faults(mut self, limit: usize) -> Self {
        self.max_faults = Some(limit);
        self
    }

    /// Set the maximum number of envelopes allowed in flight simultaneously.
    #[must_use]
    pub const fn max_in_flight(mut self, cap: usize) -> Self {
        self.max_in_flight = cap;
        self
    }

    /// Message drop rate in `0.0..=1.0`.
    #[must_use]
    pub const fn drop_rate(&self) -> f64 {
        self.drop_rate
    }

    /// Message duplication rate in `0.0..=1.0`.
    #[must_use]
    pub const fn duplicate_rate(&self) -> f64 {
        self.duplicate_rate
    }

    /// Whether envelopes may be delivered out of per-`(from, to)` FIFO order.
    #[must_use]
    pub const fn reorder_enabled(&self) -> bool {
        self.reorder
    }

    /// Node crash rate in `0.0..=1.0`.
    #[must_use]
    pub const fn crash_rate(&self) -> f64 {
        self.crash_rate
    }

    /// Symmetric link partition rate in `0.0..=1.0`.
    #[must_use]
    pub const fn partition_rate(&self) -> f64 {
        self.partition_rate
    }

    /// Maximum number of envelopes allowed in flight simultaneously (default: `8`).
    #[must_use]
    pub const fn in_flight_limit(&self) -> usize {
        self.max_in_flight
    }

    /// Fault budget limiting total `Drop`, `Duplicate`, `Crash`, and `Partition`
    /// steps along any trace, if one was set with [`Self::max_faults`].
    #[must_use]
    pub const fn fault_limit(&self) -> Option<usize> {
        self.max_faults
    }

    /// Returns `true` if message drops are enabled (`drop_rate > 0.0`).
    #[inline]
    pub(crate) fn allows_drop(&self) -> bool {
        self.drop_rate > 0.0
    }

    /// Returns `true` if message duplication is enabled (`duplicate_rate > 0.0`).
    #[inline]
    pub(crate) fn allows_duplicate(&self) -> bool {
        self.duplicate_rate > 0.0
    }

    /// Returns `true` if node crashes and restarts are enabled (`crash_rate > 0.0`).
    #[inline]
    pub(crate) fn allows_crash(&self) -> bool {
        self.crash_rate > 0.0
    }

    /// Returns `true` if link partitions and heals are enabled (`partition_rate > 0.0`).
    #[inline]
    pub(crate) fn allows_partition(&self) -> bool {
        self.partition_rate > 0.0
    }

    /// Returns `true` if another fault step may be injected given `faults_used` so far.
    #[inline]
    pub(crate) fn can_inject_fault(&self, faults_used: usize) -> bool {
        self.max_faults.is_none_or(|limit| faults_used < limit)
    }

    /// Next `faults_used` counter value after injecting a fault.
    ///
    /// When `max_faults` is `None` (no fault budget), this remains `0` so unbounded
    /// fault cycles (`crash`/`restart`, `partition`/`heal`, `duplicate`/`drop`) do
    /// not turn finite models into infinite state spaces during exhaustive BFS.
    #[inline]
    pub(crate) const fn next_faults_used(&self, faults_used: usize) -> usize {
        if self.max_faults.is_some() {
            faults_used + 1
        } else {
            0
        }
    }
}

/// Event category used to weight fault events during Fuzz/DST sampling.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemEventKind {
    /// Normal progress or recovery event (`Inject`, `Deliver`, `Restart`, `Heal`).
    Normal,
    /// Message drop fault.
    Drop,
    /// Message duplication fault.
    Duplicate,
    /// Node crash fault.
    Crash,
    /// Link partition fault.
    Partition,
}

pub(crate) use super::sampling::select_weighted_event;

/// An in-flight network message from node `from` to node `to`.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Envelope<E> {
    /// Sending node identifier.
    pub from: String,
    /// Destination node identifier.
    pub to: String,
    /// Event payload to deliver to `to`.
    pub event: E,
}

/// Canonicalize an in-flight envelope slice into deterministic sorted-bag order.
///
/// Called automatically when [`Network::reorder`] is `true` so `[msgA, msgB]` and
/// `[msgB, msgA]` hash to the exact same BFS state. Uses a deterministic `Hash`
/// component alongside `(from, to, Debug)` so equal payloads always sort identically
/// and distinct payloads sharing a `Debug` representation are still separated.
pub(crate) fn canonicalize_network<E: fmt::Debug + Hash>(network: &mut [Envelope<E>]) {
    if network.len() > 1 {
        network.sort_by_cached_key(|env| {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            env.event.hash(&mut hasher);
            (
                env.from.clone(),
                env.to.clone(),
                hasher.finish(),
                format!("{:?}", env.event),
            )
        });
    }
}

/// Return a canonical ordered node-ID pair `(min, max)` for symmetric link partitions.
#[must_use]
pub(crate) fn canonical_pair(a: &str, b: &str) -> (String, String) {
    if a <= b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    }
}

/// Returns `true` if the symmetric link between `a` and `b` is currently partitioned.
#[must_use]
pub(crate) fn is_partitioned_pair(
    partitioned: &BTreeSet<(String, String)>,
    a: &str,
    b: &str,
) -> bool {
    if a == b || partitioned.is_empty() {
        return false;
    }
    let pair = canonical_pair(a, b);
    partitioned.contains(&pair)
}

/// Local state and liveness flag of a single node in a [`System`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NodeState<S> {
    /// Current local state of the node's machine.
    pub state: S,
    /// `true` when the node is running; `false` while crashed.
    pub alive: bool,
}

/// Global snapshot of a homogeneous multi-machine [`System`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SystemState<S, E> {
    /// Deterministic map from node ID to its [`NodeState`].
    pub nodes: BTreeMap<String, NodeState<S>>,
    /// In-flight network envelopes (sorted bag when `network.reorder == true`).
    pub network: Vec<Envelope<E>>,
    /// Currently partitioned node pairs, stored canonically with `a < b`.
    pub partitioned: BTreeSet<(String, String)>,
    /// Number of fault steps (`Drop`, `Duplicate`, `Crash`, `Partition`) executed so far.
    pub faults_used: usize,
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

    /// Returns the number of envelopes currently in flight.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.network.len()
    }

    /// Returns `true` if the link between `a` and `b` is currently partitioned.
    #[must_use]
    pub fn is_partitioned(&self, a: &str, b: &str) -> bool {
        is_partitioned_pair(&self.partitioned, a, b)
    }

    /// Returns the number of fault steps executed along the current trace.
    #[must_use]
    pub fn faults_used(&self) -> usize {
        self.faults_used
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
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SystemEvent<E> {
    /// Inject an external event directly into node `to`.
    Inject {
        /// Destination node identifier.
        to: String,
        /// Event to apply to the destination node.
        event: E,
    },
    /// Deliver the in-flight envelope at the given index in `network`.
    Deliver(usize),
    /// Drop the in-flight envelope at the given index in `network`.
    Drop(usize),
    /// Duplicate the in-flight envelope at the given index in `network`.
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

impl<E> SystemEvent<E> {
    /// Classify this event into its [`SystemEventKind`] for weighted Fuzz/DST sampling.
    #[must_use]
    pub const fn kind(&self) -> SystemEventKind {
        match self {
            Self::Inject { .. } | Self::Deliver(_) | Self::Restart(_) | Self::Heal(_, _) => {
                SystemEventKind::Normal
            }
            Self::Drop(_) => SystemEventKind::Drop,
            Self::Duplicate(_) => SystemEventKind::Duplicate,
            Self::Crash(_) => SystemEventKind::Crash,
            Self::Partition(_, _) => SystemEventKind::Partition,
        }
    }
}

/// Static configuration and routing context for [`System<M>`].
#[non_exhaustive]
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
    ///
    /// # Example
    ///
    /// ```
    /// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
    /// # use count::*;
    /// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
    /// use spectre::{Actor, Network, System, SystemContext, SystemEvent};
    ///
    /// // Volatile state: a crashed node restarts from `N(0)`.
    /// let ctx = SystemContext::<Count>::new((), Network::new().crash(0.1), |_, _| vec![])
    ///     .with_on_crash(|_| N(0));
    /// let init = System::<Count>::init_state([("a", N(2))]);
    ///
    /// let mut system = Actor::<System<Count>>::standalone(init, ctx);
    /// assert!(system.step(&SystemEvent::Crash("a".into())).accepted);
    /// assert!(!system.state().is_alive("a"));
    /// assert!(system.step(&SystemEvent::Restart("a".into())).accepted);
    /// assert_eq!(system.state().node_state("a"), Some(&N(0)));
    /// ```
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
///
/// For heterogeneous multi-machine systems (nodes running different [`Machine`] types,
/// including multiple instances per role), derive `#[derive(Machine)]` on an enum whose
/// variants wrap each [`Machine`] type and pass that enum as `M`.
///
/// # Example
///
/// ```
/// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
/// # use count::*;
/// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
/// use spectre::{Actor, Network, System, SystemContext, SystemEvent};
///
/// // Every effect emitted by node `a` forwards an increment of 1 to node `b`.
/// let route = |from: &str, _fx: &u8| if from == "a" { vec![("b".to_string(), 1)] } else { vec![] };
/// let ctx = SystemContext::<Count>::new((), Network::new(), route);
/// let init = System::<Count>::init_state([("a", N(0)), ("b", N(0))]);
///
/// let mut system = Actor::<System<Count>>::standalone(init, ctx);
/// assert!(system.step(&SystemEvent::Inject { to: "a".into(), event: 2 }).ignore_effects());
/// assert_eq!(system.state().in_flight(), 1);
/// assert!(system.step(&SystemEvent::Deliver(0)).ignore_effects());
/// assert_eq!(system.state().node_state("b"), Some(&N(1)));
/// ```
pub struct System<M: Machine>(PhantomData<fn() -> M>);

impl<M: Machine> System<M> {
    /// Build an initial [`SystemState`] with all provided nodes alive, an empty network,
    /// no active partitions, and zero faults used.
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
            faults_used: 0,
        }
    }

    /// Generate all enabled [`SystemEvent`]s for `state` under `ctx.network` and `external` events.
    #[must_use]
    pub fn events_for(
        state: &SystemState<M::State, M::Event>,
        ctx: &SystemContext<M>,
        external: &[(String, M::Event)],
    ) -> Vec<SystemEvent<M::Event>>
    where
        M::Event: PartialEq,
    {
        Self::events_for_network(state, ctx.network, external)
    }

    /// Generate all enabled [`SystemEvent`]s for `state` under a [`Network`] config and `external` events.
    #[must_use]
    pub fn events_for_network(
        state: &SystemState<M::State, M::Event>,
        network: Network,
        external: &[(String, M::Event)],
    ) -> Vec<SystemEvent<M::Event>>
    where
        M::Event: PartialEq,
    {
        let mut events = Vec::new();
        let can_fault = network.can_inject_fault(state.faults_used);

        // 1. External injections into alive nodes
        for (to, ev) in external {
            if state.nodes.get(to).is_some_and(|n| n.alive) {
                events.push(SystemEvent::Inject {
                    to: to.clone(),
                    event: ev.clone(),
                });
            }
        }

        // 2. Network deliveries (canonical sorted bag when reorder=true, per-link head when FIFO)
        if network.reorder {
            for (idx, env) in state.network.iter().enumerate() {
                if idx > 0 && state.network[idx] == state.network[idx - 1] {
                    continue;
                }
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

        // 3. Message drops (gated by drop_rate > 0 and max_faults)
        if can_fault && network.allows_drop() {
            for idx in 0..state.network.len() {
                if network.reorder && idx > 0 && state.network[idx] == state.network[idx - 1] {
                    continue;
                }
                events.push(SystemEvent::Drop(idx));
            }
        }

        // 4. Message duplications (gated by duplicate_rate > 0, max_in_flight, and max_faults)
        if can_fault && network.allows_duplicate() && state.network.len() < network.max_in_flight {
            for idx in 0..state.network.len() {
                if network.reorder && idx > 0 && state.network[idx] == state.network[idx - 1] {
                    continue;
                }
                events.push(SystemEvent::Duplicate(idx));
            }
        }

        // 5. Node crashes (gated by max_faults) and restarts (always allowed when crash_rate > 0)
        if network.allows_crash() {
            for (id, node) in &state.nodes {
                if node.alive {
                    if can_fault {
                        events.push(SystemEvent::Crash(id.clone()));
                    }
                } else {
                    events.push(SystemEvent::Restart(id.clone()));
                }
            }
        }

        // 6. Link partitions (gated by max_faults) and heals (always allowed when partition_rate > 0)
        if network.allows_partition() {
            let ids: Vec<&String> = state.nodes.keys().collect();
            for i in 0..ids.len() {
                for j in (i + 1)..ids.len() {
                    let pair = (ids[i].clone(), ids[j].clone());
                    if state.partitioned.contains(&pair) {
                        events.push(SystemEvent::Heal(pair.0, pair.1));
                    } else if can_fault {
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
    ///
    /// # Example
    ///
    /// ```
    /// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
    /// # use count::*;
    /// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
    /// use spectre::verify::RuleSet;
    /// use spectre::{Network, System, SystemContext, VerifyResultExt};
    ///
    /// // Every effect emitted by node `a` forwards an increment of 1 to node `b`.
    /// let route = |from: &str, _fx: &u8| if from == "a" { vec![("b".to_string(), 1)] } else { vec![] };
    /// let ctx = SystemContext::<Count>::new((), Network::new().drop(0.1).max_faults(1), route);
    /// let init = System::<Count>::init_state([("a", N(0)), ("b", N(0))]);
    /// let rules = RuleSet::<System<Count>>::new()
    ///     .invariant("b_never_ahead_of_a", |s| s.node_state("b") <= s.node_state("a"));
    ///
    /// // Explores every interleaving of injections, deliveries, and (at most one) message drop.
    /// let report = System::proof(init, ctx, [("a", 1)], rules).verify(10_000).assert_ok();
    /// assert!(report.exhaustive);
    /// ```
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
        M::Event: Eq + Hash + fmt::Debug,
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
    M::Event: Eq + Hash + fmt::Debug,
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
                // INVARIANT: `state.nodes.get(to)?` succeeded above and `next` is an
                // unmodified clone of `state`, so `to` is guaranteed present in `next.nodes`.
                #[allow(clippy::expect_used)]
                let target = next.nodes.get_mut(to).expect("node verified present");
                target.state = next_node_state;
                next.network.extend(routed);
                if ctx.network.reorder {
                    canonicalize_network(&mut next.network);
                }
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
                    // INVARIANT: `state.nodes.get(&env.to)?` succeeded above, `next` is a
                    // clone of `state` with no node removals, and `delivered` is the same
                    // envelope at `*idx` (`delivered.to == env.to`), so `delivered.to` is
                    // guaranteed present in `next.nodes`.
                    #[allow(clippy::expect_used)]
                    let target = next
                        .nodes
                        .get_mut(&delivered.to)
                        .expect("destination node verified present");
                    target.state = next_node_state;
                    next.network.extend(routed);
                    if ctx.network.reorder {
                        canonicalize_network(&mut next.network);
                    }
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
                if !ctx.network.allows_drop()
                    || !ctx.network.can_inject_fault(state.faults_used)
                    || *idx >= state.network.len()
                {
                    return None;
                }
                let mut next = state.clone();
                next.network.remove(*idx);
                next.faults_used = ctx.network.next_faults_used(state.faults_used);
                Some((next, Vec::new()))
            }
            SystemEvent::Duplicate(idx) => {
                if !ctx.network.allows_duplicate()
                    || !ctx.network.can_inject_fault(state.faults_used)
                    || *idx >= state.network.len()
                    || state.network.len() >= ctx.network.max_in_flight
                {
                    return None;
                }
                let mut next = state.clone();
                let dup = next.network[*idx].clone();
                next.network.insert(*idx + 1, dup);
                if ctx.network.reorder {
                    canonicalize_network(&mut next.network);
                }
                next.faults_used = ctx.network.next_faults_used(state.faults_used);
                Some((next, Vec::new()))
            }
            SystemEvent::Crash(id) => {
                if !ctx.network.allows_crash() || !ctx.network.can_inject_fault(state.faults_used) {
                    return None;
                }
                let node = state.nodes.get(id)?;
                if !node.alive {
                    return None;
                }
                let mut next = state.clone();
                // INVARIANT: `state.nodes.get(id)?` succeeded above and `next` is an
                // unmodified clone of `state`, so `id` is guaranteed present in `next.nodes`.
                #[allow(clippy::expect_used)]
                let target = next.nodes.get_mut(id).expect("node verified present");
                target.alive = false;
                if let Some(on_crash) = &ctx.on_crash {
                    target.state = on_crash(&node.state);
                }
                next.faults_used = ctx.network.next_faults_used(state.faults_used);
                Some((next, Vec::new()))
            }
            SystemEvent::Restart(id) => {
                if !ctx.network.allows_crash() {
                    return None;
                }
                let node = state.nodes.get(id)?;
                if node.alive {
                    return None;
                }
                let mut next = state.clone();
                // INVARIANT: `state.nodes.get(id)?` succeeded above and `next` is an
                // unmodified clone of `state`, so `id` is guaranteed present in `next.nodes`.
                #[allow(clippy::expect_used)]
                let target = next.nodes.get_mut(id).expect("node verified present");
                target.alive = true;
                Some((next, Vec::new()))
            }
            SystemEvent::Partition(a, b) => {
                if !ctx.network.allows_partition()
                    || !ctx.network.can_inject_fault(state.faults_used)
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
                next.faults_used = ctx.network.next_faults_used(state.faults_used);
                Some((next, Vec::new()))
            }
            SystemEvent::Heal(a, b) => {
                if !ctx.network.allows_partition() || a == b {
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

    fn select_fuzz_event(
        _state: &Self::State,
        ctx: &Self::Ctx,
        candidates: &[Self::Event],
        rand: u64,
    ) -> usize {
        select_weighted_event(&ctx.network, candidates, SystemEvent::kind, rand)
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
