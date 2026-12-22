//! Multi-node asynchronous message-passing world harness for verifying distributed systems.

use core::fmt::Debug;
use core::hash::Hash;
use core::marker::PhantomData;
use std::collections::BTreeMap;

use crate::Machine;

/// Value-addressed message envelope passed between nodes in a [`World`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Envelope<Id, Msg> {
    pub from: Id,
    pub to: Id,
    pub msg: Msg,
}

/// Canonical, bounded multiset of in-flight messages.
///
/// Backed by a `BTreeMap` so state equality, hashing, and iteration order are
/// independent of insertion order.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MessageBag<Id, Msg> {
    counts: BTreeMap<Envelope<Id, Msg>, u8>,
}

impl<Id: Ord, Msg: Ord> Default for MessageBag<Id, Msg> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Id: Ord, Msg: Ord> MessageBag<Id, Msg> {
    /// Create an empty message bag.
    #[must_use]
    pub fn new() -> Self {
        Self {
            counts: BTreeMap::new(),
        }
    }

    /// Insert one copy of `env`, capped at `max_dups.max(1)` copies in flight.
    pub fn push(&mut self, env: Envelope<Id, Msg>, max_dups: u8) {
        let cap = max_dups.max(1);
        let entry = self.counts.entry(env).or_insert(0);
        if *entry < cap {
            *entry += 1;
        }
    }

    /// Remove one copy of `env`, returning `true` if a copy was present.
    pub fn remove_one(&mut self, env: &Envelope<Id, Msg>) -> bool {
        let Some(count) = self.counts.get_mut(env) else {
            return false;
        };
        if *count > 1 {
            *count -= 1;
        } else {
            self.counts.remove(env);
        }
        true
    }

    /// Duplicate an in-flight copy of `env` if its multiplicity is below `max_dups`.
    pub fn duplicate(&mut self, env: &Envelope<Id, Msg>, max_dups: u8) -> bool {
        let Some(count) = self.counts.get_mut(env) else {
            return false;
        };
        if *count < max_dups {
            *count += 1;
            true
        } else {
            false
        }
    }

    /// Return the current multiplicity of `env` in the bag.
    #[must_use]
    pub fn count(&self, env: &Envelope<Id, Msg>) -> u8 {
        self.counts.get(env).copied().unwrap_or(0)
    }

    /// Iterate over distinct in-flight envelopes in canonical order.
    pub fn envelopes(&self) -> impl Iterator<Item = &Envelope<Id, Msg>> {
        self.counts.keys()
    }

    /// Total number of in-flight message copies (including duplicates).
    #[must_use]
    pub fn len(&self) -> usize {
        self.counts.values().map(|&c| usize::from(c)).sum()
    }

    /// Returns `true` when no messages are in flight.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }
}

/// Network fault injection model for [`World`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Faults {
    pub duplicate: bool,
    pub drop: bool,
    pub max_dups: u8,
}

impl Default for Faults {
    fn default() -> Self {
        Self::none()
    }
}

impl Faults {
    /// Reliable delivery (arbitrary message reordering, no duplicates or drops).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            duplicate: false,
            drop: false,
            max_dups: 1,
        }
    }

    /// Arbitrary message reordering plus bounded duplication up to `max_dups` copies.
    #[must_use]
    pub const fn reorder_and_dup(max_dups: u8) -> Self {
        Self {
            duplicate: true,
            drop: false,
            max_dups,
        }
    }

    /// Reordering, bounded duplication up to `max_dups` copies, and message drops.
    #[must_use]
    pub const fn all(max_dups: u8) -> Self {
        Self {
            duplicate: true,
            drop: true,
            max_dups,
        }
    }
}

/// Combined state of all nodes and in-flight messages in a [`World`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WorldState<Id, S, Msg> {
    pub nodes: BTreeMap<Id, S>,
    pub in_flight: MessageBag<Id, Msg>,
}

impl<Id: Ord, S, Msg: Ord> WorldState<Id, S, Msg> {
    /// Create a world state with the given initial nodes and an empty network.
    #[must_use]
    pub fn new(nodes: BTreeMap<Id, S>) -> Self {
        Self {
            nodes,
            in_flight: MessageBag::new(),
        }
    }
}

/// Value-addressed, shrink-safe event applied to a [`World`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum WorldEvent<Id, In, Msg> {
    Input { target: Id, input: In },
    Deliver(Envelope<Id, Msg>),
    Duplicate(Envelope<Id, Msg>),
    Drop(Envelope<Id, Msg>),
}

/// Context supplied to [`World`] transitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorldCtx<C> {
    pub inner: C,
    pub faults: Faults,
}

/// Distributed system definition lifted into a single [`Machine`] via [`World`].
pub trait System {
    type Id: Clone + Debug + Ord + Hash;
    type NodeState: Clone + Debug + Eq + Hash;
    type Input: Clone + Debug;
    type Msg: Clone + Debug + Ord + Hash;
    type Phase: Clone + Debug + Eq + Hash;
    type Ctx;

    /// Handle an external input directed at node `id`.
    #[allow(clippy::type_complexity)]
    fn step_input(
        id: &Self::Id,
        st: &Self::NodeState,
        input: &Self::Input,
        ctx: &Self::Ctx,
    ) -> (Self::NodeState, Vec<Envelope<Self::Id, Self::Msg>>);

    /// Handle a delivered network message from `from` to node `id`.
    #[allow(clippy::type_complexity)]
    fn step_msg(
        id: &Self::Id,
        st: &Self::NodeState,
        from: &Self::Id,
        msg: &Self::Msg,
        ctx: &Self::Ctx,
    ) -> (Self::NodeState, Vec<Envelope<Self::Id, Self::Msg>>);

    /// Project the whole world state onto a coarse phase.
    fn phase(state: &WorldState<Self::Id, Self::NodeState, Self::Msg>) -> Self::Phase;

    /// Returns `true` when the world has reached a terminal state.
    fn is_terminal(_state: &WorldState<Self::Id, Self::NodeState, Self::Msg>) -> bool {
        false
    }
}

/// Adapter that lifts any [`System`] into a [`Machine`] verifiable with BFS, fuzzing, and shrinking.
pub struct World<S: System>(PhantomData<S>);

impl<S: System> Machine for World<S> {
    type State = WorldState<S::Id, S::NodeState, S::Msg>;
    type Event = WorldEvent<S::Id, S::Input, S::Msg>;
    type Effect = Envelope<S::Id, S::Msg>;
    type Ctx = WorldCtx<S::Ctx>;
    type Phase = S::Phase;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        match event {
            WorldEvent::Input { target, input } => {
                let Some(st) = state.nodes.get(target) else {
                    return (state.clone(), Vec::new());
                };
                let (next_st, outgoing) = S::step_input(target, st, input, &ctx.inner);
                let mut next = state.clone();
                next.nodes.insert(target.clone(), next_st);
                for env in &outgoing {
                    next.in_flight.push(env.clone(), ctx.faults.max_dups);
                }
                (next, outgoing)
            }
            WorldEvent::Deliver(env) => {
                let mut next = state.clone();
                if !next.in_flight.remove_one(env) {
                    return (state.clone(), Vec::new());
                }
                let Some(st) = next.nodes.get(&env.to).cloned() else {
                    return (state.clone(), Vec::new());
                };
                let (next_st, outgoing) =
                    S::step_msg(&env.to, &st, &env.from, &env.msg, &ctx.inner);
                next.nodes.insert(env.to.clone(), next_st);
                for out in &outgoing {
                    next.in_flight.push(out.clone(), ctx.faults.max_dups);
                }
                (next, outgoing)
            }
            WorldEvent::Duplicate(env) => {
                if !ctx.faults.duplicate {
                    return (state.clone(), Vec::new());
                }
                let mut next = state.clone();
                next.in_flight.duplicate(env, ctx.faults.max_dups);
                (next, Vec::new())
            }
            WorldEvent::Drop(env) => {
                if !ctx.faults.drop {
                    return (state.clone(), Vec::new());
                }
                let mut next = state.clone();
                next.in_flight.remove_one(env);
                (next, Vec::new())
            }
        }
    }

    fn phase(state: &Self::State) -> Self::Phase {
        S::phase(state)
    }

    fn is_terminal(state: &Self::State) -> bool {
        S::is_terminal(state)
    }
}

impl<S: System> World<S> {
    /// Generate all valid [`WorldEvent`]s for `state`: external inputs from `inputs_fn`
    /// plus value-addressed `Deliver` (and optional `Duplicate` / `Drop`) according to `ctx.faults`.
    pub fn events<F>(
        state: &WorldState<S::Id, S::NodeState, S::Msg>,
        ctx: &WorldCtx<S::Ctx>,
        inputs_fn: F,
    ) -> Vec<WorldEvent<S::Id, S::Input, S::Msg>>
    where
        F: Fn(&WorldState<S::Id, S::NodeState, S::Msg>) -> Vec<(S::Id, S::Input)>,
    {
        let faults = ctx.faults;
        let mut out = Vec::new();
        for (target, input) in inputs_fn(state) {
            out.push(WorldEvent::Input { target, input });
        }
        for env in state.in_flight.envelopes() {
            out.push(WorldEvent::Deliver(env.clone()));
            if faults.duplicate && state.in_flight.count(env) < faults.max_dups {
                out.push(WorldEvent::Duplicate(env.clone()));
            }
            if faults.drop {
                out.push(WorldEvent::Drop(env.clone()));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_bag_bounded_multiset_semantics() {
        let mut bag = MessageBag::new();
        assert!(bag.is_empty());
        assert_eq!(bag.len(), 0);

        let e1 = Envelope {
            from: 1u8,
            to: 2u8,
            msg: "ping",
        };
        let e2 = Envelope {
            from: 2u8,
            to: 1u8,
            msg: "pong",
        };

        bag.push(e1.clone(), 2);
        assert_eq!(bag.len(), 1);
        assert!(bag.duplicate(&e1, 2));
        assert!(!bag.duplicate(&e1, 2)); // bounded at max_dups=2
        assert_eq!(bag.len(), 2);

        bag.push(e2.clone(), 2);
        assert_eq!(bag.len(), 3);
        assert_eq!(bag.envelopes().count(), 2);

        assert!(bag.remove_one(&e1));
        assert_eq!(bag.count(&e1), 1);
        assert!(bag.remove_one(&e1));
        assert_eq!(bag.count(&e1), 0);
        assert!(!bag.remove_one(&e1));
        assert_eq!(bag.len(), 1);
    }
}
