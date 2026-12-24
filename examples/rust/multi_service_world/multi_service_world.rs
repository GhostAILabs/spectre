//! Multi-service distributed world example (`Machine` + `Actor`).
//!
//! Models **Service A** and **Service B** contending on a shared store protected by a
//! lease manager issuing monotonic fencing tokens under:
//! - Process pauses (GC / network partitions) that expire leases while a service retains a stale token,
//! - In-flight delayed and duplicate write deliveries,
//! - Process crashes that wipe volatile local state while in-flight network writes remain, and
//! - Periodic view synchronization (`SyncView`).
//!
//! Part 1 (Buggy — no fencing token check):
//! - Exhaustive BFS finds the exact 5-step split-brain / stale-overwrite counterexample where
//!   Service A acquires lease 1, pauses, Service B acquires lease 2 and commits, and stale
//!   Service A wakes up and overwrites Service B's newer write.
//!
//! Part 2 (Fixed — monotonic fencing token + convergence):
//! - Proves Safety: `store.last_token` is strictly monotonic; no stale write can ever overwrite
//!   a higher-token commit; rejected stale writes never mutate the store.
//! - Proves Convergence Reachability (`can_always_reach`): from every reachable state — despite
//!   arbitrary pauses, crashes, lease expirations, delayed/duplicate deliveries, and retries —
//!   there is always a finite recovery path where both services' views converge to the same
//!   consistent committed store state (no deadlock or irrecoverable split-brain).

use spectre::{Actor, HasPhase, Machine};

const MAX_TOKEN: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ServiceId {
    A,
    B,
}

impl ServiceId {
    const fn write_value(self) -> u8 {
        match self {
            ServiceId::A => 1,
            ServiceId::B => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ServiceState {
    held_token: u8,
    paused: bool,
    seen_version: u8,
    seen_value: u8,
}

impl ServiceState {
    const fn new() -> Self {
        Self {
            held_token: 0,
            paused: false,
            seen_version: 0,
            seen_value: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SharedStore {
    version: u8,
    last_writer: Option<ServiceId>,
    last_token: u8,
    committed_value: u8,
}

impl SharedStore {
    const fn new() -> Self {
        Self {
            version: 0,
            last_writer: None,
            last_token: 0,
            committed_value: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum WorldPhase {
    Idle,
    Leased,
    SplitBrainRisk,
    Committed,
    Converged,
}

#[cfg(test)]
impl WorldPhase {
    const ALL: &'static [Self] = &[
        Self::Idle,
        Self::Leased,
        Self::SplitBrainRisk,
        Self::Committed,
        Self::Converged,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct WorldState {
    svc_a: ServiceState,
    svc_b: ServiceState,
    lease_holder: Option<ServiceId>,
    issued_tokens: u8,
    store: SharedStore,
    inflight_a: Option<u8>,
    inflight_b: Option<u8>,
}

impl WorldState {
    const fn init() -> Self {
        Self {
            svc_a: ServiceState::new(),
            svc_b: ServiceState::new(),
            lease_holder: None,
            issued_tokens: 0,
            store: SharedStore::new(),
            inflight_a: None,
            inflight_b: None,
        }
    }

    fn service(&self, id: ServiceId) -> &ServiceState {
        match id {
            ServiceId::A => &self.svc_a,
            ServiceId::B => &self.svc_b,
        }
    }

    fn service_mut(&mut self, id: ServiceId) -> &mut ServiceState {
        match id {
            ServiceId::A => &mut self.svc_a,
            ServiceId::B => &mut self.svc_b,
        }
    }

    fn inflight(&self, id: ServiceId) -> Option<u8> {
        match id {
            ServiceId::A => self.inflight_a,
            ServiceId::B => self.inflight_b,
        }
    }

    fn inflight_mut(&mut self, id: ServiceId) -> &mut Option<u8> {
        match id {
            ServiceId::A => &mut self.inflight_a,
            ServiceId::B => &mut self.inflight_b,
        }
    }

    fn is_converged(&self) -> bool {
        self.inflight_a.is_none()
            && self.inflight_b.is_none()
            && !self.svc_a.paused
            && !self.svc_b.paused
            && self.svc_a.seen_version == self.store.version
            && self.svc_a.seen_value == self.store.committed_value
            && self.svc_b.seen_version == self.store.version
            && self.svc_b.seen_value == self.store.committed_value
    }
}

impl HasPhase for WorldState {
    type Phase = WorldPhase;

    fn phase(&self) -> WorldPhase {
        let has_inflight = self.inflight_a.is_some() || self.inflight_b.is_some();
        let has_paused = self.svc_a.paused || self.svc_b.paused;
        let stale_holder = match self.lease_holder {
            Some(ServiceId::A) => self.svc_b.held_token > 0,
            Some(ServiceId::B) => self.svc_a.held_token > 0,
            None => self.svc_a.held_token > 0 || self.svc_b.held_token > 0,
        };

        if has_inflight || has_paused || stale_holder {
            WorldPhase::SplitBrainRisk
        } else if self.lease_holder.is_some() {
            WorldPhase::Leased
        } else if self.store.version == 0 {
            WorldPhase::Idle
        } else if self.is_converged() {
            WorldPhase::Converged
        } else {
            WorldPhase::Committed
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum WorldEvent {
    AcquireLease(ServiceId),
    Pause(ServiceId),
    Write(ServiceId),
    DelayWrite(ServiceId),
    DeliverDelayed(ServiceId),
    DeliverDuplicate(ServiceId),
    ReleaseLease(ServiceId),
    Crash(ServiceId),
    SyncView(ServiceId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorldEffect {
    Committed(ServiceId, u8),
    RejectedStale(ServiceId, u8),
}

type Step = Option<(WorldState, Vec<WorldEffect>)>;

fn apply_store_write(
    next: &mut WorldState,
    svc: ServiceId,
    token: u8,
    enforce_fencing: bool,
) -> Vec<WorldEffect> {
    if enforce_fencing {
        if token > next.store.last_token {
            next.store.version += 1;
            next.store.last_token = token;
            next.store.last_writer = Some(svc);
            next.store.committed_value = svc.write_value();
            if !next.service(svc).paused && next.service(svc).held_token == token {
                next.service_mut(svc).held_token = 0;
                if next.lease_holder == Some(svc) {
                    next.lease_holder = None;
                }
            }
            vec![WorldEffect::Committed(svc, token)]
        } else {
            if !next.service(svc).paused && next.service(svc).held_token == token {
                next.service_mut(svc).held_token = 0;
                if next.lease_holder == Some(svc) {
                    next.lease_holder = None;
                }
            }
            vec![WorldEffect::RejectedStale(svc, token)]
        }
    } else {
        // Buggy store: deduplicates identical retries, but omits the monotonic fencing-token
        // check (`token > store.last_token`), allowing a stale writer to overwrite a newer commit!
        if next.store.last_token == token && next.store.last_writer == Some(svc) {
            if !next.service(svc).paused && next.service(svc).held_token == token {
                next.service_mut(svc).held_token = 0;
                if next.lease_holder == Some(svc) {
                    next.lease_holder = None;
                }
            }
            return vec![WorldEffect::RejectedStale(svc, token)];
        }
        next.store.version += 1;
        next.store.last_token = token;
        next.store.last_writer = Some(svc);
        next.store.committed_value = svc.write_value();
        if !next.service(svc).paused && next.service(svc).held_token == token {
            next.service_mut(svc).held_token = 0;
            if next.lease_holder == Some(svc) {
                next.lease_holder = None;
            }
        }
        vec![WorldEffect::Committed(svc, token)]
    }
}

fn step_world(s: &WorldState, ev: &WorldEvent, enforce_fencing: bool) -> Step {
    let mut next = *s;
    match *ev {
        WorldEvent::AcquireLease(svc) => {
            if next.lease_holder.is_none()
                && !next.service(svc).paused
                && next.issued_tokens < MAX_TOKEN
            {
                next.issued_tokens += 1;
                let token = next.issued_tokens;
                next.lease_holder = Some(svc);
                next.service_mut(svc).held_token = token;
                Some((next, vec![]))
            } else {
                None
            }
        }
        WorldEvent::Pause(svc) => {
            if next.service(svc).held_token > 0 && !next.service(svc).paused {
                next.service_mut(svc).paused = true;
                if next.lease_holder == Some(svc) {
                    next.lease_holder = None;
                }
                Some((next, vec![]))
            } else {
                None
            }
        }
        WorldEvent::Write(svc) => {
            let token = next.service(svc).held_token;
            if token > 0 {
                next.service_mut(svc).paused = false;
                let fx = apply_store_write(&mut next, svc, token, enforce_fencing);
                Some((next, fx))
            } else {
                None
            }
        }
        WorldEvent::DelayWrite(svc) => {
            let token = next.service(svc).held_token;
            if token > 0 && !next.service(svc).paused && next.inflight(svc).is_none() {
                *next.inflight_mut(svc) = Some(token);
                Some((next, vec![]))
            } else {
                None
            }
        }
        WorldEvent::DeliverDelayed(svc) => {
            let token = next.inflight(svc)?;
            *next.inflight_mut(svc) = None;
            let fx = apply_store_write(&mut next, svc, token, enforce_fencing);
            Some((next, fx))
        }
        WorldEvent::DeliverDuplicate(svc) => {
            let token = next.inflight(svc)?;
            let fx = apply_store_write(&mut next, svc, token, enforce_fencing);
            Some((next, fx))
        }
        WorldEvent::ReleaseLease(svc) => {
            if next.lease_holder == Some(svc) && !next.service(svc).paused {
                next.lease_holder = None;
                next.service_mut(svc).held_token = 0;
                Some((next, vec![]))
            } else {
                None
            }
        }
        WorldEvent::Crash(svc) => {
            let st = next.service(svc);
            if st.held_token > 0 || st.paused || st.seen_version != 0 || st.seen_value != 0 {
                *next.service_mut(svc) = ServiceState::new();
                if next.lease_holder == Some(svc) {
                    next.lease_holder = None;
                }
                Some((next, vec![]))
            } else {
                None
            }
        }
        WorldEvent::SyncView(svc) => {
            let st = next.service(svc);
            if !st.paused
                && (st.seen_version != next.store.version
                    || st.seen_value != next.store.committed_value)
            {
                let v = next.store.version;
                let val = next.store.committed_value;
                let st_mut = next.service_mut(svc);
                st_mut.seen_version = v;
                st_mut.seen_value = val;
                Some((next, vec![]))
            } else {
                None
            }
        }
    }
}

struct FencedWorld;

impl Machine for FencedWorld {
    type State = WorldState;
    type Event = WorldEvent;
    type Effect = WorldEffect;
    type Ctx = ();

    fn transition(s: &WorldState, ev: &WorldEvent, _: &()) -> Step {
        step_world(s, ev, true)
    }
}

fn main() {
    use ServiceId::{A, B};
    use WorldEvent::*;

    let mut actor = Actor::<FencedWorld>::standalone(WorldState::init(), ());
    let script = [
        AcquireLease(A),
        Pause(A),
        AcquireLease(B),
        Write(B),
        Write(A), // stale token 1 rejected by fencing check
        SyncView(A),
        SyncView(B),
    ];

    for ev in script {
        let mut effects = Vec::new();
        actor
            .drive(ev, |fx| {
                effects.push(fx);
                None
            })
            .expect("world actor step should be bounded");
        println!(
            "{ev:?} -> phase={:?} store={:?} effects={effects:?}",
            actor.state().phase(),
            actor.state().store
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectre::verify::{RuleSet, Verifier, VerifyResultExt};

    struct BuggyWorld;

    impl Machine for BuggyWorld {
        type State = WorldState;
        type Event = WorldEvent;
        type Effect = WorldEffect;
        type Ctx = ();

        fn transition(s: &WorldState, ev: &WorldEvent, _: &()) -> Step {
            step_world(s, ev, false)
        }
    }

    fn all_events(_: &WorldState) -> Vec<WorldEvent> {
        use ServiceId::{A, B};
        use WorldEvent::*;
        vec![
            AcquireLease(A),
            AcquireLease(B),
            Pause(A),
            Pause(B),
            Write(A),
            Write(B),
            DelayWrite(A),
            DelayWrite(B),
            DeliverDelayed(A),
            DeliverDelayed(B),
            DeliverDuplicate(A),
            DeliverDuplicate(B),
            ReleaseLease(A),
            ReleaseLease(B),
            Crash(A),
            Crash(B),
            SyncView(A),
            SyncView(B),
        ]
    }

    fn world_rules<
        M: Machine<State = WorldState, Event = WorldEvent, Effect = WorldEffect, Ctx = ()>,
    >() -> RuleSet<M> {
        RuleSet::<M>::new()
            .invariant("store token never exceeds issued tokens", |s| {
                if s.store.last_token <= s.issued_tokens {
                    Ok(())
                } else {
                    Err("store accepted a token higher than any issued lease")
                }
            })
            .invariant(
                "active lease holder is awake and holds a valid token",
                |s| {
                    let ok = match s.lease_holder {
                        Some(id) => s.service(id).held_token > 0 && !s.service(id).paused,
                        None => true,
                    };
                    if ok {
                        Ok(())
                    } else {
                        Err("lease holder is paused or lacks a fencing token")
                    }
                },
            )
            .post(
                "store fencing token is strictly monotonic",
                |prev, _, next, _| next.store.last_token >= prev.store.last_token,
            )
            .post(
                "no stale write overwrites a newer commit",
                |prev, _, next, _| {
                    if next.store.version != prev.store.version {
                        next.store.last_token > prev.store.last_token
                            && next.store.version == prev.store.version + 1
                    } else {
                        next.store.last_token == prev.store.last_token
                            && next.store.committed_value == prev.store.committed_value
                    }
                },
            )
            .effect_requires(
                "Committed only on strictly newer fencing token",
                |fx| matches!(fx, WorldEffect::Committed(..)),
                |prev, _, next| next.store.last_token > prev.store.last_token,
            )
            .effect_requires(
                "RejectedStale never mutates committed store",
                |fx| matches!(fx, WorldEffect::RejectedStale(..)),
                |prev, _, next| next.store == prev.store,
            )
            .can_always_reach(
                "services can always converge to a consistent committed state",
                WorldState::is_converged,
            )
            .require_phases(WorldPhase::ALL)
    }

    #[test]
    fn buggy_world_finds_split_brain_stale_overwrite() {
        use ServiceId::{A, B};
        use WorldEvent::*;

        let violation = Verifier::new(WorldState::init(), all_events, world_rules::<BuggyWorld>())
            .verify(50_000)
            .expect_err("buggy store without fencing token check must fail");
        assert_eq!(violation.rule, "store fencing token is strictly monotonic");
        assert_eq!(
            violation.trace,
            vec![
                AcquireLease(A),
                Pause(A),
                AcquireLease(B),
                Write(B),
                Write(A),
            ]
        );
    }

    #[test]
    fn fenced_world_proves_safety_and_convergence() {
        let report = Verifier::new(WorldState::init(), all_events, world_rules::<FencedWorld>())
            .verify(50_000)
            .assert_ok();
        assert!(report.exhaustive);
        assert_eq!(report.phases_covered, WorldPhase::ALL.len());
    }

    #[test]
    fn readme_mermaid_matches_phase_graph() {
        let mermaid = Verifier::new(
            WorldState::init(),
            all_events,
            RuleSet::<FencedWorld>::new(),
        )
        .graph()
        .to_mermaid();
        let expected = format!("```mermaid\n{mermaid}```");
        let example_readme = include_str!("README.md").replace("\r\n", "\n");
        assert!(
            example_readme.contains(&expected),
            "examples/rust/multi_service_world/README.md Mermaid diagram drifted:\n{expected}"
        );
    }
}
