#![cfg(feature = "verify")]

//! Independent naive BFS oracle differential test suite (Rust).
//!
//! Implements a deliberately naive, standalone breadth-first search using only
//! `std::collections::{HashMap, HashSet, VecDeque}` and sharing ZERO code with
//! `crates/spectre/src/core/verify/engine`.
//!
//! Generates 100 deterministic seeded small random finite state machines
//! covering invariants, pre-conditions, post-conditions, phase-scoped rules,
//! reachability targets, terminal states, cycles, deadlocks, self-loops, and
//! `max_depth` / `max_states` bounds, then asserts exact agreement across:
//!   1. the independent naive BFS oracle,
//!   2. `Proof::verify(...)` (single-threaded engine), and
//!   3. `Proof::verify_parallel(...)` (multi-threaded engine).
//!
//! Mirrors `bindings/typescript/tests/oracle.test.ts` and
//! `bindings/python/tests/test_oracle.py` (which share the exact same
//! deterministic PRNG and machine generator).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use spectre::verify::{Proof, RuleSet, VerifyConfig, ViolationKind};
use spectre::{HasPhase, Machine};

// ---------------------------------------------------------------------------
// 1. Deliberately Naive Reference BFS Oracle (~95 lines, zero engine code)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OracleResult {
    ok: bool,
    unique_states: usize,
    exhaustive: bool,
    violation_kind: Option<ViolationKind>,
}

fn naive_bfs_oracle(spec: &MachineSpec) -> OracleResult {
    if !spec.check_invariants(spec.init) {
        return OracleResult {
            ok: false,
            unique_states: 0,
            exhaustive: false,
            violation_kind: Some(ViolationKind::Invariant),
        };
    }
    if spec.max_states == 0 {
        return OracleResult {
            ok: true,
            unique_states: 0,
            exhaustive: false,
            violation_kind: None,
        };
    }

    let mut visited: HashSet<usize> = HashSet::new();
    let mut rev_edges: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
    visited.insert(spec.init);
    rev_edges.entry(spec.init).or_default();
    queue.push_back((spec.init, 0));

    let mut exhaustive = true;
    let mut unique_states = 0usize;

    while let Some((state, depth)) = queue.pop_front() {
        unique_states += 1;
        let events = &spec.offered_events[state];

        if spec.max_depth.is_some_and(|limit| depth >= limit) {
            if !events.is_empty() {
                exhaustive = false;
            }
            continue;
        }

        for &ev in events {
            if !spec.check_pre(state, ev) {
                return OracleResult {
                    ok: false,
                    unique_states,
                    exhaustive: false,
                    violation_kind: Some(ViolationKind::PreCondition),
                };
            }
            let step = spec.transitions[state][ev];
            let next_ref = step.unwrap_or(state);
            if !spec.check_post(state, ev, next_ref) {
                return OracleResult {
                    ok: false,
                    unique_states,
                    exhaustive: false,
                    violation_kind: Some(ViolationKind::PostCondition),
                };
            }
            let Some(next) = step else {
                continue;
            };
            if !spec.check_invariants(next) {
                return OracleResult {
                    ok: false,
                    unique_states,
                    exhaustive: false,
                    violation_kind: Some(ViolationKind::Invariant),
                };
            }
            if visited.contains(&next) {
                rev_edges.entry(next).or_default().push(state);
            } else if visited.len() < spec.max_states {
                visited.insert(next);
                rev_edges.entry(next).or_default().push(state);
                queue.push_back((next, depth + 1));
            } else {
                exhaustive = false;
            }
        }
    }

    if exhaustive {
        for target_mask in spec.reachability_masks() {
            let mut can_reach: HashSet<usize> = HashSet::new();
            let mut rq: VecDeque<usize> = VecDeque::new();
            for &s in &visited {
                if target_mask[s] {
                    can_reach.insert(s);
                    rq.push_back(s);
                }
            }
            while let Some(dst) = rq.pop_front() {
                if let Some(preds) = rev_edges.get(&dst) {
                    for &src in preds {
                        if can_reach.insert(src) {
                            rq.push_back(src);
                        }
                    }
                }
            }
            if can_reach.len() < visited.len() {
                return OracleResult {
                    ok: false,
                    unique_states,
                    exhaustive: true,
                    violation_kind: Some(ViolationKind::Reachability),
                };
            }
        }
    }

    OracleResult {
        ok: true,
        unique_states,
        exhaustive,
        violation_kind: None,
    }
}

// ---------------------------------------------------------------------------
// 2. Deterministic Seeded Random Small Machine Generator (shared with TS & Py)
// ---------------------------------------------------------------------------

struct Rng(u32);

impl Rng {
    fn new(seed: u32) -> Self {
        let s = seed.wrapping_add(1).wrapping_mul(0x9E37_79B1);
        Self(if s == 0 { 0x6D2B_79F5 } else { s })
    }

    fn next_u32(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        x
    }

    fn range(&mut self, lo: usize, hi_inclusive: usize) -> usize {
        lo + (self.next_u32() as usize) % (hi_inclusive - lo + 1)
    }

    fn chance(&mut self, num: u32, den: u32) -> bool {
        (self.next_u32() % den) < num
    }
}

#[derive(Debug, Clone)]
struct MachineSpec {
    category: u32,
    init: usize,
    phases: Vec<usize>,
    terminals: Vec<bool>,
    offered_events: Vec<Vec<usize>>,
    transitions: Vec<Vec<Option<usize>>>,
    inv_forbidden: Option<usize>,
    phase_inv: Option<(usize, usize)>,
    pre_forbidden: Option<(usize, usize)>,
    post_forbidden: Option<(usize, usize, usize)>,
    phase_on_enter_forbidden: Option<(usize, usize)>,
    reach_target: Option<Vec<bool>>,
    reach_terminal: bool,
    max_states: usize,
    max_depth: Option<usize>,
}

impl MachineSpec {
    fn check_invariants(&self, state: usize) -> bool {
        if self.inv_forbidden == Some(state) {
            return false;
        }
        if let Some((phase, bad)) = self.phase_inv {
            if self.phases[state] == phase && state == bad {
                return false;
            }
        }
        true
    }

    fn check_pre(&self, state: usize, ev: usize) -> bool {
        self.pre_forbidden != Some((state, ev))
    }

    fn check_post(&self, prev: usize, ev: usize, next: usize) -> bool {
        if self.post_forbidden == Some((prev, ev, next)) {
            return false;
        }
        if let Some((target_phase, bad_ev)) = self.phase_on_enter_forbidden {
            if self.phases[prev] != target_phase
                && self.phases[next] == target_phase
                && ev == bad_ev
            {
                return false;
            }
        }
        true
    }

    fn reachability_masks(&self) -> Vec<Vec<bool>> {
        let mut masks = Vec::new();
        if let Some(ref mask) = self.reach_target {
            masks.push(mask.clone());
        }
        if self.reach_terminal {
            masks.push(self.terminals.clone());
        }
        masks
    }
}

fn generate_machine(seed: u32) -> MachineSpec {
    let mut rng = Rng::new(seed);
    let category = seed % 10;
    let num_states = rng.range(4, 24);
    let num_events = rng.range(2, 5);
    let num_phases = rng.range(2, 4);
    let init = 0usize;

    let mut phases = Vec::with_capacity(num_states);
    for _ in 0..num_states {
        phases.push(rng.range(0, num_phases - 1));
    }

    let mut terminals = vec![false; num_states];
    if category == 1 || category == 8 {
        terminals[num_states - 1] = true;
    } else {
        for terminal in terminals.iter_mut().skip(1) {
            *terminal = rng.chance(1, 6);
        }
    }

    let reachable_pool = if category == 1 {
        num_states
    } else {
        rng.range(3.min(num_states), num_states)
    };

    let trap_state = if category == 8 {
        let candidate = reachable_pool - 1;
        if candidate == num_states - 1 {
            reachable_pool - 2
        } else {
            candidate
        }
    } else {
        usize::MAX
    };
    if trap_state < num_states {
        terminals[trap_state] = false;
    }

    let mut transitions = vec![vec![None; num_events]; num_states];

    // Spanning tree from init = 0 over 0..reachable_pool so most states are reachable.
    for s in 1..reachable_pool {
        if category == 8 && s == num_states - 1 {
            continue;
        }
        let mut parent = rng.range(0, s - 1);
        if parent == trap_state || terminals[parent] {
            parent = 0;
        }
        let start_ev = rng.range(0, num_events - 1);
        let ev = (0..num_events)
            .map(|offset| (start_ev + offset) % num_events)
            .find(|&e| transitions[parent][e].is_none())
            .unwrap_or(start_ev);
        transitions[parent][ev] = Some(s);
    }

    // Category 1: guarantee every state can reach the terminal state `num_states - 1`.
    if category == 1 {
        for (s, row) in transitions.iter_mut().enumerate().take(num_states - 1) {
            row[0] = Some(s + 1);
        }
    }

    // Random extra edges (cycles, self-loops, diamonds).
    for s in 0..num_states {
        if terminals[s] {
            transitions[s].fill(None);
            continue;
        }
        if s == trap_state {
            transitions[s].fill(None);
            if rng.chance(1, 2) {
                transitions[s][0] = Some(trap_state);
            }
            continue;
        }
        for slot in &mut transitions[s] {
            if slot.is_none() && rng.chance(1, 2) {
                let mut dst = rng.range(0, reachable_pool - 1);
                if category == 8 && terminals[dst] {
                    dst = trap_state;
                }
                *slot = Some(dst);
            }
        }
    }

    let mut offered_events = vec![Vec::new(); num_states];
    for s in 0..num_states {
        if terminals[s] {
            continue;
        }
        if s == trap_state {
            if transitions[s][0].is_some() {
                offered_events[s].push(0);
            }
            continue;
        }
        for (e, slot) in transitions[s].iter().enumerate() {
            if slot.is_some() || rng.chance(1, 3) {
                offered_events[s].push(e);
            }
        }
    }

    let mut inv_forbidden = None;
    let mut phase_inv = None;
    let mut pre_forbidden = None;
    let mut post_forbidden = None;
    let mut phase_on_enter_forbidden = None;
    let mut reach_target = None;
    let mut reach_terminal = false;
    let mut max_states = 1000usize;
    let mut max_depth = None;

    match category {
        0 => {
            // Passing exhaustive with all rule types active (out-of-range forbidden markers).
            inv_forbidden = Some(num_states);
            phase_inv = Some((phases[0], num_states));
            pre_forbidden = Some((num_states, 0));
            post_forbidden = Some((num_states, 0, 0));
            phase_on_enter_forbidden = Some((phases[0], num_events));
        }
        1 => {
            reach_target = Some(terminals.clone());
            reach_terminal = true;
        }
        2 => {
            inv_forbidden = Some(rng.range(0, reachable_pool - 1));
        }
        3 => {
            let bad = rng.range(0, reachable_pool - 1);
            phase_inv = Some((phases[bad], bad));
        }
        4 => {
            let mut s = rng.range(0, reachable_pool - 1);
            if offered_events[s].is_empty() {
                s = 0;
                if offered_events[0].is_empty() {
                    offered_events[0].push(0);
                }
            }
            let ev_idx = rng.range(0, offered_events[s].len() - 1);
            let ev = offered_events[s][ev_idx];
            pre_forbidden = Some((s, ev));
        }
        5 => {
            let mut s = rng.range(0, reachable_pool - 1);
            if offered_events[s].is_empty() {
                s = 0;
                if offered_events[0].is_empty() {
                    offered_events[0].push(0);
                }
            }
            let ev_idx = rng.range(0, offered_events[s].len() - 1);
            let ev = offered_events[s][ev_idx];
            let next = transitions[s][ev].unwrap_or(s);
            post_forbidden = Some((s, ev, next));
        }
        6 => {
            let mut found = None;
            'outer: for s in 0..reachable_pool {
                for &ev in &offered_events[s] {
                    if let Some(next) = transitions[s][ev] {
                        if phases[s] != phases[next] {
                            found = Some((phases[next], ev));
                            break 'outer;
                        }
                    }
                }
            }
            if let Some((target_phase, ev)) = found {
                phase_on_enter_forbidden = Some((target_phase, ev));
            } else {
                phases[0] = 0;
                phases[1] = 1;
                terminals[0] = false;
                transitions[0][0] = Some(1);
                if !offered_events[0].contains(&0) {
                    offered_events[0].push(0);
                }
                phase_on_enter_forbidden = Some((1, 0));
            }
        }
        7 => {
            // Reachability target only true for unreachable states (or no state).
            let mut mask = vec![false; num_states];
            for flag in mask.iter_mut().skip(reachable_pool) {
                *flag = true;
            }
            reach_target = Some(mask);
        }
        8 => {
            reach_terminal = true;
        }
        9 => {
            reach_terminal = true;
            if (seed / 10) % 2 == 0 {
                max_depth = Some(rng.range(1, 3));
                if rng.chance(1, 2) {
                    inv_forbidden = Some(reachable_pool - 1);
                }
            } else {
                max_states = rng.range(1, (reachable_pool - 1).max(1));
            }
        }
        _ => unreachable!(),
    }

    MachineSpec {
        category,
        init,
        phases,
        terminals,
        offered_events,
        transitions,
        inv_forbidden,
        phase_inv,
        pre_forbidden,
        post_forbidden,
        phase_on_enter_forbidden,
        reach_target,
        reach_terminal,
        max_states,
        max_depth,
    }
}

// ---------------------------------------------------------------------------
// 3. Spectre Machine Adapter + Differential Assertions
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct SmallState {
    id: usize,
    phase: usize,
    terminal: bool,
}

impl HasPhase for SmallState {
    type Phase = usize;

    fn phase(&self) -> usize {
        self.phase
    }

    fn is_terminal(&self) -> bool {
        self.terminal
    }
}

struct GeneratedMachine;

impl Machine for GeneratedMachine {
    type State = SmallState;
    type Event = usize;
    type Effect = ();
    type Ctx = Arc<MachineSpec>;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        let next_id = ctx.transitions[state.id][*event]?;
        Some((
            SmallState {
                id: next_id,
                phase: ctx.phases[next_id],
                terminal: ctx.terminals[next_id],
            },
            Vec::new(),
        ))
    }
}

fn build_proof(
    spec: Arc<MachineSpec>,
) -> Proof<GeneratedMachine, impl Fn(&SmallState) -> Vec<usize> + Sync> {
    let init = SmallState {
        id: spec.init,
        phase: spec.phases[spec.init],
        terminal: spec.terminals[spec.init],
    };

    let mut rules = RuleSet::<GeneratedMachine>::new();
    if let Some(bad) = spec.inv_forbidden {
        rules = rules.invariant("inv_not_forbidden", move |s| s.id != bad);
    }
    if let Some((phase, bad)) = spec.phase_inv {
        rules = rules.in_phase(phase, "phase_inv_not_bad", move |s| s.id != bad);
    }
    if let Some((bs, be)) = spec.pre_forbidden {
        rules = rules.pre("pre_not_forbidden", move |s, &e| !(s.id == bs && e == be));
    }
    if let Some((bp, be, bn)) = spec.post_forbidden {
        rules = rules.post("post_not_forbidden", move |prev, &ev, next, _fx| {
            !(prev.id == bp && ev == be && next.id == bn)
        });
    }
    if let Some((target_phase, bad_ev)) = spec.phase_on_enter_forbidden {
        rules = rules.on_enter(
            target_phase,
            "on_enter_no_bad_event",
            move |_prev, &ev, _next, _fx| ev != bad_ev,
        );
    }
    if let Some(ref mask) = spec.reach_target {
        let mask = mask.clone();
        rules = rules.can_always_reach("reach_target", move |s| mask[s.id]);
    }
    if spec.reach_terminal {
        rules = rules.can_always_reach_terminal();
    }

    let events_spec = Arc::clone(&spec);
    let events = move |s: &SmallState| events_spec.offered_events[s.id].clone();
    Proof::with_ctx(init, spec, events, rules)
}

#[test]
fn differential_naive_bfs_oracle_vs_sequential_and_parallel() {
    const NUM_CASES: u32 = 100;

    let mut pass_exhaustive = 0usize;
    let mut pass_bounded = 0usize;
    let mut fail_invariant = 0usize;
    let mut fail_pre = 0usize;
    let mut fail_post = 0usize;
    let mut fail_reachability = 0usize;

    for seed in 0..NUM_CASES {
        let spec = Arc::new(generate_machine(seed));
        let expected = naive_bfs_oracle(&spec);

        let mut cfg = VerifyConfig::exhaustive(spec.max_states);
        if let Some(depth) = spec.max_depth {
            cfg = cfg.with_max_depth(depth);
        }

        let proof = build_proof(Arc::clone(&spec));
        let seq = proof.verify(cfg);
        let par = proof.verify_parallel(cfg);

        // 1. Exact agreement on ok & violation_kind across oracle, sequential, and parallel.
        assert_eq!(
            seq.is_ok(),
            expected.ok,
            "seed {seed} (cat {}): sequential ok mismatch (oracle={expected:?}, seq={seq:?})",
            spec.category
        );
        assert_eq!(
            par.is_ok(),
            expected.ok,
            "seed {seed} (cat {}): parallel ok mismatch (oracle={expected:?}, par={par:?})",
            spec.category
        );

        let seq_kind = seq.as_ref().err().map(|v| v.kind);
        let par_kind = par.as_ref().err().map(|v| v.kind);
        assert_eq!(
            seq_kind, expected.violation_kind,
            "seed {seed} (cat {}): sequential ViolationKind mismatch",
            spec.category
        );
        assert_eq!(
            par_kind, expected.violation_kind,
            "seed {seed} (cat {}): parallel ViolationKind mismatch",
            spec.category
        );

        // 2. Exact agreement on exhaustive & unique_states on passing runs.
        if let (Ok(seq_rep), Ok(par_rep)) = (&seq, &par) {
            assert_eq!(
                seq_rep.exhaustive, expected.exhaustive,
                "seed {seed} (cat {}): sequential exhaustive mismatch",
                spec.category
            );
            assert_eq!(
                par_rep.exhaustive, expected.exhaustive,
                "seed {seed} (cat {}): parallel exhaustive mismatch",
                spec.category
            );
            assert_eq!(
                seq_rep.states_explored, expected.unique_states,
                "seed {seed} (cat {}): sequential unique_states mismatch",
                spec.category
            );
            if expected.exhaustive || spec.max_depth.is_some() {
                assert_eq!(
                    par_rep.states_explored, expected.unique_states,
                    "seed {seed} (cat {}): parallel unique_states mismatch",
                    spec.category
                );
            } else {
                // Bounded max_states parallel BFS must still stay within cap and be non-empty.
                assert!(
                    par_rep.states_explored >= 1 && par_rep.states_explored <= spec.max_states,
                    "seed {seed} (cat {}): parallel bounded states_explored out of range: {}",
                    spec.category,
                    par_rep.states_explored
                );
            }

            if expected.exhaustive {
                pass_exhaustive += 1;
            } else {
                pass_bounded += 1;
            }
        } else {
            match expected.violation_kind {
                Some(ViolationKind::Invariant) => fail_invariant += 1,
                Some(ViolationKind::PreCondition) => fail_pre += 1,
                Some(ViolationKind::PostCondition) => fail_post += 1,
                Some(ViolationKind::Reachability) => fail_reachability += 1,
                other => panic!("unexpected violation kind: {other:?}"),
            }
        }
    }

    // Coverage sanity checks: ensure the generator genuinely exercised every category.
    assert!(
        pass_exhaustive >= 15,
        "expected >= 15 passing exhaustive cases, got {pass_exhaustive}"
    );
    assert!(
        pass_bounded >= 5,
        "expected >= 5 non-exhaustive bounded cases, got {pass_bounded}"
    );
    assert!(
        fail_invariant >= 15,
        "expected >= 15 invariant failures, got {fail_invariant}"
    );
    assert!(
        fail_pre >= 8,
        "expected >= 8 pre-condition failures, got {fail_pre}"
    );
    assert!(
        fail_post >= 15,
        "expected >= 15 post-condition failures, got {fail_post}"
    );
    assert!(
        fail_reachability >= 15,
        "expected >= 15 reachability failures, got {fail_reachability}"
    );
}
