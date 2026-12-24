#![cfg(feature = "verify")]

use std::collections::{HashMap, VecDeque};

use spectre::verify::engine::verify_parallel;
use spectre::verify::{LintWarning, RuleSet, Verifier, VerifyConfig, ViolationKind};
use spectre::{HasPhase, Machine};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Phase {
    A,
    B,
    C,
    D,
}

const ALL_PHASES: [Phase; 4] = [Phase::A, Phase::B, Phase::C, Phase::D];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct RandState {
    id: u16,
    phase: Phase,
    terminal: bool,
}

impl HasPhase for RandState {
    type Phase = Phase;

    fn phase(&self) -> Self::Phase {
        self.phase
    }

    fn is_terminal(&self) -> bool {
        self.terminal
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Ev(u8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Eff(u8);

type TransitionTable = Vec<Vec<Option<(u16, Vec<Eff>)>>>;

#[derive(Clone, Debug)]
struct MachineSpec {
    phases: Vec<Phase>,
    terminals: Vec<bool>,
    events_per_state: Vec<Vec<Ev>>,
    /// `transitions[state_id][ev_id] = Option<(next_state_id, effects)>`
    transitions: TransitionTable,
    bad_invariant_state: Option<u16>,
    bad_pre: Option<(u16, u8)>,
    bad_post: Option<(u16, u8)>,
    liveness_target: Option<Vec<bool>>,
    warn_dead_ends: bool,
    max_depth: Option<usize>,
}

impl MachineSpec {
    fn state(&self, id: u16) -> RandState {
        let idx = usize::from(id);
        RandState {
            id,
            phase: self.phases[idx],
            terminal: self.terminals[idx],
        }
    }
}

struct RandMachine;

impl Machine for RandMachine {
    type State = RandState;
    type Event = Ev;
    type Effect = Eff;
    type Ctx = MachineSpec;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        ctx.transitions[usize::from(state.id)][usize::from(event.0)]
            .as_ref()
            .map(|(next_id, effects)| (ctx.state(*next_id), effects.clone()))
    }
}

#[derive(Debug, PartialEq, Eq)]
struct OracleSummary {
    states_explored: usize,
    transitions_checked: usize,
    exhaustive: bool,
    lints: Vec<LintWarning>,
    max_frontier: usize,
}

/// Independent ~40-line naive reference BFS + backward-BFS liveness oracle.
fn naive_oracle(spec: &MachineSpec) -> Result<OracleSummary, ViolationKind> {
    let init = spec.state(0);
    if spec.bad_invariant_state == Some(init.id) {
        return Err(ViolationKind::Invariant);
    }
    let (mut visited, mut queue) = (
        HashMap::from([(init.id, 0usize)]),
        VecDeque::from([(0, 0, init)]),
    );
    let mut level_counts = vec![1usize];
    let (
        mut rev_edges,
        mut states_explored,
        mut transitions_checked,
        mut dead_ends,
        mut exhaustive,
    ) = (vec![Vec::new()], 0, 0, 0, true);
    while let Some((node, depth, st)) = queue.pop_front() {
        states_explored += 1;
        let evs = &spec.events_per_state[usize::from(st.id)];
        if spec.max_depth.is_some_and(|d| depth >= d) {
            if evs.is_empty() && !st.terminal {
                dead_ends += 1;
            } else if !evs.is_empty() {
                exhaustive = false;
            }
            continue;
        }
        let mut progressed = false;
        for &ev in evs {
            if spec.bad_pre == Some((st.id, ev.0)) {
                return Err(ViolationKind::PreCondition);
            }
            let step = RandMachine::transition(&st, &ev, spec);
            if spec.bad_post == Some((st.id, ev.0)) {
                return Err(ViolationKind::PostCondition);
            }
            let Some((next, _)) = step else { continue };
            transitions_checked += 1;
            if spec.bad_invariant_state == Some(next.id) {
                return Err(ViolationKind::Invariant);
            }
            progressed |= next != st;
            let dst = match visited.get(&next.id) {
                Some(&idx) => idx,
                None => {
                    let idx = visited.len();
                    visited.insert(next.id, idx);
                    rev_edges.push(Vec::new());
                    let next_depth = depth + 1;
                    if level_counts.len() <= next_depth {
                        level_counts.resize(next_depth + 1, 0);
                    }
                    level_counts[next_depth] += 1;
                    queue.push_back((idx, next_depth, next));
                    idx
                }
            };
            if dst != node {
                rev_edges[dst].push(node);
            }
        }
        if !st.terminal && !progressed {
            dead_ends += 1;
        }
    }
    if exhaustive {
        if let Some(targets) = &spec.liveness_target {
            let mut reach = vec![false; visited.len()];
            let mut bq = VecDeque::new();
            for (&id, &idx) in &visited {
                if targets[usize::from(id)] {
                    reach[idx] = true;
                    bq.push_back(idx);
                }
            }
            while let Some(dst) = bq.pop_front() {
                for &src in &rev_edges[dst] {
                    if !reach[src] {
                        reach[src] = true;
                        bq.push_back(src);
                    }
                }
            }
            if reach.into_iter().any(|ok| !ok) {
                return Err(ViolationKind::Liveness);
            }
        }
    }
    let mut lints = Vec::new();
    if transitions_checked == 0 && !init.terminal {
        lints.push(LintWarning::new(
            "empty_exploration",
            "0 transitions explored — check that your events generator returns events for the initial state",
        ));
    }
    if spec.warn_dead_ends && dead_ends > 0 {
        lints.push(LintWarning::new(
            "warn_dead_ends",
            format!("{dead_ends} non-terminal dead-end state(s) with no progress transitions"),
        ));
    }
    if !exhaustive && spec.liveness_target.is_some() {
        lints.push(LintWarning::new(
            "live_target",
            "skipped because exploration was not exhaustive",
        ));
    }
    Ok(OracleSummary {
        states_explored,
        transitions_checked,
        exhaustive,
        lints,
        max_frontier: level_counts.into_iter().max().unwrap_or(0),
    })
}

/// Deterministic SplitMix64 PRNG for reproducible test generation.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn chance(&mut self, num: usize, den: usize) -> bool {
        self.range(den) < num
    }
}

#[derive(Clone, Copy)]
enum Scenario {
    Passing,
    FailInvariant,
    FailPre,
    FailPost,
    FailLiveness,
    DepthBounded,
}

fn generate_spec(rng: &mut Rng, scenario: Scenario) -> MachineSpec {
    let num_states = 2 + rng.range(15); // 2..=16 states
    let num_events = 1 + rng.range(4); // 1..=4 events

    let phases: Vec<Phase> = (0..num_states)
        .map(|_| ALL_PHASES[rng.range(ALL_PHASES.len())])
        .collect();

    let mut terminals: Vec<bool> = (0..num_states).map(|i| i > 0 && rng.chance(1, 5)).collect();
    if rng.chance(1, 8) {
        terminals[0] = true;
    }

    let mut events_per_state = Vec::with_capacity(num_states);
    let mut transitions = Vec::with_capacity(num_states);

    for _ in 0..num_states {
        let mut evs = Vec::new();
        for e in 0..num_events {
            if rng.chance(3, 4) {
                evs.push(Ev(e as u8));
            }
        }
        // Keep at least one event most of the time, but allow empty event lists for dead-end / empty_exploration coverage.
        if evs.is_empty() && rng.chance(4, 5) {
            evs.push(Ev(0));
        }
        events_per_state.push(evs);

        let mut row = Vec::with_capacity(num_events);
        for _ in 0..num_events {
            if rng.chance(1, 4) {
                row.push(None);
            } else {
                let next_id = rng.range(num_states) as u16;
                let eff_count = rng.range(3);
                let effects = (0..eff_count).map(|_| Eff(rng.range(4) as u8)).collect();
                row.push(Some((next_id, effects)));
            }
        }
        transitions.push(row);
    }

    let warn_dead_ends = rng.chance(1, 2);

    let mut spec = MachineSpec {
        phases,
        terminals,
        events_per_state,
        transitions,
        bad_invariant_state: None,
        bad_pre: None,
        bad_post: None,
        liveness_target: None,
        warn_dead_ends,
        max_depth: None,
    };

    match scenario {
        Scenario::Passing => {
            if rng.chance(1, 2) {
                // Guarantee liveness passes by marking every state as a target or marking a sink-free target set
                // via the oracle's reachability check: simplest guaranteed-passing target is all states or
                // state 0 when a back-edge exists; here we mark all states or a verified target subset.
                let mut targets = vec![false; num_states];
                for t in &mut targets {
                    *t = rng.chance(1, 2);
                }
                if !targets.iter().any(|&t| t) {
                    targets[0] = true;
                }
                spec.liveness_target = Some(targets);
                // If random target happens to fail liveness, that's still a valid differential case!
            }
        }
        Scenario::FailInvariant => {
            spec.bad_invariant_state = Some(rng.range(num_states) as u16);
        }
        Scenario::FailPre => {
            let s = rng.range(num_states) as u16;
            let e = rng.range(num_events) as u8;
            spec.bad_pre = Some((s, e));
        }
        Scenario::FailPost => {
            let s = rng.range(num_states) as u16;
            let e = rng.range(num_events) as u8;
            spec.bad_post = Some((s, e));
        }
        Scenario::FailLiveness => {
            // Pick at most 1 target state so liveness frequently fails (and if it passes, still valid!).
            let mut targets = vec![false; num_states];
            if rng.chance(1, 2) {
                targets[rng.range(num_states)] = true;
            }
            spec.liveness_target = Some(targets);
        }
        Scenario::DepthBounded => {
            spec.max_depth = Some(1 + rng.range(3));
            if rng.chance(1, 2) {
                spec.liveness_target = Some(vec![false; num_states]);
            }
        }
    }

    spec
}

/// Generate a wide random machine (220..=360 states) whose depth-2 BFS frontier has
/// 192 distinct states (>= `PARALLEL_MIN_FRONTIER` = 128), guaranteeing that
/// `verify_parallel` triggers its sharded parallel worker handoff.
fn generate_wide_spec(rng: &mut Rng, scenario: Scenario) -> MachineSpec {
    const DEPTH1_WIDTH: usize = 16;
    const DEPTH2_FANOUT: usize = 12; // 16 * 12 = 192 >= 128
    const DEPTH2_START: usize = 1 + DEPTH1_WIDTH; // 17
    const DEPTH2_END: usize = DEPTH2_START + DEPTH1_WIDTH * DEPTH2_FANOUT; // 209
    const NUM_EVENTS: usize = DEPTH1_WIDTH; // 16

    let num_states = 220 + rng.range(141); // 220..=360 states

    let phases: Vec<Phase> = (0..num_states)
        .map(|_| ALL_PHASES[rng.range(ALL_PHASES.len())])
        .collect();

    // Keep depths 0..=1 non-terminal so BFS always reaches the 192-state depth-2 frontier.
    let terminals: Vec<bool> = (0..num_states)
        .map(|i| i >= DEPTH2_START && rng.chance(1, 6))
        .collect();

    let mut events_per_state = Vec::with_capacity(num_states);
    let mut transitions = Vec::with_capacity(num_states);

    // Depth 0: state 0 fans out to depth-1 states 1..=16.
    events_per_state.push((0..NUM_EVENTS).map(|e| Ev(e as u8)).collect());
    transitions.push(
        (0..NUM_EVENTS)
            .map(|e| Some(((1 + e) as u16, vec![])))
            .collect(),
    );

    // Depth 1: each of states 1..=16 fans out to 12 distinct depth-2 states in 17..209.
    for d1 in 0..DEPTH1_WIDTH {
        events_per_state.push((0..DEPTH2_FANOUT).map(|e| Ev(e as u8)).collect());
        let mut row = Vec::with_capacity(NUM_EVENTS);
        for e in 0..NUM_EVENTS {
            if e < DEPTH2_FANOUT {
                let next_id = (DEPTH2_START + d1 * DEPTH2_FANOUT + e) as u16;
                row.push(Some((next_id, vec![])));
            } else {
                row.push(None);
            }
        }
        transitions.push(row);
    }

    // Depth >= 2 (states 17..num_states): random sparse transitions across the whole graph.
    for s in DEPTH2_START..num_states {
        let mut evs = Vec::new();
        for e in 0..NUM_EVENTS {
            if rng.chance(1, 4) {
                evs.push(Ev(e as u8));
            }
        }
        if evs.is_empty() && rng.chance(4, 5) {
            evs.push(Ev(0));
        }

        let mut row = Vec::with_capacity(NUM_EVENTS);
        for e in 0..NUM_EVENTS {
            if rng.chance(1, 4) {
                row.push(None);
            } else {
                let next_id = if s < DEPTH2_END && e == 0 && rng.chance(1, 2) {
                    // Bias some depth-2 edges into depth-3+ states (209..num_states).
                    (DEPTH2_END + rng.range(num_states - DEPTH2_END)) as u16
                } else {
                    rng.range(num_states) as u16
                };
                let eff_count = rng.range(2);
                let effects = (0..eff_count).map(|_| Eff(rng.range(4) as u8)).collect();
                row.push(Some((next_id, effects)));
            }
        }
        events_per_state.push(evs);
        transitions.push(row);
    }

    let warn_dead_ends = rng.chance(1, 2);

    let mut spec = MachineSpec {
        phases,
        terminals,
        events_per_state,
        transitions,
        bad_invariant_state: None,
        bad_pre: None,
        bad_post: None,
        liveness_target: None,
        warn_dead_ends,
        max_depth: None,
    };

    match scenario {
        Scenario::Passing => {
            if rng.chance(1, 2) {
                let mut targets = vec![false; num_states];
                for t in &mut targets {
                    *t = rng.chance(1, 2);
                }
                if !targets.iter().any(|&t| t) {
                    targets[0] = true;
                }
                spec.liveness_target = Some(targets);
            }
        }
        Scenario::FailInvariant => {
            // Place invariant failure at depth >= 3 so it fires AFTER the depth-2 parallel handoff.
            let bad = (DEPTH2_END + rng.range(num_states - DEPTH2_END)) as u16;
            let src = DEPTH2_START + rng.range(DEPTH2_END - DEPTH2_START);
            if spec.events_per_state[src].is_empty() {
                spec.events_per_state[src].push(Ev(0));
            }
            let ev_id = usize::from(spec.events_per_state[src][0].0);
            spec.transitions[src][ev_id] = Some((bad, vec![]));
            spec.bad_invariant_state = Some(bad);
        }
        Scenario::FailPre => {
            // Place pre-condition failure on a depth-2 state so it fires inside parallel workers.
            let src = DEPTH2_START + rng.range(DEPTH2_END - DEPTH2_START);
            if spec.events_per_state[src].is_empty() {
                spec.events_per_state[src].push(Ev(0));
            }
            let ev_id = spec.events_per_state[src][0].0;
            spec.bad_pre = Some((src as u16, ev_id));
        }
        Scenario::FailPost => {
            // Place post-condition failure on a depth-2 state so it fires inside parallel workers.
            let src = DEPTH2_START + rng.range(DEPTH2_END - DEPTH2_START);
            if spec.events_per_state[src].is_empty() {
                spec.events_per_state[src].push(Ev(0));
            }
            let ev_id = spec.events_per_state[src][0].0;
            spec.bad_post = Some((src as u16, ev_id));
        }
        Scenario::FailLiveness => {
            let mut targets = vec![false; num_states];
            if rng.chance(1, 2) {
                targets[rng.range(num_states)] = true;
            }
            spec.liveness_target = Some(targets);
        }
        Scenario::DepthBounded => {
            // Depth 3 ensures depth-2 frontier (192 >= 128) hands off to parallel workers before bounding.
            spec.max_depth = Some(3);
            if rng.chance(1, 2) {
                spec.liveness_target = Some(vec![false; num_states]);
            }
        }
    }

    spec
}

fn build_rules(spec: &MachineSpec) -> RuleSet<RandMachine> {
    let bad_inv = spec.bad_invariant_state;
    let bad_pre = spec.bad_pre;
    let bad_post = spec.bad_post;

    let mut rules = RuleSet::<RandMachine>::new()
        .invariant("inv_check", move |s| {
            if bad_inv == Some(s.id) {
                Err(format!("bad invariant on state {}", s.id))
            } else {
                Ok(())
            }
        })
        .pre("pre_check", move |s, e| {
            if bad_pre == Some((s.id, e.0)) {
                Err(format!("bad pre on ({}, {})", s.id, e.0))
            } else {
                Ok(())
            }
        })
        .post("post_check", move |prev, e, _next, _fx| {
            if bad_post == Some((prev.id, e.0)) {
                Err(format!("bad post on ({}, {})", prev.id, e.0))
            } else {
                Ok(())
            }
        });

    if let Some(targets) = spec.liveness_target.clone() {
        rules = rules.can_always_reach("live_target", move |s| targets[usize::from(s.id)]);
    }

    if spec.warn_dead_ends {
        rules = rules.warn_dead_ends();
    }

    rules
}

fn verify_and_compare(case_idx: usize, spec: &MachineSpec) {
    let init = spec.state(0);
    let events_table = spec.events_per_state.clone();
    let events = move |s: &RandState| events_table[usize::from(s.id)].clone();

    let mut cfg = VerifyConfig::exhaustive(1024);
    if let Some(max_depth) = spec.max_depth {
        cfg = cfg.with_max_depth(max_depth);
    }

    let oracle = naive_oracle(spec);

    let model_seq = Verifier::with_ctx(init, spec.clone(), events.clone(), build_rules(spec));
    let res_seq = model_seq.verify(cfg);

    let model_key = Verifier::with_ctx(init, spec.clone(), events.clone(), build_rules(spec));
    let res_key = model_key.state_key(|s| *s).verify(cfg);

    let rules_par = build_rules(spec);
    let res_par = verify_parallel(core::slice::from_ref(&init), spec, &rules_par, &events, cfg);

    match oracle {
        Ok(expected) => {
            let seq = res_seq.unwrap_or_else(|v| {
                panic!("case #{case_idx}: oracle passed but sequential verify failed: {v:?}")
            });
            let key = res_key.unwrap_or_else(|v| {
                panic!("case #{case_idx}: oracle passed but keyed verify failed: {v:?}")
            });
            let par = res_par.unwrap_or_else(|v| {
                panic!("case #{case_idx}: oracle passed but parallel verify failed: {v:?}")
            });

            for (engine_name, report) in [
                ("sequential", &seq),
                ("identity_keyed", &key),
                ("parallel", &par),
            ] {
                assert_eq!(
                    report.states_explored, expected.states_explored,
                    "case #{case_idx} ({engine_name}): states_explored mismatch"
                );
                assert_eq!(
                    report.transitions_checked, expected.transitions_checked,
                    "case #{case_idx} ({engine_name}): transitions_checked mismatch"
                );
                assert_eq!(
                    report.exhaustive, expected.exhaustive,
                    "case #{case_idx} ({engine_name}): exhaustive mismatch"
                );
                assert_eq!(
                    report.lints, expected.lints,
                    "case #{case_idx} ({engine_name}): lints mismatch"
                );
            }
            assert!(!seq.used_state_key, "case #{case_idx}: seq used_state_key");
            assert!(key.used_state_key, "case #{case_idx}: key used_state_key");
            assert!(!par.used_state_key, "case #{case_idx}: par used_state_key");
        }
        Err(expected_kind) => {
            let expected_rule = match expected_kind {
                ViolationKind::Invariant => "inv_check",
                ViolationKind::PreCondition => "pre_check",
                ViolationKind::PostCondition => "post_check",
                ViolationKind::Liveness => "live_target",
                other => panic!("case #{case_idx}: unexpected violation kind {other:?}"),
            };

            let seq_v = res_seq.expect_err(&format!(
                "case #{case_idx}: oracle failed ({expected_kind:?}) but sequential verify passed"
            ));
            let key_v = res_key.expect_err(&format!(
                "case #{case_idx}: oracle failed ({expected_kind:?}) but keyed verify passed"
            ));
            let par_v = res_par.expect_err(&format!(
                "case #{case_idx}: oracle failed ({expected_kind:?}) but parallel verify passed"
            ));

            let replay_model =
                Verifier::with_ctx(init, spec.clone(), events.clone(), build_rules(spec));
            for (engine_name, v) in [
                ("sequential", &seq_v),
                ("identity_keyed", &key_v),
                ("parallel", &par_v),
            ] {
                assert_eq!(
                    v.kind, expected_kind,
                    "case #{case_idx} ({engine_name}): violation kind mismatch"
                );
                assert_eq!(
                    v.rule, expected_rule,
                    "case #{case_idx} ({engine_name}): failing rule name mismatch"
                );

                match expected_kind {
                    ViolationKind::Invariant
                    | ViolationKind::PreCondition
                    | ViolationKind::PostCondition => {
                        let replayed = replay_model.replay(&v.trace).expect_err(&format!(
                            "case #{case_idx} ({engine_name}): counterexample trace {:?} did not reproduce violation on replay",
                            v.trace
                        ));
                        assert_eq!(
                            replayed.kind, expected_kind,
                            "case #{case_idx} ({engine_name}): replayed violation kind mismatch"
                        );
                        assert_eq!(
                            replayed.rule, expected_rule,
                            "case #{case_idx} ({engine_name}): replayed violation rule mismatch"
                        );
                    }
                    ViolationKind::Liveness => {
                        let final_state = replay_model
                            .replay(&v.trace)
                            .unwrap_or_else(|err| {
                                panic!(
                                    "case #{case_idx} ({engine_name}): liveness counterexample trace {:?} failed replay: {err:?}",
                                    v.trace
                                )
                            })
                            .state;
                        assert_eq!(
                            final_state, *v.state,
                            "case #{case_idx} ({engine_name}): liveness replay final state mismatch"
                        );
                        let sub_model = Verifier::with_ctx(
                            final_state,
                            spec.clone(),
                            events.clone(),
                            build_rules(spec),
                        );
                        let sub_v = sub_model.verify(cfg).expect_err(&format!(
                            "case #{case_idx} ({engine_name}): liveness counterexample state {final_state:?} unexpectedly passed verification"
                        ));
                        assert_eq!(
                            sub_v.kind,
                            ViolationKind::Liveness,
                            "case #{case_idx} ({engine_name}): liveness counterexample state reproduced wrong violation kind"
                        );
                        assert_eq!(
                            sub_v.rule, expected_rule,
                            "case #{case_idx} ({engine_name}): liveness counterexample state reproduced wrong rule"
                        );
                    }
                    other => panic!("case #{case_idx}: unexpected violation kind {other:?}"),
                }
            }
        }
    }
}

#[test]
fn differential_100_random_machines_agree_across_all_engines() {
    let mut rng = Rng(0x5EEC_7E00_D1FF_0001);
    let small_scenarios = [
        (Scenario::Passing, 30),
        (Scenario::FailInvariant, 12),
        (Scenario::FailPre, 12),
        (Scenario::FailPost, 12),
        (Scenario::FailLiveness, 12),
        (Scenario::DepthBounded, 10),
    ];
    let wide_scenarios = [
        (Scenario::Passing, 2),
        (Scenario::FailInvariant, 2),
        (Scenario::FailPre, 2),
        (Scenario::FailPost, 2),
        (Scenario::FailLiveness, 2),
        (Scenario::DepthBounded, 2),
    ];

    let mut case_idx = 0usize;
    let mut pass_count = 0usize;
    let mut inv_count = 0usize;
    let mut pre_count = 0usize;
    let mut post_count = 0usize;
    let mut live_count = 0usize;
    let mut non_exhaustive_count = 0usize;
    let mut lint_count = 0usize;
    let mut wide_parallel_handoff_count = 0usize;

    for (scenario, count) in small_scenarios {
        for _ in 0..count {
            let spec = generate_spec(&mut rng, scenario);
            match naive_oracle(&spec) {
                Ok(summary) => {
                    pass_count += 1;
                    if !summary.exhaustive {
                        non_exhaustive_count += 1;
                    }
                    if !summary.lints.is_empty() {
                        lint_count += 1;
                    }
                }
                Err(ViolationKind::Invariant) => inv_count += 1,
                Err(ViolationKind::PreCondition) => pre_count += 1,
                Err(ViolationKind::PostCondition) => post_count += 1,
                Err(ViolationKind::Liveness) => live_count += 1,
                Err(other) => panic!("unexpected violation kind: {other:?}"),
            }
            verify_and_compare(case_idx, &spec);
            case_idx += 1;
        }
    }

    for (scenario, count) in wide_scenarios {
        for _ in 0..count {
            let spec = generate_wide_spec(&mut rng, scenario);
            match naive_oracle(&spec) {
                Ok(summary) => {
                    pass_count += 1;
                    assert!(
                        summary.max_frontier >= 128,
                        "wide case #{case_idx} did not reach parallel frontier threshold (max_frontier={})",
                        summary.max_frontier
                    );
                    wide_parallel_handoff_count += 1;
                    if !summary.exhaustive {
                        non_exhaustive_count += 1;
                    }
                    if !summary.lints.is_empty() {
                        lint_count += 1;
                    }
                }
                Err(ViolationKind::Invariant) => inv_count += 1,
                Err(ViolationKind::PreCondition) => pre_count += 1,
                Err(ViolationKind::PostCondition) => post_count += 1,
                Err(ViolationKind::Liveness) => live_count += 1,
                Err(other) => panic!("unexpected violation kind: {other:?}"),
            }
            verify_and_compare(case_idx, &spec);
            case_idx += 1;
        }
    }

    assert_eq!(
        case_idx, 100,
        "expected 100 differential cases (88 small + 12 wide)"
    );
    assert!(
        wide_parallel_handoff_count >= 2,
        "expected wide passing cases that cross PARALLEL_MIN_FRONTIER (128)"
    );
    assert!(pass_count > 0, "expected passing cases");
    assert!(inv_count > 0, "expected Invariant failure cases");
    assert!(pre_count > 0, "expected PreCondition failure cases");
    assert!(post_count > 0, "expected PostCondition failure cases");
    assert!(live_count > 0, "expected Liveness failure cases");
    assert!(non_exhaustive_count > 0, "expected non-exhaustive cases");
    assert!(lint_count > 0, "expected cases with lints");
}
