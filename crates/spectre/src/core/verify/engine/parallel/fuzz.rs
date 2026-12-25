use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::{HasPhase, Machine, MachinePhase};

use super::super::super::SeededRunResult;
use super::super::super::report::{FuzzRepro, VerifyReport};
use super::super::super::rules::{RuleSet, RunDiagnostics};
use super::super::fuzz::{FuzzOptions, run_fuzz_iteration};
use super::super::fxhash::{FxHashMap, FxHashSet};
use super::{RawViolation, worker_count};

const PARALLEL_MIN_FUZZ_ITERS: usize = 64;

pub(crate) fn verify_fuzz_parallel_seeds<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: &F,
    config: FuzzOptions,
    mut phases: FxHashSet<MachinePhase<M>>,
) -> SeededRunResult<M>
where
    M: Machine,
    M::State: Send + Sync,
    M::Event: Send + Sync,
    M::Ctx: Sync,
    MachinePhase<M>: Send + Sync,
    F: Fn(&M::State) -> Vec<M::Event> + Sync,
{
    if seeds.is_empty() {
        return Ok((
            VerifyReport {
                fuzz_only: true,
                ..VerifyReport::default()
            },
            phases,
            RunDiagnostics::default(),
        ));
    }

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if let Err(mut violation) = rules.check_invariants(seed) {
            violation.seed_index = seed_idx;
            violation.reached_phases = phases.into_iter().collect();
            violation.phases_reached = violation.reached_phases.len();
            violation.fuzz_repro = Some(FuzzRepro {
                runs: config.iterations,
                max_steps: config.max_steps,
                seed: config.rng_seed,
            });
            return Err((seed_idx, violation));
        }
    }

    let mut seed_maxima = vec![0u64; rules.state_maxima.len()];
    let mut seed_phase_hits = rules.init_phase_hits();
    let track_maxima = rules.has_state_maxima();
    let track_vacuity = rules.tracks_vacuity();
    for seed in seeds {
        phases.insert(HasPhase::phase(seed));
        if track_maxima {
            rules.record_state_maxima(&mut seed_maxima, seed);
        }
        if track_vacuity {
            rules.record_state_vacuity(&mut seed_phase_hits, seed);
        }
    }

    if config.iterations == 0 {
        let reached_phases: Vec<MachinePhase<M>> = phases.iter().cloned().collect();
        return Ok((
            VerifyReport {
                states_explored: seeds.len(),
                transitions_explored: 0,
                phases_reached: reached_phases.len(),
                exhaustive: false,
                used_state_key: false,
                reached_phases,
                dead_end_states: 0,
                max_branching: 0,
                counters: rules.build_counters_map(&vec![0u64; rules.transition_counters.len()]),
                maxima: rules.build_maxima_map(&seed_maxima),
                assumptions: rules.assumption_names(),
                lints: Vec::new(),
                violation: None,
                fuzz_only: true,
            },
            phases,
            RunDiagnostics {
                phase_rule_hits: seed_phase_hits,
                dead_events: FxHashMap::default(),
            },
        ));
    }

    let max_threads = worker_count();

    if config.iterations < PARALLEL_MIN_FUZZ_ITERS || max_threads <= 1 {
        let mut trace: Vec<M::Event> = Vec::with_capacity(config.max_steps);
        let mut local_states = 0usize;
        let mut local_transitions = 0usize;
        let mut local_max_branching = 0usize;
        let mut local_dead_events: FxHashMap<String, bool> = FxHashMap::default();
        let mut local_phase_hits = seed_phase_hits;
        let mut local_counters = vec![0u64; rules.transition_counters.len()];
        let mut local_maxima = seed_maxima;
        for iter_idx in 0..config.iterations {
            let (st, tr, mb) = match run_fuzz_iteration(
                seeds,
                ctx,
                rules,
                events,
                config,
                iter_idx,
                &mut phases,
                &mut trace,
                &mut local_dead_events,
                &mut local_phase_hits,
                &mut local_counters,
                &mut local_maxima,
            ) {
                Ok(stats) => stats,
                Err((seed_idx, mut violation)) => {
                    violation.states_explored += seeds.len() + local_states;
                    violation.transitions_explored += local_transitions;
                    violation.reached_phases = phases.into_iter().collect();
                    violation.phases_reached = violation.reached_phases.len();
                    return Err((seed_idx, violation));
                }
            };
            local_states += st;
            local_transitions += tr;
            if mb > local_max_branching {
                local_max_branching = mb;
            }
        }
        let reached_phases: Vec<MachinePhase<M>> = phases.iter().cloned().collect();
        let report = VerifyReport {
            states_explored: seeds.len() + local_states,
            transitions_explored: local_transitions,
            phases_reached: reached_phases.len(),
            exhaustive: false,
            used_state_key: false,
            reached_phases,
            dead_end_states: 0,
            max_branching: local_max_branching,
            counters: rules.build_counters_map(&local_counters),
            maxima: rules.build_maxima_map(&local_maxima),
            assumptions: rules.assumption_names(),
            lints: Vec::new(),
            violation: None,
            fuzz_only: true,
        };
        return Ok((
            report,
            phases,
            RunDiagnostics {
                phase_rule_hits: local_phase_hits,
                dead_events: local_dead_events,
            },
        ));
    }

    let workers = (config.iterations / 32).clamp(1, max_threads);
    let earliest_fail = AtomicUsize::new(usize::MAX);
    let best_failure: Mutex<Option<(usize, usize, RawViolation<M>)>> = Mutex::new(None);
    let earliest_ref = &earliest_fail;
    let best_ref = &best_failure;

    struct FuzzWorkerOutput<P> {
        states: usize,
        transitions: usize,
        max_branching: usize,
        counters: Vec<u64>,
        maxima: Vec<u64>,
        phases: FxHashSet<P>,
        dead_events: FxHashMap<String, bool>,
        phase_hits: Vec<bool>,
    }

    let worker_stats: Vec<FuzzWorkerOutput<MachinePhase<M>>> = thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|worker_id| {
                scope.spawn(move || {
                    let mut local_phases: FxHashSet<MachinePhase<M>> = FxHashSet::default();
                    let mut trace: Vec<M::Event> = Vec::with_capacity(config.max_steps);
                    let mut local_states = 0usize;
                    let mut local_transitions = 0usize;
                    let mut local_max_branching = 0usize;
                    let mut local_dead_events: FxHashMap<String, bool> = FxHashMap::default();
                    let mut local_phase_hits = rules.init_phase_hits();
                    let mut local_counters = vec![0u64; rules.transition_counters.len()];
                    let mut local_maxima = vec![0u64; rules.state_maxima.len()];

                    for iter_idx in (worker_id..config.iterations).step_by(workers) {
                        if iter_idx >= earliest_ref.load(Ordering::Acquire) {
                            break;
                        }
                        match run_fuzz_iteration(
                            seeds,
                            ctx,
                            rules,
                            events,
                            config,
                            iter_idx,
                            &mut local_phases,
                            &mut trace,
                            &mut local_dead_events,
                            &mut local_phase_hits,
                            &mut local_counters,
                            &mut local_maxima,
                        ) {
                            Ok((st, tr, mb)) => {
                                local_states += st;
                                local_transitions += tr;
                                if mb > local_max_branching {
                                    local_max_branching = mb;
                                }
                            }
                            Err((seed_idx, mut violation)) => {
                                local_states += violation.states_explored;
                                local_transitions += violation.transitions_explored;
                                violation.states_explored = 0;
                                violation.transitions_explored = 0;
                                earliest_ref.fetch_min(iter_idx, Ordering::AcqRel);
                                let mut slot = best_ref.lock().unwrap_or_else(|e| e.into_inner());
                                if slot
                                    .as_ref()
                                    .is_none_or(|(best_idx, _, _)| iter_idx < *best_idx)
                                {
                                    *slot = Some((
                                        iter_idx,
                                        seed_idx,
                                        RawViolation::from_violation(*violation),
                                    ));
                                }
                                break;
                            }
                        }
                    }

                    FuzzWorkerOutput {
                        states: local_states,
                        transitions: local_transitions,
                        max_branching: local_max_branching,
                        counters: local_counters,
                        maxima: local_maxima,
                        phases: local_phases,
                        dead_events: local_dead_events,
                        phase_hits: local_phase_hits,
                    }
                })
            })
            .collect();

        handles
            .into_iter()
            .map(|handle| handle.join().expect("parallel fuzz worker panicked"))
            .collect()
    });

    if let Some((_iter_idx, seed_idx, raw_violation)) =
        best_failure.into_inner().unwrap_or_else(|e| e.into_inner())
    {
        let mut states_explored = seeds.len();
        let mut transitions_explored = 0usize;
        for out in worker_stats {
            states_explored += out.states;
            transitions_explored += out.transitions;
            phases.extend(out.phases);
        }
        let mut violation = raw_violation.into_violation();
        violation.states_explored = states_explored;
        violation.transitions_explored = transitions_explored;
        violation.reached_phases = phases.into_iter().collect();
        violation.phases_reached = violation.reached_phases.len();
        return Err((seed_idx, violation));
    }

    let mut states_explored = seeds.len();
    let mut transitions_explored = 0usize;
    let mut max_branching = 0usize;
    let mut total_counters = vec![0u64; rules.transition_counters.len()];
    let mut total_maxima = seed_maxima;
    let mut diag = RunDiagnostics {
        phase_rule_hits: seed_phase_hits,
        dead_events: FxHashMap::default(),
    };

    for out in worker_stats {
        states_explored += out.states;
        transitions_explored += out.transitions;
        if out.max_branching > max_branching {
            max_branching = out.max_branching;
        }
        for (acc, val) in total_counters.iter_mut().zip(out.counters) {
            *acc += val;
        }
        for (acc, val) in total_maxima.iter_mut().zip(out.maxima) {
            if val > *acc {
                *acc = val;
            }
        }
        phases.extend(out.phases);
        diag.merge(RunDiagnostics {
            phase_rule_hits: out.phase_hits,
            dead_events: out.dead_events,
        });
    }

    let reached_phases: Vec<MachinePhase<M>> = phases.iter().cloned().collect();
    let report = VerifyReport {
        states_explored,
        transitions_explored,
        phases_reached: reached_phases.len(),
        exhaustive: false,
        used_state_key: false,
        reached_phases,
        dead_end_states: 0,
        max_branching,
        counters: rules.build_counters_map(&total_counters),
        maxima: rules.build_maxima_map(&total_maxima),
        assumptions: rules.assumption_names(),
        lints: Vec::new(),
        violation: None,
        fuzz_only: true,
    };
    Ok((report, phases, diag))
}
