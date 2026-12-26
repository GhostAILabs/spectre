use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::{HasPhase, Machine, MachinePhase};

use super::super::super::SeededRunResult;
use super::super::super::report::{FuzzRepro, VerifyReport};
use super::super::super::rules::{RuleSet, RunDiagnostics};
use super::super::fuzz::{FuzzAcc, FuzzOptions, run_fuzz_iteration};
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
                scope: Default::default(),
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
        let mut acc = FuzzAcc::new(rules, phases);
        acc.phase_hits = seed_phase_hits;
        acc.maxima = seed_maxima;
        let mut local_states = 0usize;
        let mut local_transitions = 0usize;
        let mut local_max_branching = 0usize;
        for iter_idx in 0..config.iterations {
            let (st, tr, mb) =
                match run_fuzz_iteration(seeds, ctx, rules, events, config, iter_idx, &mut acc) {
                    Ok(stats) => stats,
                    Err((seed_idx, mut violation)) => {
                        violation.states_explored += seeds.len() + local_states;
                        violation.transitions_explored += local_transitions;
                        violation.reached_phases = acc.phases.into_iter().collect();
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
        let reached_phases: Vec<MachinePhase<M>> = acc.phases.iter().cloned().collect();
        let report = VerifyReport {
            states_explored: seeds.len() + local_states,
            transitions_explored: local_transitions,
            phases_reached: reached_phases.len(),
            exhaustive: false,
            used_state_key: false,
            reached_phases,
            dead_end_states: 0,
            max_branching: local_max_branching,
            counters: rules.build_counters_map(&acc.counters),
            maxima: rules.build_maxima_map(&acc.maxima),
            assumptions: rules.assumption_names(),
            lints: Vec::new(),
            violation: None,
            fuzz_only: true,
            scope: Default::default(),
        };
        return Ok((
            report,
            acc.phases,
            RunDiagnostics {
                phase_rule_hits: acc.phase_hits,
                dead_events: acc.dead_events,
            },
        ));
    }

    let workers = (config.iterations / 32).clamp(1, max_threads);
    let earliest_fail = AtomicUsize::new(usize::MAX);
    let best_failure: Mutex<Option<(usize, usize, RawViolation<M>)>> = Mutex::new(None);
    let earliest_ref = &earliest_fail;
    let best_ref = &best_failure;

    // Per worker: `(states, transitions, max_branching, accumulators)`.
    let worker_stats: Vec<(usize, usize, usize, FuzzAcc<M>)> = thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|worker_id| {
                scope.spawn(move || {
                    let mut acc = FuzzAcc::new(rules, FxHashSet::default());
                    let mut local_states = 0usize;
                    let mut local_transitions = 0usize;
                    let mut local_max_branching = 0usize;

                    for iter_idx in (worker_id..config.iterations).step_by(workers) {
                        if iter_idx >= earliest_ref.load(Ordering::Acquire) {
                            break;
                        }
                        match run_fuzz_iteration(
                            seeds, ctx, rules, events, config, iter_idx, &mut acc,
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

                    (local_states, local_transitions, local_max_branching, acc)
                })
            })
            .collect();

        handles
            .into_iter()
            .map(|handle| match handle.join() {
                Ok(out) => out,
                Err(payload) => std::panic::resume_unwind(payload),
            })
            .collect()
    });

    if let Some((_iter_idx, seed_idx, raw_violation)) =
        best_failure.into_inner().unwrap_or_else(|e| e.into_inner())
    {
        let mut states_explored = seeds.len();
        let mut transitions_explored = 0usize;
        for (states, transitions, _, acc) in worker_stats {
            states_explored += states;
            transitions_explored += transitions;
            phases.extend(acc.phases);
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

    for (states, transitions, branching, acc) in worker_stats {
        states_explored += states;
        transitions_explored += transitions;
        max_branching = max_branching.max(branching);
        for (total, val) in total_counters.iter_mut().zip(acc.counters) {
            *total += val;
        }
        for (total, val) in total_maxima.iter_mut().zip(acc.maxima) {
            *total = (*total).max(val);
        }
        phases.extend(acc.phases);
        diag.merge(RunDiagnostics {
            phase_rule_hits: acc.phase_hits,
            dead_events: acc.dead_events,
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
        scope: Default::default(),
    };
    Ok((report, phases, diag))
}
