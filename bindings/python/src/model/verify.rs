use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyList;
use spectre::verify::engine::{
    shrink_trace_with_events, verify as spectre_verify_from_seeds,
    verify_with_key as spectre_verify_from_seeds_with_key,
};
use spectre::verify::{
    LintWarning as SpectreLintWarning, VerifyConfig, VerifyReport as SpectreVerifyReport,
};

use crate::convert::{
    ACTIVE_CTX, ContextGuard, InternedVal, PyVerifyContext, ensure_callable, make_events_callback,
    make_state_key_callback,
};
use crate::report::{
    PyVerifyReport, build_py_trace_steps, finalize_verify_result, parse_fuzz_option,
};
use crate::rules::{
    EffectRequiresRule, NamedRule, PhaseRule, PostRule, TransitionRule, build_ruleset,
    clone_named_rules, clone_post_rules, intern_phase_rules, intern_transition_rules,
};

use super::bfs::run_batched_bfs_py;

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_impl(
    py: Python<'_>,
    init: Option<Bound<'_, PyAny>>,
    seeds: Option<Bound<'_, PyAny>>,
    transition: Bound<'_, PyAny>,
    events: Bound<'_, PyAny>,
    phase: Bound<'_, PyAny>,
    is_terminal: Option<Bound<'_, PyAny>>,
    assume_rules: Vec<NamedRule>,
    inv_rules: Vec<NamedRule>,
    pre_rules: Vec<NamedRule>,
    post_rules: Vec<PostRule>,
    in_phase_rules: Vec<PhaseRule>,
    on_enter_rules: Vec<PhaseRule>,
    on_exit_rules: Vec<PhaseRule>,
    on_transition_rules: Vec<TransitionRule>,
    forbid_transition_rules: Vec<(Py<PyAny>, Py<PyAny>)>,
    no_effects_in_rules: Vec<Py<PyAny>>,
    forbid_effect_in_rules: Vec<PhaseRule>,
    effect_requires_rules: Vec<EffectRequiresRule>,
    terminal_immutable: bool,
    can_always_reach_terminal: bool,
    can_always_reach_rules: Vec<NamedRule>,
    count_transitions_rules: Vec<NamedRule>,
    track_max_rules: Vec<NamedRule>,
    max_states: usize,
    max_depth: Option<usize>,
    fuzz: Option<Bound<'_, PyAny>>,
    require_phases: Option<Py<PyList>>,
    warn_dead_ends: bool,
    warn_vacuous_rules: bool,
    warn_high_branching: Option<usize>,
    warn_dead_events: bool,
    expected_dead_events: Option<Vec<Py<PyAny>>>,
    lint_rules: Vec<NamedRule>,
    state_key: Option<Py<PyAny>>,
    fuzz_network: Option<spectre::Network>,
) -> PyResult<Py<PyVerifyReport>> {
    ensure_callable(&events, "events")?;
    let fuzz_opts = parse_fuzz_option(fuzz)?;
    if let Some(f) = fuzz_opts {
        if f.iterations == 0 {
            return Err(PyValueError::new_err("fuzz iterations must be >= 1"));
        }
        if f.max_steps == 0 {
            return Err(PyValueError::new_err("fuzz max_steps must be >= 1"));
        }
    }

    let mut ctx = PyVerifyContext::new(py, transition.clone(), phase.clone(), is_terminal)?;
    ctx.fuzz_network = fuzz_network;

    let mut seed_states = Vec::new();
    if let Some(init_obj) = init
        && !init_obj.is_none()
    {
        seed_states.push(ctx.intern_py(py, &init_obj)?);
    }
    if let Some(seeds_obj) = seeds
        && !seeds_obj.is_none()
    {
        for item in seeds_obj.try_iter()? {
            seed_states.push(ctx.intern_py(py, &item?)?);
        }
    }
    if seed_states.is_empty() {
        return Err(PyValueError::new_err(
            "verify() requires `init`, non-empty `seeds`, or both",
        ));
    }

    let in_phase_interned = intern_phase_rules(py, &mut ctx, in_phase_rules)?;
    let on_enter_interned = intern_phase_rules(py, &mut ctx, on_enter_rules)?;
    let on_exit_interned = intern_phase_rules(py, &mut ctx, on_exit_rules)?;
    let on_transition_interned = intern_transition_rules(py, &mut ctx, on_transition_rules)?;
    let forbid_transition_interned: Vec<(InternedVal, InternedVal)> = forbid_transition_rules
        .into_iter()
        .map(|(from_p, to_p)| {
            Ok((
                ctx.intern_py(py, from_p.bind(py))?,
                ctx.intern_py(py, to_p.bind(py))?,
            ))
        })
        .collect::<PyResult<_>>()?;
    let no_effects_in_interned: Vec<InternedVal> = no_effects_in_rules
        .into_iter()
        .map(|p| ctx.intern_py(py, p.bind(py)))
        .collect::<PyResult<_>>()?;
    let forbid_effect_in_interned = intern_phase_rules(py, &mut ctx, forbid_effect_in_rules)?;
    let use_rust_bfs = can_always_reach_terminal
        || terminal_immutable
        || !can_always_reach_rules.is_empty()
        || !count_transitions_rules.is_empty()
        || !track_max_rules.is_empty()
        || !in_phase_interned.is_empty()
        || !on_enter_interned.is_empty()
        || !on_exit_interned.is_empty()
        || !on_transition_interned.is_empty()
        || !forbid_transition_interned.is_empty()
        || !no_effects_in_interned.is_empty()
        || !forbid_effect_in_interned.is_empty()
        || !effect_requires_rules.is_empty()
        || warn_vacuous_rules
        || warn_high_branching.is_some()
        || warn_dead_events
        || state_key.is_some();

    let assumption_names: Vec<String> = assume_rules.iter().map(|r| r.name.clone()).collect();

    // Pure fuzz mode (max_states == 0 with fuzz enabled) skips BFS entirely.
    if let Some(f) = fuzz_opts
        && max_states == 0
    {
        let guard = ContextGuard::install(ctx)?;
        let rules = build_ruleset(
            assume_rules,
            inv_rules,
            pre_rules,
            post_rules,
            in_phase_interned,
            on_enter_interned,
            on_exit_interned,
            on_transition_interned,
            forbid_transition_interned,
            no_effects_in_interned,
            forbid_effect_in_interned,
            effect_requires_rules,
            terminal_immutable,
            can_always_reach_terminal,
            can_always_reach_rules,
            count_transitions_rules,
            track_max_rules,
            warn_vacuous_rules,
            warn_high_branching,
            warn_dead_events,
        );
        let events_cb = make_events_callback(events.unbind());
        let result = spectre_verify_from_seeds(
            &seed_states,
            &(),
            &rules,
            &events_cb,
            VerifyConfig::fuzz(f.iterations, f.max_steps, f.rng_seed),
        );
        let ctx = guard
            .take_ctx()
            .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
        return finalize_verify_result(
            py,
            ctx,
            result,
            None,
            assumption_names,
            require_phases,
            warn_dead_ends,
            expected_dead_events,
            lint_rules,
        );
    }

    // Delegate phase-scoped rules, liveness, and stat trackers directly into Rust's `RuleSet` + `verify_from_seeds`.
    if use_rust_bfs {
        if max_states == 0 {
            let mut report = SpectreVerifyReport::default();
            report.assumptions = assumption_names.clone();
            if can_always_reach_terminal {
                report.lints.push(SpectreLintWarning::new(
                    "can_always_reach_terminal",
                    "skipped because exploration was not exhaustive",
                ));
            }
            for rule in &can_always_reach_rules {
                report.lints.push(SpectreLintWarning::new(
                    rule.name.clone(),
                    "skipped because exploration was not exhaustive",
                ));
            }
            return finalize_verify_result(
                py,
                ctx,
                Ok(report),
                None,
                assumption_names,
                require_phases,
                warn_dead_ends,
                expected_dead_events,
                lint_rules,
            );
        }

        let guard = ContextGuard::install(ctx)?;
        let rules = build_ruleset(
            assume_rules,
            inv_rules,
            pre_rules,
            post_rules,
            in_phase_interned,
            on_enter_interned,
            on_exit_interned,
            on_transition_interned,
            forbid_transition_interned,
            no_effects_in_interned,
            forbid_effect_in_interned,
            effect_requires_rules,
            terminal_immutable,
            can_always_reach_terminal,
            can_always_reach_rules,
            count_transitions_rules,
            track_max_rules,
            warn_vacuous_rules,
            warn_high_branching,
            warn_dead_events,
        );
        let mut bfs_cfg = VerifyConfig::exhaustive(max_states);
        if let Some(limit) = max_depth {
            bfs_cfg = bfs_cfg.with_max_depth(limit);
        }
        let events_cb = make_events_callback(events.unbind());
        let bfs_res = if let Some(sk_fn) = state_key {
            let sk_cb = make_state_key_callback(sk_fn);
            spectre_verify_from_seeds_with_key(
                &seed_states,
                &(),
                &rules,
                &events_cb,
                bfs_cfg,
                sk_cb,
            )
        } else {
            spectre_verify_from_seeds(&seed_states, &(), &rules, &events_cb, bfs_cfg)
        };
        let result = match bfs_res {
            Ok(bfs_report) if bfs_report.exhaustive || fuzz_opts.is_none() => Ok(bfs_report),
            Ok(bfs_report) => {
                let f = fuzz_opts.unwrap();
                spectre_verify_from_seeds(
                    &seed_states,
                    &(),
                    &rules,
                    &events_cb,
                    VerifyConfig::fuzz(f.iterations, f.max_steps, f.rng_seed),
                )
                .map(|mut fuzz_report| {
                    let union_phases = ACTIVE_CTX.with(|slot| {
                        slot.borrow()
                            .as_ref()
                            .map_or(bfs_report.phases_reached, |c| c.observed_phases.len())
                    });
                    let max_branching = bfs_report.max_branching.max(fuzz_report.max_branching);
                    if bfs_report.max_branching > fuzz_report.max_branching
                        && let Some(bfs_hb) = bfs_report
                            .lints
                            .into_iter()
                            .find(|w| w.rule == "high_branching")
                    {
                        if let Some(existing) = fuzz_report
                            .lints
                            .iter_mut()
                            .find(|w| w.rule == "high_branching")
                        {
                            *existing = bfs_hb;
                        } else {
                            fuzz_report.lints.push(bfs_hb);
                        }
                    }
                    let mut counters = bfs_report.counters;
                    for (k, v) in fuzz_report.counters {
                        *counters.entry(k).or_insert(0) += v;
                    }
                    let mut maxima = bfs_report.maxima;
                    for (k, v) in fuzz_report.maxima {
                        maxima
                            .entry(k)
                            .and_modify(|cur| *cur = (*cur).max(v))
                            .or_insert(v);
                    }
                    let mut combined = SpectreVerifyReport::default();
                    combined.states_explored =
                        bfs_report.states_explored + fuzz_report.states_explored;
                    combined.transitions_explored =
                        bfs_report.transitions_explored + fuzz_report.transitions_explored;
                    combined.phases_reached = union_phases;
                    combined.exhaustive = false;
                    combined.dead_end_states = bfs_report.dead_end_states;
                    combined.max_branching = max_branching;
                    combined.counters = counters;
                    combined.maxima = maxima;
                    combined.assumptions = bfs_report.assumptions;
                    combined.lints = fuzz_report.lints;
                    combined
                })
                .map_err(|mut violation| {
                    let mut merged_phases = bfs_report.reached_phases.clone();
                    for p in &violation.reached_phases {
                        if !merged_phases.contains(p) {
                            merged_phases.push(*p);
                        }
                    }
                    violation.states_explored += bfs_report.states_explored;
                    violation.transitions_explored += bfs_report.transitions_explored;
                    violation.phases_reached = merged_phases.len();
                    violation.reached_phases = merged_phases;
                    violation
                })
            }
            Err(violation) => Err(violation),
        };
        let ctx = guard
            .take_ctx()
            .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
        return finalize_verify_result(
            py,
            ctx,
            result,
            None,
            assumption_names,
            require_phases,
            warn_dead_ends,
            expected_dead_events,
            lint_rules,
        );
    }

    let bfs_res = run_batched_bfs_py(
        py,
        &mut ctx,
        &seed_states,
        &events,
        &transition,
        &phase,
        &assume_rules,
        &inv_rules,
        &pre_rules,
        &post_rules,
        max_states,
        max_depth,
    )?;

    match bfs_res {
        Ok(bfs_report) if bfs_report.exhaustive || fuzz_opts.is_none() => finalize_verify_result(
            py,
            ctx,
            Ok(bfs_report),
            None,
            assumption_names,
            require_phases,
            warn_dead_ends,
            expected_dead_events,
            lint_rules,
        ),
        Ok(bfs_report) => {
            let f = fuzz_opts.unwrap();
            let rules = build_ruleset(
                assume_rules,
                inv_rules,
                pre_rules,
                post_rules,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                false,
                false,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                false,
                None,
                false,
            );
            let guard = ContextGuard::install(ctx)?;
            let events_cb = make_events_callback(events.unbind());
            let fuzz_res = spectre_verify_from_seeds(
                &seed_states,
                &(),
                &rules,
                &events_cb,
                VerifyConfig::fuzz(f.iterations, f.max_steps, f.rng_seed),
            );
            let ctx = guard
                .take_ctx()
                .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
            let union_phases = ctx.observed_phases.len();
            let result = fuzz_res
                .map(|fuzz_report| {
                    let mut combined = SpectreVerifyReport::default();
                    combined.states_explored =
                        bfs_report.states_explored + fuzz_report.states_explored;
                    combined.transitions_explored =
                        bfs_report.transitions_explored + fuzz_report.transitions_explored;
                    combined.phases_reached = union_phases;
                    combined.exhaustive = false;
                    combined.dead_end_states = bfs_report.dead_end_states;
                    combined.max_branching =
                        bfs_report.max_branching.max(fuzz_report.max_branching);
                    combined.assumptions = bfs_report.assumptions;
                    combined.lints = fuzz_report.lints;
                    combined
                })
                .map_err(|mut violation| {
                    let mut merged_phases = bfs_report.reached_phases.clone();
                    for p in &violation.reached_phases {
                        if !merged_phases.contains(p) {
                            merged_phases.push(*p);
                        }
                    }
                    violation.states_explored += bfs_report.states_explored;
                    violation.transitions_explored += bfs_report.transitions_explored;
                    violation.phases_reached = merged_phases.len();
                    violation.reached_phases = merged_phases;
                    violation
                });
            finalize_verify_result(
                py,
                ctx,
                result,
                None,
                assumption_names,
                require_phases,
                warn_dead_ends,
                expected_dead_events,
                lint_rules,
            )
        }
        Err(failure) => {
            let partial_stats = Some((
                failure.states_explored,
                failure.transitions_explored,
                failure.phases_reached,
            ));
            let seed_idx = failure.seed_idx;
            let raw_violation = failure.violation;
            let shrunk_res = if raw_violation.trace.is_empty() {
                Err(Box::new(raw_violation))
            } else {
                let orig_len = raw_violation.trace.len();
                let rules = build_ruleset(
                    clone_named_rules(py, &assume_rules),
                    clone_named_rules(py, &inv_rules),
                    clone_named_rules(py, &pre_rules),
                    clone_post_rules(py, &post_rules),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    false,
                    false,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    false,
                    None,
                    false,
                );
                let guard = ContextGuard::install(ctx)?;
                let events_cb = make_events_callback(events.unbind());
                let mut shrunk = shrink_trace_with_events(
                    &rules,
                    &seed_states[seed_idx],
                    &raw_violation.trace,
                    &(),
                    &events_cb,
                )
                .unwrap_or(raw_violation);
                shrunk.seed_index = seed_idx;
                if shrunk.trace.len() < orig_len {
                    shrunk.shrunk_from = Some(orig_len);
                }
                shrunk.steps =
                    build_py_trace_steps(&seed_states[seed_idx], &shrunk.trace, shrunk.kind);
                ctx = guard
                    .take_ctx()
                    .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
                Err(Box::new(shrunk))
            };
            finalize_verify_result(
                py,
                ctx,
                shrunk_res,
                partial_stats,
                assumption_names,
                require_phases,
                warn_dead_ends,
                expected_dead_events,
                lint_rules,
            )
        }
    }
}
