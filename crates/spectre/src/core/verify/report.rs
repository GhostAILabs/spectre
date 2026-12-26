use core::fmt::{self, Write as _};
use std::collections::BTreeMap;

pub(crate) use crate::fmt_util::write_json_str;
use crate::{HasPhase, Machine, MachinePhase};

/// Internal event generation kind captured for [`VerifyReport::scope_summary`].
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) enum EventScope {
    #[default]
    Dynamic,
    Finite(Vec<String>),
}

/// Internal phase-scoped rule descriptor captured for [`VerifyReport::scope_summary`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PhaseRuleScope<P> {
    InPhase { phase: P, name: String },
    OnEnter { phase: P, name: String },
    OnExit { phase: P, name: String },
    OnTransition { from: P, to: P, name: String },
    ForbidTransition { from: P, to: P },
    NoEffectsIn { phase: P },
    ForbidEffectIn { phase: P, name: String },
}

fn unescape_rust_debug_str(inner: &str) -> Option<String> {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                '\'' => out.push('\''),
                '0' => out.push('\0'),
                'u' => {
                    if chars.next()? != '{' {
                        return None;
                    }
                    let mut hex = String::with_capacity(6);
                    loop {
                        match chars.next()? {
                            '}' => break,
                            h if h.is_ascii_hexdigit() && hex.len() < 6 => hex.push(h),
                            _ => return None,
                        }
                    }
                    if hex.is_empty() {
                        return None;
                    }
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                }
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

pub(crate) fn format_debug_label(value: &impl fmt::Debug) -> String {
    let raw = format!("{value:?}");
    if let Some(unescaped) = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .and_then(unescape_rust_debug_str)
    {
        return unescaped;
    }
    if let Some(unescaped) = raw
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .and_then(unescape_rust_debug_str)
    {
        return unescaped;
    }
    raw
}

fn format_phase_label(phase: &impl fmt::Debug) -> String {
    format_debug_label(phase)
}

impl<P: fmt::Debug> PhaseRuleScope<P> {
    fn format_entry(&self) -> String {
        match self {
            Self::InPhase { phase, name } => format!("{}:{name}", format_phase_label(phase)),
            Self::OnEnter { phase, name } => {
                format!("enter({}):{name}", format_phase_label(phase))
            }
            Self::OnExit { phase, name } => {
                format!("exit({}):{name}", format_phase_label(phase))
            }
            Self::OnTransition { from, to, name } => format!(
                "{}->{}:{name}",
                format_phase_label(from),
                format_phase_label(to)
            ),
            Self::ForbidTransition { from, to } => format!(
                "{}->{}:forbid_transition",
                format_phase_label(from),
                format_phase_label(to)
            ),
            Self::NoEffectsIn { phase } => {
                format!("{}:no_effects_in", format_phase_label(phase))
            }
            Self::ForbidEffectIn { phase, name } => {
                format!("forbid_effect({}):{name}", format_phase_label(phase))
            }
        }
    }
}

/// Internal proof-scope metadata captured on [`VerifyReport`] for [`VerifyReport::scope_summary`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProofScope<P> {
    pub(crate) max_states: usize,
    pub(crate) max_depth: Option<usize>,
    pub(crate) max_steps: Option<usize>,
    pub(crate) used_state_key: bool,
    pub(crate) events: EventScope,
    pub(crate) invariants: Vec<String>,
    pub(crate) reachability: Vec<String>,
    pub(crate) transitions: Vec<String>,
    pub(crate) phase_rules: Vec<PhaseRuleScope<P>>,
}

impl<P> Default for ProofScope<P> {
    fn default() -> Self {
        Self {
            max_states: 0,
            max_depth: None,
            max_steps: None,
            used_state_key: false,
            events: EventScope::Dynamic,
            invariants: Vec::new(),
            reachability: Vec::new(),
            transitions: Vec::new(),
            phase_rules: Vec::new(),
        }
    }
}

/// Render the canonical `spectre proof-scope v1` summary block from explicit parts.
///
/// Hidden plumbing shared by Rust, Python, and TypeScript bindings so all three
/// surfaces emit byte-identical output.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn render_scope_summary_v1(
    max_states: usize,
    max_depth: Option<usize>,
    max_steps: Option<usize>,
    exhaustive: bool,
    used_state_key: bool,
    finite_events: Option<&[String]>,
    invariants: &[String],
    reachability: &[String],
    transitions: &[String],
    phase_rules: &[String],
    assumptions: &[String],
) -> String {
    fn write_sorted_list(out: &mut String, label: &str, items: &[String]) {
        let mut sorted: Vec<&str> = items.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        out.push('\n');
        out.push_str(label);
        out.push_str(": [");
        for (idx, item) in sorted.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            let needs_quote = item.is_empty()
                || item.trim() != *item
                || item.chars().any(|c| {
                    matches!(c, ',' | '[' | ']' | '"' | '\\' | '\u{2028}' | '\u{2029}')
                        || c.is_control()
                });
            if needs_quote {
                let _ = write!(out, "{item:?}");
            } else {
                out.push_str(item);
            }
        }
        out.push(']');
    }

    let mut out = String::with_capacity(256);
    out.push_str("spectre proof-scope v1\nbounds: max_states=");
    let _ = write!(out, "{max_states}");
    match (max_states, max_steps) {
        (0, Some(steps)) => {
            let _ = write!(out, " max_steps={steps}");
        }
        (_, Some(steps)) => {
            out.push_str(" max_depth=");
            match max_depth {
                Some(d) => {
                    let _ = write!(out, "{d}");
                }
                None => out.push_str("none"),
            }
            let _ = write!(out, " max_steps={steps}");
        }
        (_, None) => {
            out.push_str(" max_depth=");
            match max_depth {
                Some(d) => {
                    let _ = write!(out, "{d}");
                }
                None => out.push_str("none"),
            }
        }
    }
    let _ = write!(out, " exhaustive={exhaustive}");
    out.push_str("\nstate_key: ");
    let effective_used_state_key = used_state_key && max_states > 0;
    out.push_str(if effective_used_state_key {
        "custom"
    } else {
        "identity"
    });
    match finite_events {
        Some(events) => write_sorted_list(&mut out, "events", events),
        None => out.push_str("\nevents: dynamic"),
    }
    write_sorted_list(&mut out, "invariants", invariants);
    write_sorted_list(&mut out, "reachability", reachability);
    write_sorted_list(&mut out, "transitions", transitions);
    write_sorted_list(&mut out, "phase_rules", phase_rules);
    write_sorted_list(&mut out, "assumptions", assumptions);
    out
}

/// Category of verification rule that failed.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViolationKind {
    /// A state invariant failed to hold on a reachable state.
    Invariant,
    /// A transition pre-condition rejected an `(state, event)` pair.
    PreCondition,
    /// A transition post-condition failed on `(prev, event, next, effects)`.
    PostCondition,
    /// A reachability property failed (a reachable state could not reach the target predicate).
    Reachability,
}

impl ViolationKind {
    /// Lowercase machine- and human-readable label for this violation kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invariant => "invariant",
            Self::PreCondition => "pre",
            Self::PostCondition => "post",
            Self::Reachability => "reachability",
        }
    }
}

impl fmt::Display for ViolationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single replayed transition step in a counterexample trajectory.
///
/// Constructed only when verification fails — passing proofs never allocate
/// `TraceStep` records.
#[non_exhaustive]
pub struct TraceStep<M: Machine> {
    /// 1-indexed step number in the counterexample trace.
    pub step: usize,
    /// Event applied at this step.
    pub event: M::Event,
    /// Machine state before applying `event`.
    pub prev_state: M::State,
    /// Machine state after applying `event` (equals `prev_state` for blocked pre-conditions).
    pub next_state: M::State,
    /// Side effects emitted during this transition.
    pub effects: Vec<M::Effect>,
}

impl<M: Machine> TraceStep<M> {
    /// Construct a new [`TraceStep`] record.
    #[must_use]
    pub fn new(
        step: usize,
        event: M::Event,
        prev_state: M::State,
        next_state: M::State,
        effects: Vec<M::Effect>,
    ) -> Self {
        Self {
            step,
            event,
            prev_state,
            next_state,
            effects,
        }
    }
}

impl<M: Machine> Clone for TraceStep<M> {
    fn clone(&self) -> Self {
        Self {
            step: self.step,
            event: self.event.clone(),
            prev_state: self.prev_state.clone(),
            next_state: self.next_state.clone(),
            effects: self.effects.clone(),
        }
    }
}

impl<M: Machine> fmt::Debug for TraceStep<M>
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
    M::Effect: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TraceStep")
            .field("step", &self.step)
            .field("event", &self.event)
            .field("prev_state", &self.prev_state)
            .field("next_state", &self.next_state)
            .field("effects", &self.effects)
            .finish()
    }
}

impl<M: Machine> PartialEq for TraceStep<M>
where
    M::Event: PartialEq,
    M::Effect: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.step == other.step
            && self.event == other.event
            && self.prev_state == other.prev_state
            && self.next_state == other.next_state
            && self.effects == other.effects
    }
}

impl<M: Machine> Eq for TraceStep<M>
where
    M::Event: Eq,
    M::Effect: Eq,
{
}

/// Replay `trace` from `initial_state` to build detailed [`TraceStep`] records.
///
/// Called only on failure so passing proofs incur zero replay overhead.
pub(crate) fn build_trace_steps<M: Machine>(
    initial_state: &M::State,
    ctx: &M::Ctx,
    trace: &[M::Event],
    kind: ViolationKind,
) -> Vec<TraceStep<M>> {
    let mut steps = Vec::with_capacity(trace.len());
    let mut current = initial_state.clone();
    let last_idx = trace.len().saturating_sub(1);

    for (idx, event) in trace.iter().enumerate() {
        let is_blocked_pre = idx == last_idx && kind == ViolationKind::PreCondition;
        if is_blocked_pre {
            steps.push(TraceStep {
                step: idx + 1,
                event: event.clone(),
                prev_state: current.clone(),
                next_state: current.clone(),
                effects: Vec::new(),
            });
        } else {
            let (next, effects) = M::transition(&current, event, ctx)
                .unwrap_or_else(|| (current.clone(), Vec::new()));
            steps.push(TraceStep {
                step: idx + 1,
                event: event.clone(),
                prev_state: current,
                next_state: next.clone(),
                effects,
            });
            current = next;
        }
    }

    steps
}

/// Advisory warning emitted by a [`super::RuleSet`] lint hook after a passing verification.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LintWarning {
    /// Name of the lint rule that emitted this warning.
    pub rule: String,
    /// Human-readable diagnostic message.
    pub message: String,
}

impl LintWarning {
    /// Construct a new [`LintWarning`].
    #[must_use]
    pub fn new(rule: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            rule: rule.into(),
            message: message.into(),
        }
    }
}

/// Deterministic fuzzing parameters that reproduce a fuzz-discovered [`Violation`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuzzRepro {
    /// Number of fuzzing iterations configured.
    pub runs: usize,
    /// Maximum transition steps per iteration.
    pub max_steps: usize,
    /// Deterministic PRNG seed used for fuzzing.
    pub seed: u64,
}

/// Counterexample returned when a verification rule fails.
///
/// # Example
///
/// ```
/// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
/// # use count::*;
/// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
/// use spectre::verify::{Proof, RuleSet, ViolationKind};
///
/// let rules = RuleSet::<Count>::new().invariant("below_three", |s| s.0 < 3);
/// let violation = Proof::new(N(0), |_| vec![1, 2], rules).verify(100).unwrap_err();
///
/// assert_eq!(violation.kind, ViolationKind::Invariant);
/// assert_eq!(violation.rule, "below_three");
/// assert_eq!(violation.trace.len(), 2); // BFS reports a shortest counterexample
/// assert_eq!(*violation.state, N(3));
/// ```
#[non_exhaustive]
pub struct Violation<M: Machine> {
    /// Category of rule that failed (invariant, pre-condition, post-condition, or reachability).
    pub kind: ViolationKind,
    /// Name of the failing rule.
    pub rule: String,
    /// Diagnostic message returned by the failing rule.
    pub message: String,
    /// Sequence of events from the originating seed leading to the failure.
    pub trace: Vec<M::Event>,
    /// Machine state at the point of failure.
    pub state: Box<M::State>,
    /// Zero-based index of the seed state from which this violation was reached.
    pub seed_index: usize,
    /// Detailed step-by-step trajectory populated after shrinking (empty on non-replayed errors).
    pub steps: Vec<TraceStep<M>>,
    /// Original trace length before shrinking, if shrinking reduced the trace length.
    pub shrunk_from: Option<usize>,
    /// Fuzzing reproducibility parameters when found by fuzzing.
    pub fuzz_repro: Option<FuzzRepro>,
    /// Number of states explored before this violation was found (`0` for direct rule/replay checks).
    pub states_explored: usize,
    /// Number of transitions explored before this violation was found (`0` for direct rule/replay checks).
    pub transitions_explored: usize,
    /// Number of distinct phases reached before this violation was found (`0` for direct rule/replay checks).
    pub phases_reached: usize,
    /// Deduplicated list of phases reached before this violation was found (empty for direct rule/replay checks).
    pub reached_phases: Vec<MachinePhase<M>>,
    /// Names of assumptions registered on the [`super::RuleSet`] during verification.
    pub assumptions: Vec<String>,
    /// Internal proof-scope metadata captured during verification.
    pub(crate) scope: ProofScope<MachinePhase<M>>,
}

impl<M: Machine> Violation<M> {
    /// Construct a new [`Violation`] with default metadata (`seed_index = 0`,
    /// empty `steps`, `shrunk_from = None`, `fuzz_repro = None`).
    #[must_use]
    pub fn new(
        kind: ViolationKind,
        rule: impl Into<String>,
        message: impl Into<String>,
        trace: Vec<M::Event>,
        state: M::State,
    ) -> Self {
        Self {
            kind,
            rule: rule.into(),
            message: message.into(),
            trace,
            state: Box::new(state),
            seed_index: 0,
            steps: Vec::new(),
            shrunk_from: None,
            fuzz_repro: None,
            states_explored: 0,
            transitions_explored: 0,
            phases_reached: 0,
            reached_phases: Vec::new(),
            assumptions: Vec::new(),
            scope: ProofScope::default(),
        }
    }

    /// Initial state of this counterexample trajectory.
    #[must_use]
    pub fn initial_state(&self) -> &M::State {
        self.steps
            .first()
            .map_or(self.state.as_ref(), |first| &first.prev_state)
    }

    /// Render a `rustc`-style step-by-step diagnostic for this violation.
    #[must_use]
    pub fn format_pretty(&self) -> String
    where
        M::State: fmt::Debug,
        M::Event: fmt::Debug,
        M::Effect: fmt::Debug,
        MachinePhase<M>: fmt::Debug,
    {
        let stats = if self.states_explored > 0 {
            Some((self.states_explored, false))
        } else {
            None
        };
        format_violation_pretty(self, stats)
    }

    /// Render a single-line compact CI summary for this violation.
    #[must_use]
    pub fn format_compact(&self) -> String {
        format_violation_compact(self)
    }

    /// Render this violation as a standalone JSON object.
    #[must_use]
    pub fn format_json(&self) -> String
    where
        M::State: fmt::Debug,
        M::Event: fmt::Debug,
        M::Effect: fmt::Debug,
    {
        let mut out = String::new();
        write_violation_json(self, &mut out);
        out
    }

    /// Whether keyed BFS deduplication actually ran during this verification.
    #[doc(hidden)]
    #[must_use]
    pub const fn used_state_key(&self) -> bool {
        self.scope.used_state_key
    }
}

impl<M: Machine> Clone for Violation<M> {
    fn clone(&self) -> Self {
        Self {
            kind: self.kind,
            rule: self.rule.clone(),
            message: self.message.clone(),
            trace: self.trace.clone(),
            state: self.state.clone(),
            seed_index: self.seed_index,
            steps: self.steps.clone(),
            shrunk_from: self.shrunk_from,
            fuzz_repro: self.fuzz_repro,
            states_explored: self.states_explored,
            transitions_explored: self.transitions_explored,
            phases_reached: self.phases_reached,
            reached_phases: self.reached_phases.clone(),
            assumptions: self.assumptions.clone(),
            scope: self.scope.clone(),
        }
    }
}

impl<M: Machine> PartialEq for Violation<M>
where
    M::Event: PartialEq,
    M::Effect: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        let phases_eq = self.reached_phases.len() == other.reached_phases.len()
            && self
                .reached_phases
                .iter()
                .all(|p| other.reached_phases.contains(p));
        self.kind == other.kind
            && self.rule == other.rule
            && self.message == other.message
            && self.trace == other.trace
            && self.state == other.state
            && self.seed_index == other.seed_index
            && self.steps == other.steps
            && self.shrunk_from == other.shrunk_from
            && self.fuzz_repro == other.fuzz_repro
            && self.states_explored == other.states_explored
            && self.transitions_explored == other.transitions_explored
            && self.phases_reached == other.phases_reached
            && self.assumptions == other.assumptions
            && phases_eq
    }
}

impl<M: Machine> Eq for Violation<M>
where
    M::Event: Eq,
    M::Effect: Eq,
{
}

impl<M: Machine> fmt::Debug for Violation<M>
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
    M::Effect: fmt::Debug,
    MachinePhase<M>: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Violation")
            .field("kind", &self.kind)
            .field("rule", &self.rule)
            .field("message", &self.message)
            .field("trace", &self.trace)
            .field("state", &self.state)
            .field("seed_index", &self.seed_index)
            .field("steps", &self.steps)
            .field("shrunk_from", &self.shrunk_from)
            .field("fuzz_repro", &self.fuzz_repro)
            .field("states_explored", &self.states_explored)
            .field("transitions_explored", &self.transitions_explored)
            .field("phases_reached", &self.phases_reached)
            .field("reached_phases", &self.reached_phases)
            .field("assumptions", &self.assumptions)
            .finish()
    }
}

impl<M: Machine> fmt::Display for Violation<M>
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", failure_header(self))?;
        if self.seed_index > 0 {
            writeln!(f, "  seed #{}", self.seed_index)?;
        }
        if self.trace.is_empty() {
            writeln!(f, "  trace: (initial state, 0 steps)")?;
        } else {
            let step_word = if self.trace.len() == 1 {
                "step"
            } else {
                "steps"
            };
            writeln!(f, "  trace ({} {step_word}):", self.trace.len())?;
            for (idx, event) in self.trace.iter().enumerate() {
                writeln!(f, "    {}. {event:?}", idx + 1)?;
            }
        }
        write!(f, "  state: {:?}", self.state)
    }
}

impl<M: Machine> std::error::Error for Violation<M>
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
    M::Effect: fmt::Debug,
    MachinePhase<M>: fmt::Debug,
{
}

/// Summary returned when verification completes.
///
/// # Example
///
/// ```
/// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
/// # use count::*;
/// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
/// use spectre::VerifyResultExt;
/// use spectre::verify::{Proof, RuleSet};
///
/// let report = Proof::new(N(0), |_| vec![1, 2], RuleSet::<Count>::new()).verify(100).assert_ok();
/// assert!(report.is_ok() && report.exhaustive);
/// assert_eq!((report.states_explored, report.phases_reached), (4, 2));
/// assert!(report.missing_phases(&[false, true]).is_empty());
/// ```
#[non_exhaustive]
pub struct VerifyReport<M: Machine> {
    /// Number of unique states explored by BFS ([`Mode::Exhaustive`](super::Mode::Exhaustive)
    /// and [`Mode::Auto`](super::Mode::Auto), whose fuzz fallback adds only to
    /// `transitions_explored`). In fuzz-only runs (`fuzz_only == true`) nothing is
    /// deduplicated, so this is the number of state visits: seeds plus random-walk steps.
    pub states_explored: usize,
    /// Number of transitions evaluated against rules.
    pub transitions_explored: usize,
    /// Number of distinct [`HasPhase::Phase`] values reached.
    pub phases_reached: usize,
    /// `true` if BFS saturated the entire reachable state space before hitting any bound.
    pub exhaustive: bool,
    /// `true` if BFS deduplicated visited states using a user-supplied `state_key` projection.
    pub used_state_key: bool,
    /// Deduplicated list of [`HasPhase::Phase`] values reached during exploration.
    pub reached_phases: Vec<MachinePhase<M>>,
    /// Number of non-terminal states whose outgoing events were empty or all self-loops.
    pub dead_end_states: usize,
    /// Maximum number of candidate events returned by the event generator for any explored state.
    pub max_branching: usize,
    /// Transition counter totals recorded via [`super::RuleSet::count_transitions`].
    pub counters: BTreeMap<String, u64>,
    /// State metric maxima recorded via [`super::RuleSet::track_max`].
    pub maxima: BTreeMap<String, u64>,
    /// Names of assumptions registered via [`super::RuleSet::assume`].
    pub assumptions: Vec<String>,
    /// Advisory lint warnings emitted after a passing verification.
    pub lints: Vec<LintWarning>,
    /// Optional counterexample when constructed from a failed verification result.
    pub violation: Option<Violation<M>>,
    /// Internal flag set when verification ran in fuzz-only mode (no BFS pass).
    pub(crate) fuzz_only: bool,
    /// Internal proof-scope metadata captured for [`Self::scope_summary`].
    pub(crate) scope: ProofScope<MachinePhase<M>>,
}

impl<M: Machine> Default for VerifyReport<M> {
    fn default() -> Self {
        Self {
            states_explored: 0,
            transitions_explored: 0,
            phases_reached: 0,
            exhaustive: false,
            used_state_key: false,
            reached_phases: Vec::new(),
            dead_end_states: 0,
            max_branching: 0,
            counters: BTreeMap::new(),
            maxima: BTreeMap::new(),
            assumptions: Vec::new(),
            lints: Vec::new(),
            violation: None,
            fuzz_only: false,
            scope: ProofScope::default(),
        }
    }
}

impl<M: Machine> Clone for VerifyReport<M> {
    fn clone(&self) -> Self {
        Self {
            states_explored: self.states_explored,
            transitions_explored: self.transitions_explored,
            phases_reached: self.phases_reached,
            exhaustive: self.exhaustive,
            used_state_key: self.used_state_key,
            reached_phases: self.reached_phases.clone(),
            dead_end_states: self.dead_end_states,
            max_branching: self.max_branching,
            counters: self.counters.clone(),
            maxima: self.maxima.clone(),
            assumptions: self.assumptions.clone(),
            lints: self.lints.clone(),
            violation: self.violation.clone(),
            fuzz_only: self.fuzz_only,
            scope: self.scope.clone(),
        }
    }
}

impl<M: Machine> PartialEq for VerifyReport<M>
where
    M::Event: PartialEq,
    M::Effect: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        let phases_eq = self.reached_phases.len() == other.reached_phases.len()
            && self
                .reached_phases
                .iter()
                .all(|p| other.reached_phases.contains(p));
        self.states_explored == other.states_explored
            && self.transitions_explored == other.transitions_explored
            && self.phases_reached == other.phases_reached
            && self.exhaustive == other.exhaustive
            && self.used_state_key == other.used_state_key
            && self.dead_end_states == other.dead_end_states
            && self.max_branching == other.max_branching
            && self.counters == other.counters
            && self.maxima == other.maxima
            && self.assumptions == other.assumptions
            && self.lints == other.lints
            && phases_eq
            && self.violation == other.violation
    }
}

impl<M: Machine> Eq for VerifyReport<M>
where
    M::Event: Eq,
    M::Effect: Eq,
{
}

impl<M: Machine> fmt::Debug for VerifyReport<M>
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
    M::Effect: fmt::Debug,
    MachinePhase<M>: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyReport")
            .field("states_explored", &self.states_explored)
            .field("transitions_explored", &self.transitions_explored)
            .field("phases_reached", &self.phases_reached)
            .field("exhaustive", &self.exhaustive)
            .field("used_state_key", &self.used_state_key)
            .field("reached_phases", &self.reached_phases)
            .field("dead_end_states", &self.dead_end_states)
            .field("max_branching", &self.max_branching)
            .field("counters", &self.counters)
            .field("maxima", &self.maxima)
            .field("assumptions", &self.assumptions)
            .field("lints", &self.lints)
            .field("violation", &self.violation)
            .finish()
    }
}

impl<M: Machine> VerifyReport<M> {
    /// Returns `true` when verification explored at least one state and found no violation.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        self.violation.is_none() && self.states_explored > 0
    }

    /// Returns `true` when verification ran in fuzz-only mode (no BFS pass).
    #[must_use]
    pub(crate) const fn is_fuzz_only(&self) -> bool {
        self.fuzz_only
    }

    /// Returns `true` when one or more advisory lint warnings were recorded.
    #[must_use]
    pub fn has_lints(&self) -> bool {
        !self.lints.is_empty()
    }

    /// Returns every phase in `expected` that was not reached during verification.
    #[must_use]
    pub fn missing_phases(&self, expected: &[MachinePhase<M>]) -> Vec<MachinePhase<M>>
    where
        MachinePhase<M>: PartialEq + Clone,
    {
        let mut missing = Vec::new();
        for phase in expected {
            if !self.reached_phases.contains(phase) && !missing.contains(phase) {
                missing.push(phase.clone());
            }
        }
        missing
    }

    /// Convert a [`super::VerifyResult`] (`Result<VerifyReport<M>, Box<Violation<M>>>`)
    /// into a unified [`VerifyReport`] so callers can use [`Self::format_pretty`],
    /// [`Self::format_compact`], and [`Self::format_json`] uniformly for both passing
    /// and failing runs.
    #[must_use]
    pub fn from_result(result: super::VerifyResult<M>) -> Self {
        match result {
            Ok(report) => report,
            Err(violation) => {
                let scope = violation.scope.clone();
                let used_state_key = scope.used_state_key;
                Self {
                    states_explored: violation.states_explored,
                    transitions_explored: violation.transitions_explored,
                    phases_reached: violation.phases_reached,
                    used_state_key,
                    reached_phases: violation.reached_phases.clone(),
                    assumptions: violation.assumptions.clone(),
                    violation: Some(*violation),
                    scope,
                    ..Self::default()
                }
            }
        }
    }

    /// Render a deterministic, diffable plain-text summary of what this proof checked
    /// (`spectre proof-scope v1`), suitable for snapshot tests and PR review diffs.
    #[must_use]
    pub fn scope_summary(&self) -> String
    where
        MachinePhase<M>: fmt::Debug,
    {
        let phase_rules: Vec<String> = self
            .scope
            .phase_rules
            .iter()
            .map(PhaseRuleScope::format_entry)
            .collect();
        let finite_events = match &self.scope.events {
            EventScope::Dynamic => None,
            EventScope::Finite(events) => Some(events.as_slice()),
        };
        let scope_exhaustive = self.exhaustive
            || self
                .violation
                .as_ref()
                .is_some_and(|v| v.kind == ViolationKind::Reachability);
        render_scope_summary_v1(
            self.scope.max_states,
            self.scope.max_depth,
            self.scope.max_steps,
            scope_exhaustive,
            self.used_state_key || self.scope.used_state_key,
            finite_events,
            &self.scope.invariants,
            &self.scope.reachability,
            &self.scope.transitions,
            &phase_rules,
            &self.assumptions,
        )
    }

    /// Attach binding-provided scope metadata for [`Self::scope_summary`].
    ///
    /// Hidden plumbing for language bindings; not part of the public semver API.
    #[doc(hidden)]
    pub fn set_binding_scope(
        &mut self,
        rules: &super::RuleSet<M>,
        max_states: usize,
        max_depth: Option<usize>,
        max_steps: Option<usize>,
        finite_events: Option<Vec<String>>,
    ) {
        let mut scope = rules.extract_scope_parts(
            max_states,
            max_depth,
            max_steps,
            self.used_state_key && max_states > 0,
        );
        scope.events = match finite_events {
            Some(events) => EventScope::Finite(events),
            None => EventScope::Dynamic,
        };
        self.scope = scope;
    }

    /// Render a `rustc`-style human-readable report.
    ///
    /// On failure, displays the step-by-step trajectory, post-condition state diffs,
    /// trace-shrinking notes, and fuzz reproduction commands. On success, displays
    /// exploration counts followed by any lint warnings.
    #[must_use]
    pub fn format_pretty(&self) -> String
    where
        M::State: fmt::Debug,
        M::Event: fmt::Debug,
        M::Effect: fmt::Debug,
        MachinePhase<M>: fmt::Debug,
    {
        if let Some(ref violation) = self.violation {
            let stats = if self.states_explored > 0 {
                Some((self.states_explored, self.exhaustive))
            } else {
                None
            };
            let mut out = format_violation_pretty(violation, stats);
            if !self.assumptions.is_empty() {
                let _ = write!(out, "\n  Assumptions: {}", self.assumptions.join(", "));
            }
            return out;
        }

        let mode = match (self.exhaustive, self.used_state_key) {
            (true, true) => "exhaustive (modulo state_key)",
            (true, false) => "exhaustive",
            (false, _) => "bounded",
        };
        let mut out = format!(
            "PASS ({mode}): {} states, {} transitions, {} phases",
            self.states_explored, self.transitions_explored, self.phases_reached
        );
        if !self.assumptions.is_empty() {
            let _ = write!(out, "\n  Assumptions: {}", self.assumptions.join(", "));
        }
        if !self.counters.is_empty() {
            out.push_str("\n  counters: ");
            for (idx, (name, count)) in self.counters.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "{name}={count}");
            }
        }
        if !self.maxima.is_empty() {
            out.push_str("\n  maxima: ");
            for (idx, (name, max_val)) in self.maxima.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "{name}={max_val}");
            }
        }
        for lint in &self.lints {
            let _ = write!(out, "\n  warning [lint] {}: {}", lint.rule, lint.message);
        }
        out
    }

    /// Render a single-line compact CI summary.
    #[must_use]
    pub fn format_compact(&self) -> String
    where
        M::State: fmt::Debug,
        M::Event: fmt::Debug,
        M::Effect: fmt::Debug,
        MachinePhase<M>: fmt::Debug,
    {
        if let Some(ref violation) = self.violation {
            return format_violation_compact(violation);
        }

        let mode = match (self.exhaustive, self.used_state_key) {
            (true, true) => "exhaustive (modulo state_key)",
            (true, false) => "exhaustive",
            (false, _) => "bounded",
        };
        if self.lints.is_empty() {
            format!(
                "PASS ({mode}): {} states, {} transitions, {} phases",
                self.states_explored, self.transitions_explored, self.phases_reached
            )
        } else {
            format!(
                "PASS ({mode}): {} states, {} transitions, {} phases, {} lint warning(s)",
                self.states_explored,
                self.transitions_explored,
                self.phases_reached,
                self.lints.len()
            )
        }
    }

    /// Render a valid, zero-dependency, properly escaped JSON summary of this report.
    #[must_use]
    pub fn format_json(&self) -> String
    where
        M::State: fmt::Debug,
        M::Event: fmt::Debug,
        M::Effect: fmt::Debug,
        MachinePhase<M>: fmt::Debug,
    {
        let mut out = String::with_capacity(256);
        out.push('{');
        let _ = write!(
            out,
            "\"ok\":{},\"exhaustive\":{},\"states_explored\":{},\"transitions_explored\":{},\"phases_reached\":{},\"dead_end_states\":{},\"max_branching\":{}",
            self.is_ok(),
            self.exhaustive,
            self.states_explored,
            self.transitions_explored,
            self.phases_reached,
            self.dead_end_states,
            self.max_branching
        );
        if self.used_state_key {
            out.push_str(",\"used_state_key\":true");
        }
        if !self.assumptions.is_empty() {
            out.push_str(",\"assumptions\":[");
            for (idx, name) in self.assumptions.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_str(name, &mut out);
            }
            out.push(']');
        }
        if !self.counters.is_empty() {
            out.push_str(",\"counters\":{");
            for (idx, (name, count)) in self.counters.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_str(name, &mut out);
                let _ = write!(out, ":{count}");
            }
            out.push('}');
        }
        if !self.maxima.is_empty() {
            out.push_str(",\"maxima\":{");
            for (idx, (name, max_val)) in self.maxima.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_str(name, &mut out);
                let _ = write!(out, ":{max_val}");
            }
            out.push('}');
        }
        out.push_str(",\"lints\":[");
        for (idx, lint) in self.lints.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"rule\":");
            write_json_str(&lint.rule, &mut out);
            out.push_str(",\"message\":");
            write_json_str(&lint.message, &mut out);
            out.push('}');
        }
        out.push_str("],\"violation\":");
        match self.violation {
            Some(ref v) => write_violation_json(v, &mut out),
            None => out.push_str("null"),
        }
        out.push('}');
        out
    }
}

impl<M: Machine> From<super::VerifyResult<M>> for VerifyReport<M> {
    fn from(result: super::VerifyResult<M>) -> Self {
        Self::from_result(result)
    }
}

impl<M: Machine> fmt::Display for VerifyReport<M>
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
    M::Effect: fmt::Debug,
    MachinePhase<M>: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_pretty())
    }
}

/// Extension methods on [`super::VerifyResult`] for ergonomic test assertions.
///
/// Re-exported from both [`crate::verify`] and the crate root (`spectre::VerifyResultExt`),
/// so `proof.verify(10_000).assert_ok()` works automatically with `use spectre::*` or
/// `use spectre::verify::*`.
pub trait VerifyResultExt<M: Machine> {
    /// Unwrap a verification result, panicking with [`VerifyReport::format_pretty`] on any
    /// violation, non-exhaustive truncation (`!report.exhaustive`), or lint warning.
    ///
    /// # Panics
    ///
    /// Panics if verification found a counterexample, stopped before exhausting the reachable
    /// state space, or emitted any advisory lint warning.
    #[track_caller]
    fn assert_ok(self) -> VerifyReport<M>
    where
        M::State: fmt::Debug,
        M::Event: fmt::Debug,
        M::Effect: fmt::Debug,
        MachinePhase<M>: fmt::Debug;

    /// Unwrap a bounded or fuzz verification result, panicking with [`VerifyReport::format_pretty`]
    /// on any violation or zero explored states, while permitting `!report.exhaustive` and
    /// bounded-run advisory lints (such as skipped reachability checks).
    ///
    /// Use this for [`super::Mode::Fuzz`] or [`super::Mode::Auto`] fallback runs where exhaustive
    /// BFS saturation is not expected. For exhaustive proofs, prefer [`Self::assert_ok`].
    ///
    /// # Panics
    ///
    /// Panics if verification found a counterexample or explored 0 states.
    ///
    /// # Example
    ///
    /// ```
    /// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
    /// # use count::*;
    /// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
    /// use spectre::VerifyResultExt;
    /// use spectre::verify::{Proof, RuleSet, VerifyConfig};
    ///
    /// let proof = Proof::new(N(0), |_| vec![1, 2], RuleSet::<Count>::new().terminal_immutable());
    /// // 50 seeded random walks of up to 8 steps: reproducible, but never exhaustive.
    /// let report = proof.verify(VerifyConfig::fuzz(50, 8, 42)).assert_ok_bounded();
    /// assert!(!report.exhaustive);
    /// ```
    #[track_caller]
    fn assert_ok_bounded(self) -> VerifyReport<M>
    where
        M::State: fmt::Debug,
        M::Event: fmt::Debug,
        M::Effect: fmt::Debug,
        MachinePhase<M>: fmt::Debug;
}

impl<M: Machine> VerifyResultExt<M> for super::VerifyResult<M> {
    #[track_caller]
    fn assert_ok(self) -> VerifyReport<M>
    where
        M::State: fmt::Debug,
        M::Event: fmt::Debug,
        M::Effect: fmt::Debug,
        MachinePhase<M>: fmt::Debug,
    {
        let report = VerifyReport::from_result(self);
        assert!(
            report.violation.is_none(),
            "verification failed with violation:\n{}",
            report.format_pretty()
        );
        assert!(
            report.states_explored > 0,
            "verification explored 0 states (no initial seeds or max_states == 0)"
        );
        assert!(
            report.exhaustive,
            "verification did not exhaust state space:\n{}",
            report.format_pretty()
        );
        assert!(
            report.lints.is_empty(),
            "verification failed with {} lint warning(s):\n{}",
            report.lints.len(),
            report.format_pretty()
        );
        report
    }

    #[track_caller]
    fn assert_ok_bounded(self) -> VerifyReport<M>
    where
        M::State: fmt::Debug,
        M::Event: fmt::Debug,
        M::Effect: fmt::Debug,
        MachinePhase<M>: fmt::Debug,
    {
        let report = VerifyReport::from_result(self);
        assert!(
            report.violation.is_none(),
            "verification failed with violation:\n{}",
            report.format_pretty()
        );
        assert!(
            report.states_explored > 0,
            "verification explored 0 states (no initial seeds or max_states == 0)"
        );
        report
    }
}

fn format_violation_pretty<M: Machine>(
    violation: &Violation<M>,
    stats: Option<(usize, bool)>,
) -> String
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
    M::Effect: fmt::Debug,
    MachinePhase<M>: fmt::Debug,
{
    let mut out = failure_header(violation);
    if violation.seed_index > 0 {
        let _ = write!(out, "\n  seed #{}", violation.seed_index);
    }

    let init_state = violation.initial_state();
    let init_phase = HasPhase::phase(init_state);

    if violation.steps.is_empty() && violation.trace.is_empty() {
        let _ = write!(
            out,
            "\n  init: {init_state:?} [phase: {init_phase:?}]  <-- violated `{}`",
            violation.rule
        );
    } else if !violation.steps.is_empty() {
        let _ = write!(out, "\n  init: {init_state:?} [phase: {init_phase:?}]");
        let last_idx = violation.steps.len() - 1;
        for (idx, step) in violation.steps.iter().enumerate() {
            let is_last = idx == last_idx;
            let next_phase = HasPhase::phase(&step.next_state);
            if is_last && violation.kind == ViolationKind::PreCondition {
                let _ = write!(
                    out,
                    "\n  {}. {:?} -> (blocked) [phase: {:?}]  <-- violated `{}`",
                    step.step, step.event, next_phase, violation.rule
                );
            } else {
                let _ = write!(
                    out,
                    "\n  {}. {:?} -> {:?} [phase: {:?}]",
                    step.step, step.event, step.next_state, next_phase
                );
                if is_last {
                    let _ = write!(out, "  <-- violated `{}`", violation.rule);
                }
            }
            if is_last && violation.kind == ViolationKind::PostCondition {
                let _ = write!(
                    out,
                    "\n    diff: prev = {:?} -> next = {:?}",
                    step.prev_state, step.next_state
                );
            }
        }
    } else {
        // Fallback when `steps` was not populated (e.g. direct `RuleSet::check_step`).
        let last_idx = violation.trace.len() - 1;
        for (idx, event) in violation.trace.iter().enumerate() {
            let is_last = idx == last_idx;
            let _ = write!(out, "\n  {}. {event:?}", idx + 1);
            if is_last {
                let _ = write!(
                    out,
                    " -> {:?} [phase: {:?}]  <-- violated `{}`",
                    violation.state,
                    HasPhase::phase(violation.state.as_ref()),
                    violation.rule
                );
            }
        }
    }

    let step_count = violation.trace.len();
    if let Some(orig) = violation.shrunk_from {
        match stats {
            Some((states_explored, exhaustive)) => {
                let mode = if exhaustive { "exhaustive" } else { "bounded" };
                let states = plural_states(states_explored);
                let _ = write!(
                    out,
                    "\n  note: shrunk from {orig} steps to {step_count} ({states} explored, {mode})"
                );
            }
            None => {
                let _ = write!(out, "\n  note: shrunk from {orig} steps to {step_count}");
            }
        }
    } else if let Some((states_explored, exhaustive)) = stats {
        let mode = if exhaustive { "exhaustive" } else { "bounded" };
        let states = plural_states(states_explored);
        let _ = write!(out, "\n  note: {states} explored, {mode}");
    }

    if let Some(repro) = violation.fuzz_repro {
        let _ = write!(
            out,
            "\n  reproduce: VerifyConfig::fuzz({}, {}, {:#x})",
            repro.runs, repro.max_steps, repro.seed
        );
    }

    out
}

/// `FAIL [kind] rule: message`, printing the rule once when a bool-returning
/// rule's message is just its own name.
fn failure_header<M: Machine>(violation: &Violation<M>) -> String {
    let (kind, rule, message) = (violation.kind.as_str(), &violation.rule, &violation.message);
    if **message == **rule {
        format!("FAIL [{kind}] {rule}")
    } else {
        format!("FAIL [{kind}] {rule}: {message}")
    }
}

fn format_violation_compact<M: Machine>(violation: &Violation<M>) -> String {
    let steps = violation.trace.len();
    let step_word = if steps == 1 { "step" } else { "steps" };
    let mut out = failure_header(violation);
    let _ = write!(out, " ({steps} {step_word}");
    if let Some(orig) = violation.shrunk_from {
        let _ = write!(out, ", shrunk from {orig}");
    }
    if let Some(repro) = violation.fuzz_repro {
        let _ = write!(out, ", seed {:#x}", repro.seed);
    }
    out.push(')');
    out
}

fn write_violation_json<M: Machine>(violation: &Violation<M>, out: &mut String)
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
    M::Effect: fmt::Debug,
{
    out.push('{');
    out.push_str("\"kind\":");
    write_json_str(violation.kind.as_str(), out);
    out.push_str(",\"rule\":");
    write_json_str(&violation.rule, out);
    out.push_str(",\"message\":");
    write_json_str(&violation.message, out);
    let _ = write!(out, ",\"seed_index\":{}", violation.seed_index);

    out.push_str(",\"initial_state\":");
    let init_str = format!("{:?}", violation.initial_state());
    write_json_str(&init_str, out);

    out.push_str(",\"violating_state\":");
    let state_str = format!("{:?}", violation.state);
    write_json_str(&state_str, out);

    out.push_str(",\"shrunk_from\":");
    match violation.shrunk_from {
        Some(orig) => {
            let _ = write!(out, "{orig}");
        }
        None => out.push_str("null"),
    }

    out.push_str(",\"fuzz_repro\":");
    match violation.fuzz_repro {
        Some(repro) => {
            let _ = write!(
                out,
                "{{\"iterations\":{},\"max_steps\":{},\"seed\":\"{:#x}\"}}",
                repro.runs, repro.max_steps, repro.seed
            );
        }
        None => out.push_str("null"),
    }

    out.push_str(",\"steps\":[");
    for (idx, step) in violation.steps.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{{\"step\":{},\"event\":", step.step);
        let ev_str = format!("{:?}", step.event);
        write_json_str(&ev_str, out);
        out.push_str(",\"prev_state\":");
        let prev_str = format!("{:?}", step.prev_state);
        write_json_str(&prev_str, out);
        out.push_str(",\"next_state\":");
        let next_str = format!("{:?}", step.next_state);
        write_json_str(&next_str, out);
        out.push_str(",\"effects\":[");
        for (fx_idx, fx) in step.effects.iter().enumerate() {
            if fx_idx > 0 {
                out.push(',');
            }
            let fx_str = format!("{fx:?}");
            write_json_str(&fx_str, out);
        }
        out.push_str("]}");
    }
    out.push_str("]}");
}

fn plural_states(n: usize) -> String {
    if n == 1 {
        "1 state".to_string()
    } else {
        format!("{n} states")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    struct DummyState(u8);

    impl HasPhase for DummyState {
        type Phase = u8;
        fn phase(&self) -> u8 {
            self.0
        }
    }

    struct DummyMachine;

    impl Machine for DummyMachine {
        type State = DummyState;
        type Event = u8;
        type Effect = ();
        type Ctx = ();

        fn transition(
            s: &Self::State,
            e: &Self::Event,
            _: &Self::Ctx,
        ) -> Option<(Self::State, Vec<()>)> {
            Some((DummyState(s.0.wrapping_add(*e)), Vec::new()))
        }
    }

    #[test]
    fn verify_report_partial_eq_distinguishes_same_length_traces() {
        let v1 = Violation::<DummyMachine>::new(
            ViolationKind::Invariant,
            "rule",
            "msg",
            vec![1, 2],
            DummyState(3),
        );
        let v2 = Violation::<DummyMachine>::new(
            ViolationKind::Invariant,
            "rule",
            "msg",
            vec![2, 1],
            DummyState(3),
        );
        let r1 = VerifyReport::<DummyMachine> {
            violation: Some(v1.clone()),
            ..VerifyReport::default()
        };
        let r2 = VerifyReport::<DummyMachine> {
            violation: Some(v2),
            ..VerifyReport::default()
        };
        let r1_dup = VerifyReport::<DummyMachine> {
            violation: Some(v1),
            ..VerifyReport::default()
        };

        assert_ne!(
            r1, r2,
            "same-length traces with different events must not be equal"
        );
        assert_eq!(r1, r1_dup, "identical reports must be equal");
    }

    #[test]
    fn verify_report_default_is_not_ok() {
        let report = VerifyReport::<DummyMachine>::default();
        assert!(
            !report.is_ok(),
            "0-state default report must not report is_ok() == true"
        );
    }
}
