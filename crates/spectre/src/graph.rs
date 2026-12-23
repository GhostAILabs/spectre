//! Phase-graph extraction and diagram export (Mermaid, Graphviz DOT, LaTeX/TikZ).

use core::fmt::{self, Write as _};
use core::hash::Hash;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::verify::engine::fxhash::FxHashSet;
use crate::{HasPhase, Machine};

/// Maximum number of distinct event labels rendered on a single edge before summarizing.
const MAX_EDGE_LABELS: usize = 4;

/// Default maximum number of unique states explored by [`PhaseGraph::from_machine`].
pub const DEFAULT_MAX_STATES: usize = 10_000;

/// Directed graph of coarse machine phases extracted via bounded BFS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseGraph<P> {
    /// Initial phase.
    pub initial: P,
    /// All reachable phases.
    pub phases: BTreeSet<P>,
    /// Reachable terminal phases (where [`HasPhase::is_terminal`] returned `true`).
    pub terminals: BTreeSet<P>,
    /// Observed `(from_phase, to_phase) -> event labels` transitions.
    pub edges: BTreeMap<(P, P), BTreeSet<String>>,
}

impl<P> PhaseGraph<P> {
    /// Extract a [`PhaseGraph`] by exploring reachable states from `init` via bounded BFS
    /// up to [`DEFAULT_MAX_STATES`] (`10_000`) unique states.
    ///
    /// Pure no-op transitions (`next == state && effects.is_empty()`) are omitted from `edges`
    /// so diagrams stay focused on meaningful state transitions.
    #[must_use]
    pub fn from_machine<M, F>(init: &M::State, ctx: &M::Ctx, events: F) -> Self
    where
        M: Machine,
        M::State: HasPhase<Phase = P> + Hash,
        P: Eq + Ord + Hash + Clone + fmt::Debug,
        M::Event: fmt::Debug,
        F: Fn(&M::State) -> Vec<M::Event>,
    {
        Self::from_machine_bounded::<M, F>(init, ctx, events, DEFAULT_MAX_STATES)
    }

    /// Extract a [`PhaseGraph`] by exploring reachable states from `init` via bounded BFS
    /// up to `max_states` unique states.
    ///
    /// Pure no-op transitions (`next == state && effects.is_empty()`) are omitted from `edges`
    /// so diagrams stay focused on meaningful state transitions.
    #[must_use]
    pub fn from_machine_bounded<M, F>(
        init: &M::State,
        ctx: &M::Ctx,
        events: F,
        max_states: usize,
    ) -> Self
    where
        M: Machine,
        M::State: HasPhase<Phase = P> + Hash,
        P: Eq + Ord + Hash + Clone + fmt::Debug,
        M::Event: fmt::Debug,
        F: Fn(&M::State) -> Vec<M::Event>,
    {
        Self::from_machine_bounded_with_key::<M, F, M::State, _>(
            init,
            ctx,
            events,
            max_states,
            Clone::clone,
        )
    }

    /// Extract a [`PhaseGraph`] by exploring reachable states from `init` via bounded BFS
    /// up to [`DEFAULT_MAX_STATES`] (`10_000`) abstract states deduplicated by `state_key`.
    ///
    /// Pure no-op transitions (`next == state && effects.is_empty()`) are omitted from `edges`
    /// so diagrams stay focused on meaningful state transitions.
    #[must_use]
    pub fn from_machine_with_key<M, F, K, KF>(
        init: &M::State,
        ctx: &M::Ctx,
        events: F,
        state_key: KF,
    ) -> Self
    where
        M: Machine,
        M::State: HasPhase<Phase = P>,
        P: Eq + Ord + Hash + Clone + fmt::Debug,
        M::Event: fmt::Debug,
        F: Fn(&M::State) -> Vec<M::Event>,
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
    {
        Self::from_machine_bounded_with_key::<M, F, K, KF>(
            init,
            ctx,
            events,
            DEFAULT_MAX_STATES,
            state_key,
        )
    }

    /// Extract a [`PhaseGraph`] by exploring reachable states from `init` via bounded BFS
    /// up to `max_states` abstract states deduplicated by `state_key`.
    ///
    /// Pure no-op transitions (`next == state && effects.is_empty()`) are omitted from `edges`
    /// so diagrams stay focused on meaningful state transitions.
    #[must_use]
    pub fn from_machine_bounded_with_key<M, F, K, KF>(
        init: &M::State,
        ctx: &M::Ctx,
        events: F,
        max_states: usize,
        state_key: KF,
    ) -> Self
    where
        M: Machine,
        M::State: HasPhase<Phase = P>,
        P: Eq + Ord + Hash + Clone + fmt::Debug,
        M::Event: fmt::Debug,
        F: Fn(&M::State) -> Vec<M::Event>,
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
    {
        let initial = HasPhase::phase(init);
        let mut phases = BTreeSet::new();
        let mut terminals = BTreeSet::new();
        let mut edges: BTreeMap<(P, P), BTreeSet<String>> = BTreeMap::new();

        phases.insert(initial.clone());
        if HasPhase::is_terminal(init) {
            terminals.insert(initial.clone());
        }

        if max_states == 0 {
            return Self {
                initial,
                phases,
                terminals,
                edges,
            };
        }

        let initial_cap = max_states.min(4096);
        let mut visited: FxHashSet<K> =
            FxHashSet::with_capacity_and_hasher(initial_cap, Default::default());
        let mut queue: VecDeque<M::State> = VecDeque::with_capacity(initial_cap.min(1024));
        visited.insert(state_key(init));
        queue.push_back(init.clone());

        while let Some(state) = queue.pop_front() {
            let from_phase = HasPhase::phase(&state);
            phases.insert(from_phase.clone());
            if HasPhase::is_terminal(&state) {
                terminals.insert(from_phase.clone());
            }

            for event in events(&state) {
                let Some((next, effects)) = M::try_transition(&state, &event, ctx) else {
                    continue;
                };
                let to_phase = HasPhase::phase(&next);
                phases.insert(to_phase.clone());
                if HasPhase::is_terminal(&next) {
                    terminals.insert(to_phase.clone());
                }

                if next != state || !effects.is_empty() {
                    let label = format_event_label(&event);
                    edges
                        .entry((from_phase.clone(), to_phase))
                        .or_default()
                        .insert(label);
                }

                if visited.len() < max_states && visited.insert(state_key(&next)) {
                    queue.push_back(next);
                }
            }
        }

        Self {
            initial,
            phases,
            terminals,
            edges,
        }
    }
}

impl<P: Eq + Ord + Hash + Clone + fmt::Debug> PhaseGraph<P> {
    /// Export the phase graph as a Mermaid `stateDiagram-v2`.
    #[must_use]
    pub fn to_mermaid(&self) -> String {
        let mut out = String::from("stateDiagram-v2\n");
        let label_map: BTreeMap<&P, String> = self
            .phases
            .iter()
            .map(|p| (p, format_phase_label(p)))
            .collect();
        let id_map = build_mermaid_ids(&self.phases, &label_map);

        for phase in &self.phases {
            let id = &id_map[phase];
            let label = &label_map[phase];
            if id != label {
                let escaped = label.replace('"', "'");
                let _ = writeln!(out, "    state \"{escaped}\" as {id}");
            }
        }

        if let Some(init_id) = id_map.get(&self.initial) {
            let _ = writeln!(out, "    [*] --> {init_id}");
        }

        for ((from, to), labels) in &self.edges {
            let from_id = &id_map[from];
            let to_id = &id_map[to];
            let label = format_edge_labels(labels)
                .replace(':', " -")
                .replace('\n', " ");
            let _ = writeln!(out, "    {from_id} --> {to_id}: {label}");
        }

        for terminal in &self.terminals {
            if let Some(term_id) = id_map.get(terminal) {
                let _ = writeln!(out, "    {term_id} --> [*]");
            }
        }

        out
    }

    /// Export the phase graph as a Graphviz DOT `digraph`.
    #[must_use]
    pub fn to_dot(&self) -> String {
        let mut out = String::from("digraph PhaseGraph {\n");
        out.push_str("    rankdir=LR;\n");
        out.push_str("    node [shape=circle];\n");
        out.push_str("    __start [shape=point, width=0.2];\n");
        let init_label = format_phase_label(&self.initial);
        let _ = writeln!(out, "    __start -> \"{}\";", escape_dot(&init_label));

        for terminal in &self.terminals {
            let _ = writeln!(
                out,
                "    \"{}\" [shape=doublecircle];",
                escape_dot(&format_phase_label(terminal))
            );
        }

        let mut referenced: BTreeSet<&P> = BTreeSet::new();
        referenced.insert(&self.initial);
        for t in &self.terminals {
            referenced.insert(t);
        }
        for (from, to) in self.edges.keys() {
            referenced.insert(from);
            referenced.insert(to);
        }
        for phase in &self.phases {
            if !referenced.contains(phase) {
                let _ = writeln!(out, "    \"{}\";", escape_dot(&format_phase_label(phase)));
            }
        }

        for ((from, to), labels) in &self.edges {
            let label = escape_dot(&format_edge_labels(labels));
            let _ = writeln!(
                out,
                "    \"{}\" -> \"{}\" [label=\"{label}\"];",
                escape_dot(&format_phase_label(from)),
                escape_dot(&format_phase_label(to))
            );
        }

        out.push_str("}\n");
        out
    }

    /// Export the phase graph as a LaTeX/TikZ `tikzpicture` automaton.
    #[must_use]
    pub fn to_latex(&self) -> String {
        let mut out = String::from("% Requires: \\usetikzlibrary{automata,positioning}\n");
        out.push_str("\\begin{tikzpicture}[shorten >=1pt, node distance=3cm, on grid, auto]\n");

        // Order initial phase first, then remaining phases deterministically.
        let mut ordered: Vec<&P> = Vec::with_capacity(self.phases.len());
        if self.phases.contains(&self.initial) {
            ordered.push(&self.initial);
        }
        for phase in &self.phases {
            if phase != &self.initial {
                ordered.push(phase);
            }
        }

        let mut node_ids: BTreeMap<&P, String> = BTreeMap::new();
        for (idx, phase) in ordered.iter().enumerate() {
            let id = format!("n{idx}");
            let mut style = String::from("state");
            if *phase == &self.initial {
                style.push_str(", initial");
            }
            if self.terminals.contains(*phase) {
                style.push_str(", accepting");
            }
            let pos = if idx == 0 {
                String::new()
            } else {
                format!(" [right=of n{}]", idx - 1)
            };
            let _ = writeln!(
                out,
                "    \\node[{style}] ({id}){pos} {{{}}};",
                escape_latex(&format_phase_label(phase))
            );
            node_ids.insert(*phase, id);
        }

        if !self.edges.is_empty() {
            out.push_str("    \\path[->]\n");
            let edge_count = self.edges.len();
            for (idx, ((from, to), labels)) in self.edges.iter().enumerate() {
                let from_id = &node_ids[from];
                let to_id = &node_ids[to];
                let label = escape_latex(&format_edge_labels(labels));
                let term = if idx + 1 == edge_count { ";" } else { "" };

                if from == to {
                    let _ = writeln!(
                        out,
                        "        ({from_id}) edge [loop above] node {{{label}}} (){term}"
                    );
                } else if self.edges.contains_key(&(to.clone(), from.clone())) {
                    let _ = writeln!(
                        out,
                        "        ({from_id}) edge [bend left] node {{{label}}} ({to_id}){term}"
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "        ({from_id}) edge node {{{label}}} ({to_id}){term}"
                    );
                }
            }
        }

        out.push_str("\\end{tikzpicture}\n");
        out
    }
}

fn format_phase_label<P: fmt::Debug>(phase: &P) -> String {
    let raw = format!("{phase:?}");
    strip_debug_quotes(&raw).to_owned()
}

fn format_event_label<E: fmt::Debug>(event: &E) -> String {
    let raw = format!("{event:?}");
    let trimmed = raw.trim();
    if trimmed.starts_with('"') {
        return strip_debug_quotes(trimmed).to_owned();
    }
    if trimmed.starts_with('(') || trimmed.starts_with('[') || trimmed.starts_with('{') {
        return trimmed.to_owned();
    }
    let end = trimmed.find(['(', '{']).unwrap_or(trimmed.len());
    trimmed[..end].trim().to_owned()
}

fn strip_debug_quotes(s: &str) -> &str {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn format_edge_labels(labels: &BTreeSet<String>) -> String {
    if labels.len() <= MAX_EDGE_LABELS {
        return labels.iter().cloned().collect::<Vec<_>>().join(", ");
    }
    let shown = MAX_EDGE_LABELS.saturating_sub(1);
    let mut parts: Vec<String> = labels.iter().take(shown).cloned().collect();
    let remaining = labels.len() - shown;
    parts.push(format!("+{remaining} more"));
    parts.join(", ")
}

fn build_mermaid_ids<'a, P: Ord>(
    phases: &'a BTreeSet<P>,
    label_map: &BTreeMap<&'a P, String>,
) -> BTreeMap<&'a P, String> {
    let mut ids = BTreeMap::new();
    let mut used = FxHashSet::default();
    for phase in phases {
        let label = &label_map[phase];
        let base: String = label
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let prefix = if base.is_empty() || base.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            format!("s_{base}")
        } else {
            base
        };
        let mut candidate = prefix.clone();
        let mut suffix = 2usize;
        while !used.insert(candidate.clone()) {
            candidate = format!("{prefix}_{suffix}");
            suffix += 1;
        }
        ids.insert(phase, candidate);
    }
    ids
}

fn escape_dot(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn escape_latex(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\textbackslash{}"),
            '{' => out.push_str("\\{"),
            '}' => out.push_str("\\}"),
            '$' => out.push_str("\\$"),
            '&' => out.push_str("\\&"),
            '#' => out.push_str("\\#"),
            '_' => out.push_str("\\_"),
            '%' => out.push_str("\\%"),
            '~' => out.push_str("\\textasciitilde{}"),
            '^' => out.push_str("\\textasciicircum{}"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_label_capping_and_latex_escaping() {
        let mut phases = BTreeSet::new();
        phases.insert("init_phase".to_owned());
        phases.insert("done&dusted%".to_owned());

        let mut terminals = BTreeSet::new();
        terminals.insert("done&dusted%".to_owned());

        let mut labels = BTreeSet::new();
        for name in ["e1", "e2", "e3", "e4", "e5", "e6"] {
            labels.insert(name.to_owned());
        }

        let mut edges = BTreeMap::new();
        edges.insert(("init_phase".to_owned(), "done&dusted%".to_owned()), labels);

        let graph = PhaseGraph {
            initial: "init_phase".to_owned(),
            phases,
            terminals,
            edges,
        };

        let mermaid = graph.to_mermaid();
        assert!(mermaid.contains("e1, e2, e3, +3 more"), "{mermaid}");
        assert!(
            mermaid.contains("state \"done&dusted%\" as done_dusted_"),
            "{mermaid}"
        );

        let dot = graph.to_dot();
        assert!(dot.contains("[label=\"e1, e2, e3, +3 more\"]"), "{dot}");

        let latex = graph.to_latex();
        assert!(latex.contains("init\\_phase"), "{latex}");
        assert!(latex.contains("done\\&dusted\\%"), "{latex}");
        assert!(latex.contains("e1, e2, e3, +3 more"), "{latex}");
    }
}
