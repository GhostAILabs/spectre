use crate::Machine;

use super::super::super::report::Violation;
use super::super::super::rules::RuleSet;
use super::super::bfs::{
    BfsNode, compute_can_reach, make_reachability_violation, reconstruct_trace_to_node,
    replay_state,
};
use super::{NodeRef, ShardedNode, ShardedParent, reconstruct_sharded_trace_to_node};

pub(super) struct ShardedReachabilityGraph<'a, M: Machine> {
    pub(super) prefix_nodes: &'a [BfsNode<M::Event>],
    pub(super) rev_edges: Vec<Vec<usize>>,
    pub(super) prefix_targets: Vec<Vec<usize>>,
    pub(super) all_nodes: &'a [Vec<ShardedNode<M::Event>>],
    pub(super) all_edges: &'a [Vec<(usize, usize, NodeRef)>],
    pub(super) all_targets: &'a [Vec<Vec<usize>>],
}

pub(super) fn check_sharded_reachability<M: Machine>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    graph: ShardedReachabilityGraph<'_, M>,
) -> Result<(), (usize, Box<Violation<M>>)> {
    let ShardedReachabilityGraph {
        prefix_nodes,
        mut rev_edges,
        mut prefix_targets,
        all_nodes,
        all_edges,
        all_targets,
    } = graph;

    let mut global_depth: Vec<usize> = prefix_nodes.iter().map(|n| n.depth).collect();
    let mut global_origin: Vec<NodeRef> = (0..prefix_nodes.len()).map(NodeRef::Prefix).collect();
    let mut shard_to_global: Vec<Vec<usize>> = Vec::with_capacity(all_nodes.len());

    for (shard_id, shard_nodes) in all_nodes.iter().enumerate() {
        let mut mapping = Vec::with_capacity(shard_nodes.len());
        for (local_idx, node) in shard_nodes.iter().enumerate() {
            match node.parent {
                ShardedParent::Prefix(prefix_idx) => mapping.push(prefix_idx),
                ShardedParent::Shard(_, _, _) => {
                    let gid = global_depth.len();
                    global_depth.push(node.depth);
                    global_origin.push(NodeRef::Shard(shard_id, local_idx));
                    mapping.push(gid);
                }
            }
        }
        shard_to_global.push(mapping);
    }

    let total_nodes = global_depth.len();
    rev_edges.resize_with(total_nodes, Vec::new);

    for shard_edges in all_edges {
        for &(parent_shard, parent_idx, dst_ref) in shard_edges {
            let src_gid = shard_to_global[parent_shard][parent_idx];
            let dst_gid = match dst_ref {
                NodeRef::Prefix(p) => p,
                NodeRef::Shard(s, i) => shard_to_global[s][i],
            };
            if src_gid != dst_gid {
                rev_edges[dst_gid].push(src_gid);
            }
        }
    }

    for (t_idx, (rule_name, _)) in rules.reachability_targets.iter().enumerate() {
        let mut target_gids = core::mem::take(&mut prefix_targets[t_idx]);
        for (shard_id, shard_targets) in all_targets.iter().enumerate() {
            for &local_idx in &shard_targets[t_idx] {
                target_gids.push(shard_to_global[shard_id][local_idx]);
            }
        }

        let can_reach = compute_can_reach(total_nodes, &rev_edges, &target_gids);
        if let Some(bad_gid) = can_reach
            .iter()
            .enumerate()
            .filter(|&(_, &ok)| !ok)
            .min_by_key(|&(gid, _)| (global_depth[gid], gid))
            .map(|(gid, _)| gid)
        {
            let (seed_idx, trace) = match global_origin[bad_gid] {
                NodeRef::Prefix(p) => (
                    prefix_nodes[p].seed_idx,
                    reconstruct_trace_to_node(prefix_nodes, p),
                ),
                NodeRef::Shard(s, i) => (
                    all_nodes[s][i].seed_idx,
                    reconstruct_sharded_trace_to_node(prefix_nodes, all_nodes, s, i),
                ),
            };
            let bad_state = replay_state::<M>(&seeds[seed_idx], ctx, &trace);
            return Err((
                seed_idx,
                make_reachability_violation(rule_name, seed_idx, trace, bad_state),
            ));
        }
    }

    Ok(())
}
