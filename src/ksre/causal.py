"""Deterministic causal diagnostic planner.

Given an observed symptom, traverses upstream causal edges in the DAG to determine
ordered verification collectors, candidate intermediate states, root causes,
and prohibited premature actions.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class DiagnosticPlan:
    symptom_id: str
    grants_write_authority: bool = False  # Invariant: read-only diagnostic planning NEVER grants write authority
    verification_collectors: list[str] = field(default_factory=list)
    prohibited_premature_actions: list[str] = field(default_factory=list)
    upstream_states: list[str] = field(default_factory=list)
    candidate_root_causes: list[str] = field(default_factory=list)
    ordered_investigation_steps: list[dict[str, Any]] = field(default_factory=list)
    explanation: str = ""


def load_causal_doc() -> dict[str, Any]:
    try:
        from ksre import schemas
        import yaml
        path = schemas.operational_dir() / "causal.yaml"
        if path.is_file():
            with open(path, encoding="utf-8") as f:
                doc = yaml.safe_load(f) or {}
                # Defensively reject duplicate node IDs
                seen_nodes: set[str] = set()
                for cat in ("symptoms", "intermediate_states", "root_causes"):
                    for n in doc.get(cat, []):
                        nid = n.get("id")
                        if nid in seen_nodes:
                            raise ValueError(f"Duplicate causal node id {nid!r} in causal document")
                        seen_nodes.add(nid)
                return doc
    except ValueError:
        raise
    except Exception:
        pass
    return {}


def plan_diagnostic_investigation(causal_doc: dict[str, Any] | None, symptom_id: str) -> DiagnosticPlan:
    """Traverse upstream causal edges from a symptom to produce a deterministic, topologically ordered diagnostic plan."""
    if causal_doc is None:
        causal_doc = load_causal_doc()

    # Defensively check duplicate node IDs in supplied doc
    seen_nodes: set[str] = set()
    for cat in ("symptoms", "intermediate_states", "root_causes"):
        for n in causal_doc.get(cat, []):
            nid = n.get("id")
            if nid in seen_nodes:
                raise ValueError(f"Duplicate causal node id {nid!r} in causal document")
            seen_nodes.add(nid)

    symptoms = {s["id"]: s for s in causal_doc.get("symptoms", [])}
    states = {s["id"]: s for s in causal_doc.get("intermediate_states", [])}
    root_causes = {r["id"]: r for r in causal_doc.get("root_causes", [])}
    edges = causal_doc.get("edges", [])

    if symptom_id not in symptoms:
        return DiagnosticPlan(
            symptom_id=symptom_id,
            grants_write_authority=False,
            explanation=f"Symptom {symptom_id} not found in causal model",
        )

    # Inverted adjacency map: to_node -> list of incoming edges
    incoming: dict[str, list[dict[str, Any]]] = {}
    for edge in edges:
        incoming.setdefault(edge["to"], []).append(edge)

    # BFS backwards from symptom to find all reachable upstream nodes
    queue: deque[str] = deque([symptom_id])
    reachable_nodes: set[str] = set()

    while queue:
        curr = queue.popleft()
        if curr in reachable_nodes:
            continue
        reachable_nodes.add(curr)
        for edge in incoming.get(curr, []):
            src = edge["from"]
            if src not in reachable_nodes:
                queue.append(src)

    # Filter edges in the reachable upstream subgraph
    subgraph_edges = [
        edge for edge in edges
        if edge["from"] in reachable_nodes and edge["to"] in reachable_nodes
    ]

    # Deterministic topological ordering of nodes using Kahn's algorithm
    in_degree: dict[str, int] = {node: 0 for node in reachable_nodes}
    adj: dict[str, list[dict[str, Any]]] = {node: [] for node in reachable_nodes}

    for edge in subgraph_edges:
        in_degree[edge["to"]] += 1
        adj[edge["from"]].append(edge)

    # Initial zero-in-degree nodes sorted lexicographically
    ready_nodes: list[str] = sorted([node for node in reachable_nodes if in_degree[node] == 0])
    topo_rank: dict[str, int] = {}
    rank = 0

    while ready_nodes:
        curr = ready_nodes.pop(0)
        topo_rank[curr] = rank
        rank += 1

        # Process outgoing edges in deterministic order
        for edge in sorted(adj[curr], key=lambda e: (e["to"], e.get("condition", ""))):
            target = edge["to"]
            in_degree[target] -= 1
            if in_degree[target] == 0:
                ready_nodes.append(target)
                ready_nodes.sort()

    # Order edges strictly by topological dependency:
    # Every prerequisite step (u1 -> v1 where v1 is an ancestor of u2 or v1 == u2)
    # has topo_rank[u1] < topo_rank[u2] and therefore strictly precedes dependent steps
    sorted_steps = sorted(
        subgraph_edges,
        key=lambda e: (
            topo_rank.get(e["from"], 0),
            topo_rank.get(e["to"], 0),
            e["from"],
            e["to"],
            e.get("condition", ""),
        )
    )

    # Extract collectors and prohibited actions preserving strict topological order
    collectors: list[str] = []
    seen_collectors: set[str] = set()
    prohibited_actions: list[str] = []
    seen_actions: set[str] = set()
    investigation_steps: list[dict[str, Any]] = []

    for edge in sorted_steps:
        col = edge.get("verification_collector")
        if col and col not in seen_collectors:
            seen_collectors.add(col)
            collectors.append(col)

        for act in edge.get("prohibited_premature_actions", []):
            if act not in seen_actions:
                seen_actions.add(act)
                prohibited_actions.append(act)

        investigation_steps.append({
            "from": edge["from"],
            "to": edge["to"],
            "condition": edge["condition"],
            "verification_collector": col,
            "prohibited_premature_actions": list(edge.get("prohibited_premature_actions", [])),
        })

    candidate_root_causes = [nid for nid in reachable_nodes if nid in root_causes]
    upstream_states = [nid for nid in reachable_nodes if nid in states]

    explanation = (
        f"For symptom {symptom_id}, identified {len(candidate_root_causes)} candidate root cause(s) "
        f"and {len(upstream_states)} intermediate state(s). "
        f"Recommended {len(collectors)} verification collector(s) while prohibiting {len(prohibited_actions)} premature action(s)."
    )

    return DiagnosticPlan(
        symptom_id=symptom_id,
        grants_write_authority=False,
        verification_collectors=collectors,
        prohibited_premature_actions=prohibited_actions,
        upstream_states=sorted(upstream_states),
        candidate_root_causes=sorted(candidate_root_causes),
        ordered_investigation_steps=investigation_steps,
        explanation=explanation,
    )
