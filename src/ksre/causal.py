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
                return yaml.safe_load(f) or {}
    except Exception:
        pass
    return {}


def plan_diagnostic_investigation(causal_doc: dict[str, Any] | None, symptom_id: str) -> DiagnosticPlan:
    """Traverse upstream causal edges from a symptom to produce an ordered diagnostic plan."""
    if causal_doc is None:
        causal_doc = load_causal_doc()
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

    # Inverted adjacency: to -> list of (from, edge)
    incoming: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for edge in edges:
        incoming.setdefault(edge["to"], []).append((edge["from"], edge))

    # BFS backwards from symptom to find all upstream intermediate states and root causes
    queue = deque([symptom_id])
    visited_nodes: set[str] = {symptom_id}
    traversed_edges: list[dict[str, Any]] = []

    while queue:
        curr = queue.popleft()
        for src, edge in incoming.get(curr, []):
            traversed_edges.append(edge)
            if src not in visited_nodes:
                visited_nodes.add(src)
                queue.append(src)

    # Collect collectors and prohibited actions preserving upstream topological order
    # (first verify root cause / immediate bottleneck before symptom confirmation)
    collectors: list[str] = []
    seen_collectors: set[str] = set()
    prohibited_actions: list[str] = []
    seen_actions: set[str] = set()
    investigation_steps: list[dict[str, Any]] = []

    # Reverse traversed edges so root causes come first
    for edge in reversed(traversed_edges):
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

    candidate_root_causes = [nid for nid in visited_nodes if nid in root_causes]
    upstream_states = [nid for nid in visited_nodes if nid in states]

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
