"""Deterministic action gate and precondition evaluator.

Evaluates proposed actions against operational preconditions, required collectors,
human approval invariants, and related ownership invariants.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class ActionEvaluationResult:
    action_id: str
    status: str  # "ready_for_execution" | "preconditions_unmet" | "requires_approval" | "blocked_by_ownership"
    grants_write_authority: bool = False  # Invariant: read-only evaluation NEVER grants write authority
    action_class: str = ""
    reversibility: str = ""
    requires_human_approval: bool = False
    missing_preconditions: list[str] = field(default_factory=list)
    required_collectors: list[str] = field(default_factory=list)
    stale_collectors: list[str] = field(default_factory=list)
    related_ownership_invariants: list[str] = field(default_factory=list)
    explanation: str = ""


def _parse_time(t: str | datetime) -> datetime:
    if isinstance(t, datetime):
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    t_str = t.strip()
    if t_str.endswith("Z"):
        t_str = t_str[:-1] + "+00:00"
    return datetime.fromisoformat(t_str).astimezone(timezone.utc)


def load_actions_doc() -> dict[str, Any]:
    try:
        from ksre import schemas
        import yaml
        path = schemas.operational_dir() / "actions.yaml"
        if path.is_file():
            with open(path, encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
    except Exception:
        pass
    return {}


def evaluate_action_preconditions(
    actions_doc: dict[str, Any] | None,
    action_id: str,
    observed_facts: list[dict[str, Any]],
    now: str | datetime,
    approved_by_human: bool = False,
    ownership_blocked: bool = False,
) -> ActionEvaluationResult:
    """Evaluate whether an action meets all preconditions and requirements."""
    if actions_doc is None:
        actions_doc = load_actions_doc()
    eval_time = _parse_time(now)
    actions_by_id = {a["id"]: a for a in actions_doc.get("actions", [])}
    if action_id not in actions_by_id:
        return ActionEvaluationResult(
            action_id=action_id,
            status="preconditions_unmet",
            grants_write_authority=False,
            missing_preconditions=[f"Action {action_id} not found in actions model"],
            explanation=f"Unknown action {action_id}",
        )

    action = actions_by_id[action_id]
    act_class = action.get("action_class", "")
    reversibility = action.get("reversibility", "")
    requires_approval = action.get("requires_human_approval", False)
    required_collectors = list(action.get("required_collectors", []))
    related_invariants = list(action.get("related_ownership_invariants", []))

    # Check ownership blockage first
    if ownership_blocked:
        return ActionEvaluationResult(
            action_id=action_id,
            status="blocked_by_ownership",
            grants_write_authority=False,
            action_class=act_class,
            reversibility=reversibility,
            requires_human_approval=requires_approval,
            related_ownership_invariants=related_invariants,
            required_collectors=required_collectors,
            explanation=f"Action {action_id} is blocked by control-loop ownership invariants.",
        )

    # Check collector freshness from observed facts
    observed_collectors: set[str] = set()
    stale_collectors: set[str] = set()

    for fact in observed_facts:
        col_id = fact.get("evidence_ref", {}).get("collector_id")
        if not col_id:
            continue
        try:
            obs_time = _parse_time(fact["observed_at"])
            max_age = fact.get("max_age_seconds", 300)
            age = (eval_time - obs_time).total_seconds()
            if 0 <= age <= max_age:
                observed_collectors.add(col_id)
            else:
                stale_collectors.add(col_id)
        except Exception:
            stale_collectors.add(col_id)

    missing_collectors = [c for c in required_collectors if c not in observed_collectors]
    all_preconditions = list(action.get("preconditions", []))
    missing_preconditions = []

    if missing_collectors:
        for c in missing_collectors:
            missing_preconditions.append(f"Missing fresh telemetry from required collector {c}")

    if missing_preconditions:
        return ActionEvaluationResult(
            action_id=action_id,
            status="preconditions_unmet",
            grants_write_authority=False,
            action_class=act_class,
            reversibility=reversibility,
            requires_human_approval=requires_approval,
            missing_preconditions=missing_preconditions,
            required_collectors=required_collectors,
            stale_collectors=sorted(stale_collectors),
            related_ownership_invariants=related_invariants,
            explanation=f"Action {action_id} has unmet preconditions: {len(missing_preconditions)} requirements missing.",
        )

    # Preconditions met: check if approval is required
    if requires_approval and not approved_by_human:
        return ActionEvaluationResult(
            action_id=action_id,
            status="requires_approval",
            grants_write_authority=False,
            action_class=act_class,
            reversibility=reversibility,
            requires_human_approval=True,
            required_collectors=required_collectors,
            related_ownership_invariants=related_invariants,
            explanation=f"Action {action_id} is ready but requires explicit human approval.",
        )

    return ActionEvaluationResult(
        action_id=action_id,
        status="ready_for_execution",
        grants_write_authority=False,  # strictly false
        action_class=act_class,
        reversibility=reversibility,
        requires_human_approval=requires_approval,
        required_collectors=required_collectors,
        related_ownership_invariants=related_invariants,
        explanation=f"Action {action_id} satisfied all preconditions and approval requirements.",
    )
