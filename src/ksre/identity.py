"""Kafka cluster identity of a Kubernetes object, resolved from ownership evidence.

Pure functions over conditional facts. The identity of an object is the Kafka cluster it belongs to:
the value of its strimzi.io/cluster label when the evidence carries it, the name of the object when it
is itself a Kafka (or KafkaCluster) custom resource, or the identity of its owner (parent_reference), followed up to four
links. Evidence that points at two different Kafka clusters is a conflict and resolves to nothing.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from datetime import datetime, timezone
from typing import Any

IDENTITY_COLLECTOR = "ksre:collector/inspect-resource-ownership"
MAX_CHAIN_LINKS = 4
KAFKA_API_GROUPS = ("", "kafka.strimzi.io")
KAFKA_KINDS = ("kafka", "kafkacluster")  # compared with casefold(): both name their own Kafka cluster

RESOLVED = "resolved"
UNRESOLVED = "unresolved"
SOURCE_LABEL = "label"
SOURCE_OWNER_CHAIN = "owner-chain"
NO_IDENTITY_EVIDENCE = "no_identity_evidence"
CONFLICTING_IDENTITY = "conflicting_identity"
OWNER_CHAIN_UNRESOLVED = "owner_chain_unresolved"
MALFORMED_IDENTITY = "malformed_identity"

_CLUSTER_NAME = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*")


def is_cluster_name(value: Any) -> bool:
    """Whether value, exactly as given (no stripping), can be the name of a Kafka cluster: a Kubernetes DNS-1123
    subdomain of 1 to 253 characters: dot-separated labels of lower-case ASCII letters, digits and "-", each starting
    and ending with a letter or digit. Anything else is never a cluster name, so it is never "another cluster" either."""
    return isinstance(value, str) and len(value) <= 253 and _CLUSTER_NAME.fullmatch(value) is not None


def _is_kafka_kind(kind: Any) -> bool:
    return isinstance(kind, str) and kind.strip().casefold() in KAFKA_KINDS


def _is_kafka_group(group: Any) -> bool:
    return (group if isinstance(group, str) else "").strip().lower() in KAFKA_API_GROUPS


def parent_malformed(pref: Any) -> bool:
    """Whether a parent_reference that is present (not None) is not well-formed."""
    if not isinstance(pref, dict):
        return True
    kind, name = pref.get("kind"), pref.get("name")
    if not isinstance(kind, str) or not kind.strip() or not isinstance(name, str) or not name.strip():
        return True
    for key in ("api_group", "namespace", "cluster"):
        if pref.get(key) is not None and not isinstance(pref[key], str):
            return True
    return _is_kafka_kind(kind) and _is_kafka_group(pref.get("api_group")) and not is_cluster_name(name)


_CORE_KINDS = ("secret", "pod", "configmap", "persistentvolumeclaim")


@dataclass(frozen=True)
class ClusterIdentity:
    status: str  # "resolved" | "unresolved"
    kafka_cluster: str | None = None
    source: str | None = None  # "label" | "owner-chain"; only when resolved
    reason: str | None = None  # "no_identity_evidence" | "conflicting_identity" | "malformed_identity" | "owner_chain_unresolved"; only when unresolved


def _parse_time(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def target_matches(ft: Any, t_cluster: str, t_namespace: str, t_kind: str, t_name: str, t_group: str) -> bool:
    """Whether a fact target is the object (cluster, namespace, kind, name, api group).

    Kind is compared case-insensitively. For core kinds an empty API group and "core" are the same group;
    for other kinds an API group that either side leaves empty matches any group."""
    if not isinstance(ft, dict):
        return False
    if ft.get("cluster") != t_cluster:
        return False
    if ft.get("namespace") != t_namespace:
        return False
    f_kind = ft.get("kind", "")
    if not isinstance(f_kind, str) or f_kind.casefold() != t_kind.casefold():
        return False
    if ft.get("name") != t_name:
        return False
    tg = (t_group or "").strip().lower()
    raw_fg = ft.get("api_group")
    fg = (raw_fg if isinstance(raw_fg, str) else "").strip().lower()
    if t_kind.casefold() in _CORE_KINDS:
        if tg in ("", "core"):
            tg = "core"
        if fg in ("", "core"):
            fg = "core"
    if tg and fg and tg != fg:
        return False
    return True


def parent_key(pref: Any, default_cluster: str, default_namespace: str) -> tuple[str, str, str, str, str, str | None] | None:
    """The canonical key of one parent_reference, or None when it is not a usable reference."""
    if not isinstance(pref, dict):
        return None
    kind, name = pref.get("kind"), pref.get("name")
    if not isinstance(kind, str) or not isinstance(name, str) or not kind.strip() or not name.strip():
        return None
    c = pref.get("cluster") or default_cluster
    ns = pref.get("namespace") or default_namespace
    raw_g = pref.get("api_group")
    g = (raw_g if isinstance(raw_g, str) else "").strip().lower()
    if kind.casefold() in _CORE_KINDS and g in ("", "core"):
        g = "core"
    uid = pref.get("uid")
    if uid is not None:
        uid = str(uid).strip()
    return (c, ns, g, kind.strip().casefold(), name.strip(), uid)


def _merged_parents(
    facts: list[dict[str, Any]],
    cluster: str,
    namespace: str,
    kind: str,
    name: str,
    api_group: str,
) -> tuple[list[tuple[tuple[str, str, str, str, str, str | None], dict[str, Any]]], bool]:
    """The parent references of one object after the merge rule, and whether one of them was malformed.

    This is the parent list `_walk` follows. Two references that name the same object are one entry, and
    that entry carries the API group when only one of them stated it. The caller follows the list only
    when it holds exactly one parent in the same cluster and namespace."""
    parents: list[tuple[tuple[str, str, str, str, str, str | None], dict[str, Any]]] = []
    malformed = False
    for fact in facts:
        if not target_matches(fact.get("target"), cluster, namespace, kind, name, api_group):
            continue
        obs = fact.get("ownership_observation")
        if not isinstance(obs, dict):
            if obs is not None:
                malformed = True
            continue
        pref = obs.get("parent_reference")
        if pref is None:
            continue
        key = None if parent_malformed(pref) else parent_key(pref, cluster, namespace)
        if key is None:
            malformed = True
        else:
            _merge_parent(parents, key, pref)
    return parents, malformed


def _merge_parent(
    entries: list[tuple[tuple[str, str, str, str, str, str | None], dict[str, Any]]],
    key: tuple[str, str, str, str, str, str | None],
    pref: dict[str, Any],
) -> None:
    """Add one parent reference to entries, merging it into an entry that names the same object.

    Two references that name the same object (cluster, namespace, kind, name) are one parent even when only one
    of them states a uid or an API group. They stay two parents only when both state a uid and the uids differ,
    or both state an API group and the groups differ (an empty group is stated only for a core kind)."""
    for i, (other, other_ref) in enumerate(entries):
        if (other[0], other[1], other[3], other[4]) != (key[0], key[1], key[3], key[4]):
            continue
        if other[5] and key[5] and other[5] != key[5]:
            continue
        if other[2] and key[2] and other[2] != key[2]:
            continue
        merged_ref = dict(other_ref)
        if not other[2] and key[2]:
            merged_ref["api_group"] = pref.get("api_group")
        entries[i] = ((other[0], other[1], other[2] or key[2], other[3], other[4], other[5] or key[5]), merged_ref)
        return
    entries.append((key, pref))


def _fresh_identity_facts(facts: Any, collector: str, now: datetime) -> list[dict[str, Any]]:
    fresh: list[dict[str, Any]] = []
    if not isinstance(facts, (list, tuple)):
        return fresh
    for fact in facts:
        try:
            if not isinstance(fact, dict):
                continue
            ref = fact.get("evidence_ref")
            if not isinstance(ref, dict) or ref.get("collector_id") != collector:
                continue
            age = (now - _parse_time(fact["observed_at"])).total_seconds()
            if not (0 <= age <= fact.get("max_age_seconds", 300)):
                continue
            fresh.append(fact)
        except Exception:  # noqa: BLE001 - malformed facts are ignored
            continue
    return fresh


class _Walk:
    """Result of resolving one object: candidate names, a conflict flag and whether an owner link failed."""

    __slots__ = ("candidates", "conflict", "label", "chain_failed", "malformed")

    def __init__(self) -> None:
        self.candidates: set[str] = set()
        self.conflict = False
        self.label = False
        self.chain_failed = False
        self.malformed = False


def _walk(
    facts: list[dict[str, Any]],
    cluster: str,
    namespace: str,
    kind: str,
    name: str,
    api_group: str,
    visited: set[tuple[str, str, str, str]],
    links: int,
) -> _Walk:
    out = _Walk()
    visited = visited | {(cluster, namespace, kind.casefold(), name)}
    mine = [f for f in facts if target_matches(f.get("target"), cluster, namespace, kind, name, api_group)]

    labels: set[str] = set()
    for f in mine:
        obs = f.get("ownership_observation")
        if not isinstance(obs, dict):
            if obs is not None:
                out.malformed = True  # present but not an object: never silently dropped
            continue
        value = obs.get("kafka_cluster")
        if is_cluster_name(value):
            labels.add(value)
        elif value is not None:
            out.malformed = True  # present but not a usable name: never read as "no label"
    parents, parent_malformed = _merged_parents(facts, cluster, namespace, kind, name, api_group)
    out.malformed = out.malformed or parent_malformed

    out.candidates |= labels
    out.label = bool(labels)
    if _is_kafka_kind(kind) and _is_kafka_group(api_group) and name:
        if is_cluster_name(name):
            out.candidates.add(name)
        else:
            out.malformed = True

    if len(parents) > 1:
        out.conflict = True
    elif parents:
        (p_key, p_ref), = parents
        p_cluster, p_namespace = p_key[0], p_key[1]
        if p_cluster != cluster or p_namespace != namespace:
            out.conflict = True
        elif links >= MAX_CHAIN_LINKS or (p_cluster, p_namespace, p_key[3], p_key[4]) in visited:
            out.chain_failed = True
        else:
            raw_g = p_ref.get("api_group")
            parent = _walk(
                facts, p_cluster, p_namespace, p_ref["kind"].strip(), p_key[4],
                raw_g if isinstance(raw_g, str) else "", visited, links + 1,
            )
            out.malformed = out.malformed or parent.malformed
            if parent.conflict:
                out.conflict = True
            elif len(parent.candidates) == 1:
                out.candidates |= parent.candidates
            else:
                out.chain_failed = True

    if len(out.candidates) > 1:
        out.conflict = True
    return out


def resolve_kafka_cluster(
    facts: Any,
    *,
    cluster: str,
    namespace: str,
    kind: str,
    name: str,
    api_group: str = "",
    now: Any,
    identity_collector: str = IDENTITY_COLLECTOR,
) -> ClusterIdentity:
    """The Kafka cluster identity of one object, resolved from fresh facts of identity_collector.

    Never raises: malformed facts or arguments are ignored and leave the identity unresolved."""
    try:
        eval_time = _parse_time(now)
        fresh = _fresh_identity_facts(facts, identity_collector, eval_time)
        w = _walk(fresh, cluster, namespace, str(kind), name, api_group or "", set(), 0)
    except Exception:  # noqa: BLE001 - never raise
        # An exception can only come from input that is not well-formed, which is never "no identity".
        return ClusterIdentity(status=UNRESOLVED, reason=MALFORMED_IDENTITY)
    # Precedence: a conflict keeps its own reason when malformed evidence is present too; either way the object is
    # not resolved. Malformed evidence on the object or on any object of its owner chain wins over a candidate.
    if w.conflict:
        return ClusterIdentity(status=UNRESOLVED, reason=CONFLICTING_IDENTITY)
    if w.malformed:
        return ClusterIdentity(status=UNRESOLVED, reason=MALFORMED_IDENTITY)
    if len(w.candidates) == 1:
        return ClusterIdentity(
            status=RESOLVED,
            kafka_cluster=next(iter(w.candidates)),
            source=SOURCE_LABEL if w.label else SOURCE_OWNER_CHAIN,
        )
    return ClusterIdentity(
        status=UNRESOLVED, reason=OWNER_CHAIN_UNRESOLVED if w.chain_failed else NO_IDENTITY_EVIDENCE
    )
