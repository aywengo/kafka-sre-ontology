# kafka-sre-ontology

![RepoBeagle](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/aywengo/kafka-sre-ontology/repobeagle/badge.json)

Shared vocabulary of safety terms for Kafka SRE tooling.

Several tools in this project use the same safety words (read-only, mutating, destructive,
trust level, view-only) with different meanings. This repo defines each term once. Every other
repo keeps a mapping file that says how its own words relate to these terms. A small tool,
`ksre`, checks the files and reports where repositories disagree with the definitions ("drift").

This repo only defines terms and measures disagreement. It enforces nothing.

## The terms

The safety terms live in [`definitions/safety.yaml`](definitions/safety.yaml). They were accepted
on 2026-11-28 as version `0.1.0`. The verification terms live in
[`definitions/verification.yaml`](definitions/verification.yaml), version `0.4.0`.

| Id | Meaning |
| --- | --- |
| `ksre:action-class` | What one tool call or command can do to a system's state: `read`, `write` or `destructive`. |
| `ksre:forbidden-operation` | What no caller may do at any authority level, because it exposes credentials or runs arbitrary code. |
| `ksre:authority-level` | How far a caller may go without a person deciding: `observe`, `propose`, `act-with-approval`, `act-autonomously`. |
| `ksre:server-capability` | What a tool server or connection will do whoever calls it: `read-only` or `read-write`. |
| `ksre:gate-decision` | A gate's answer to one requested call before it runs: `allow`, `ask` or `deny`. |
| `ksre:tool` | One callable operation on one tool server, identified by the pair of server id and tool name. |
| `ksre:target` | What a call acts on, named precisely enough that an approval for one target cannot be used on another. |
| `ksre:verification-verdict` | The result of checking content, a config or a plan against deterministic rules: `pass`, `escalate`, `repair` or `block`. |
| `ksre:gate-context` | Where a verification result is used: `tool-execution` or `proposal`. |
| `ksre:verifier-failure-mode` | Why a verification could not produce a trustworthy result: `unknown-schema-or-version`, `malformed-reply`, `timeout` or `verifier-unreachable`. |
| `ksre:claim-evidence-status` | How well one claim is supported: `observed`, `cited`, `inferred` or `unverified`. It is never a verdict. |
| `ksre:violation-category` | The kind of problem a violation reports, such as `unsatisfiable-config` or `forbidden-operation`. |

Each term has members, numbered rules (`R1`, `R2`, ...) and explicit relations between terms.
Inside a term, a reference to one of its own members or rules uses the last segment of the id
(`act-with-approval`, `R2`), never the label. A reference to another term, or to a member of
another term, uses the full id (`ksre:action-class`, `ksre:action-class/write`).

## Install

You need Python 3.11 or later and [uv](https://docs.astral.sh/uv/). `ksre drift` also needs
`node` on your `PATH` (CI runs 22) if a consumer uses the `js-classifier` or `js-gate` adapter.

```sh
uv sync
uv run ksre --help
```

## Validate

```sh
uv run ksre validate --definitions definitions/
uv run ksre validate --definitions definitions/ --operational operational/
uv run ksre validate --definitions definitions/ --operational operational/ --conformance conformance/
uv run ksre validate --definitions definitions/ --mappings path/to/mappings/
```

`--definitions` takes a file or a directory of `.yaml` files. `--operational` takes an operational
model file or directory (`operational/ownership.yaml`, `operational/collectors.yaml`, `operational/actions.yaml`, `operational/causal.yaml`, `operational/config_invariants.yaml`). `--conformance`
takes a parity fixture file or a directory of them (`conformance/parity.yaml`). `--mappings`
takes a directory of mapping files. The command checks the files against the JSON Schemas in
[`schema/`](schema/), then checks what a schema cannot:

- every term, member and rule id is unique;
- every entry of a term's `ordered` list and every `member` in `requires` is a member of that term;
- a `table` names its `rows` and `columns` terms by full id; every row key is a member of the rows
  term, every column key a member of the columns term, every cell a member of the term that owns
  the table, and every row member crossed with every column member has a cell;
- every full id that points at another term (`requires[].max_action_class`,
  `open_questions[].about`) names an existing term, member or rule;
- every mapping row names an existing term, and an existing member, field or rule of it;
- every operational resource tier and parent resource resolves, with no cycles in parent chains;
- every invariant targets a valid resource and names a valid redirect target;
- every diagnostic collector specifies `ksre:action-class/read` and excludes credential access;
- every action satisfies safety invariants (reversibility vs action class, destructive actions require human approval, required collectors and invariants resolve);
- every causal DAG edge points to valid nodes, edge collectors resolve, and the fault propagation graph contains no cycles;
- every conditional fact's evidence reference resolves to a known collector;
- every config invariant has a unique id, a category that is a member of `ksre:violation-category`,
  verdict words that are members of `ksre:verification-verdict` and gate-context keys that are
  members of `ksre:gate-context`;
- every config invariant has at least one `violation` and one `no-violation` example, and every
  example evaluates to its `expect`;
- every parity case has a unique id, known verdict, failure-mode and claim-status words, and sorted
  expected violation codes that are all known, and every case runs through `ksre.parity.check_case`
  and gets the result it expects. Config cases run with the config-invariant rules supplied through
  `--operational`, and with the shipped rules when that input has none;
- no mapping key is repeated in any input file. A repeated key is reported as a problem.

It exits 0 when everything is clean, and 2 with one line per problem otherwise.

## Operational models

The `operational/` directory contains machine-checkable models of control loops and diagnostic intent:

- [`operational/ownership.yaml`](operational/ownership.yaml): Maps resource ownership tiers (Git desired
  state -> GitOps controller -> Strimzi CR -> operator-managed resource) and mutation invariants (e.g.
  operator-managed CA secrets must never be patched live; Argo CD-synced CRs redirect live mutations to Git).
  It also registers the two broker workload kinds, described below.
- [`operational/collectors.yaml`](operational/collectors.yaml): Capability-scoped read-only diagnostic
  collector contracts that forbid credential access and cross-namespace reads by construction.
- [`operational/actions.yaml`](operational/actions.yaml): High-risk operational action taxonomy specifying
  action classes, blast radius (`pod`, `broker`, `topic`, `cluster`), reversibility, human approval
  requirements, and required diagnostic collectors.
- [`operational/causal.yaml`](operational/causal.yaml): Directed acyclic fault-propagation graph linking visible
  symptoms through intermediate states to root causes, paired with verification collectors and prohibited premature
  remediation actions.
- [`operational/config_invariants.yaml`](operational/config_invariants.yaml): Rules over a proposed Kafka config,
  facts about its target and the flags of a proposed command. Each rule has a violation code, a category, a
  verdict for each gate context, an explanation, a remediation and examples that `ksre validate` runs.

#### StatefulSet and StrimziPodSet

The ownership model registers two workload kinds of a Strimzi-managed broker, each with its own resource
and redirect invariant:

| Resource | Kind (API group) | Invariant | Prohibited verbs | Redirect target |
| --- | --- | --- | --- | --- |
| `ksre:resource/broker-statefulset` | `StatefulSet` (`apps`) | `R4` | `delete`, `patch`, `edit`, `scale`, `apply`, `replace`, `set`, `rollout`, `update`, `deletecollection` | `ksre:resource/strimzi-kafka-cr` |
| `ksre:resource/broker-strimzipodset` | `StrimziPodSet` (`core.strimzi.io`) | `R5` | the same ten | the observed parent (`KafkaNodePool` or `Kafka`) |

Both invariants are `deny_and_redirect_to_cr`: the Cluster Operator reverts or fights a live change, so the
change belongs in the owning Strimzi custom resource. `update` and `deletecollection` are API verbs, not
kubectl subcommands, so they have no `kubectl ...` string in `prohibited_actions`. `annotate` and `label`
are not prohibited, because the `strimzi.io/manual-rolling-update` annotation is the supported way to ask
for a rolling restart. `rollout status` and `rollout history` are reads. The bare verb `rollout` and
`rollout restart` are the mutation. A caller of `operation_rule` passes the subcommand in `verb`
(`rollout status`, `rollout history`, `rollout restart`). `kubectl rollout status` and
`kubectl rollout history` are not prohibited; `kubectl rollout restart` is. A namespace option between
`rollout` and the subcommand (`-n` or `--namespace`) is not the subcommand, so `kubectl rollout -n kafka status`
is the same read. A bare `verb` of `rollout` does not discard a `status` or `history` subcommand stated in
the action. An action that does not state one of those reads, or that states one only after some other
option, stays the mutating form.

R5's catalog names the `KafkaNodePool` resource. `resolve_ownership` uses the observed parent instead:
a `KafkaNodePool` redirects to `ksre:resource/strimzi-nodepool-cr`, and a `Kafka` or `KafkaCluster`
(a cluster without node pools, whose `StrimziPodSet` is owned by the `Kafka` resource directly) redirects
to `ksre:resource/strimzi-kafka-cr`. `operation_rule` takes that parent as `parent_kind` and, when the
caller has observed one, its API group as `parent_api_group`. Both registered destinations belong to
`kafka.strimzi.io`. A stated parent group that conflicts with the group registered for the destination keeps
the prohibition and withholds the specific redirect. When the child reference omits the group, a group
stated on a matched parent fact is that parent's group and selects the destination the same way. When the
group is absent on the reference and on every matched parent fact, the kind-based redirect stays. With no
parent evidence the specific redirect is withheld rather than naming a node pool that may not exist. The
registry lists the node pool beside the Kafka resource, not above it: both have the GitOps application as
their parent.

A resource may set `requires_reconciler_evidence: true`. It is then matched only when fresh evidence
observes a reconciling controller equal to `reconciled_by`, and `resolve_ownership` returns
`ownership_unresolved` with the reason `missing_reconciler_evidence` otherwise (an observed controller that
differs is still `conflicting_reconciliation`). A registered resource is the matched resource only when its kind equals the target kind and its API group
is compatible with the group that the target and its facts state. A fact that names, in
`ownership_observation.owned_live_resource`, a resource that fails this gives `ownership_unresolved` with the
reason `resource_kind_mismatch`; the kind-only fallback that finds no compatible resource stays
`unregistered_resource`. One rule covers a wrong API group, in `resolve_ownership` and in `operation_rule`
alike: the kind must match, and when no registered resource of that kind has a compatible group (whether
the operation, the facts or both state the incompatible one), a resource of that kind is still matched if
one of its invariants prohibits the verb with the groups ignored. The prohibition and its redirect then
stand, and every reconciler rule still applies afterwards (`requires_reconciler_evidence`,
`conflicting_reconciliation`). A fact that names, in `owned_live_resource`, a resource of another kind does not end the match: the kind-based candidates are consulted, and a resource of the target's kind whose invariant prohibits the verb is matched so the prohibition stands (a verb nothing prohibits stays `resource_kind_mismatch`). On the wrong-group path, when several resources of the kind prohibit the verb the first in document order is taken, in both functions. A verb that no invariant prohibits never becomes `permitted` through a wrong
group: it stays `unregistered`, `unregistered_resource` or `resource_kind_mismatch`. A wrong group can
therefore lead only to a block or a hold, never to a permit. (The earlier step that matches facts to the
target is unchanged, so facts of another group than the target's give `no_evidence_for_target` as before.) The flag needs a non-empty `reconciled_by`. `StatefulSet` has
it because the operator managed brokers with a StatefulSet only before StrimziPodSets, and any other
workload of that kind belongs to someone else, so the kind alone proves nothing. `StrimziPodSet` does not
have it: the kind is the operator's own.

`ksre.ownership.operation_rule(ownership_doc=None, *, verb, resource_kind, api_group="", reconciling_controller=None, parent_kind=None, parent_api_group=None)`
answers from the model alone what the invariants say about one live operation on a workload.
`reconciling_controller` is the reconciler that fresh ownership evidence observes for it. It returns an
`OperationRule` whose `status` is `prohibited` (with `resource`, `invariant`, `on_violation` and
`redirect_target`), `permitted`, `unresolved` or `unregistered`. The kind is matched without regard to case,
an empty `api_group` matches any group and a stated group that differs does not match, except as the wrong-group
rule above says. The observed reconciler is stripped of surrounding white space before it is compared, as in
`resolve_ownership`. After the match, the
status is `unresolved` (with `resource` and a `reason`) when the resource has `requires_reconciler_evidence`
and no reconciler is given, or a value that is not a string, or the given reconciler differs from the
resource's `reconciled_by` (`conflicting_reconciliation`, the rule of `resolve_ownership`); the reason is
`missing_reconciler_evidence` otherwise. Only then are the invariants consulted. When several resources
match, `prohibited` wins, then `unresolved`. An input that is not understood (including an empty verb) is
`unregistered`; the function never raises. `permitted` means only that no ownership invariant prohibits the
operation; it is not a decision that the call may run.

`resolve_ownership` checks the invariants before the Kafka cluster identity: when an invariant prohibits
the operation, the prohibition is returned as it is, and `conflicting_cluster_identity` (or `malformed_cluster_identity`, for identity evidence that is present but not well-formed) is returned only for
an operation that nothing prohibits.

The eight config-invariant rules (the code is `ksre:config-invariant/<name>`; the categories are `ksre:violation-category/<name>`):

| Code | Category | `tool-execution` | `proposal` |
| --- | --- | --- | --- |
| `min-isr-exceeds-replication-factor` | `unsatisfiable-config` | `block` | `repair` |
| `min-isr-equals-replication-factor` | `availability-risk` | `escalate` | `escalate` |
| `replication-throttle-rate-zero` | `dangerous-default` | `block` | `repair` |
| `unclean-leader-election-enabled` | `dangerous-default` | `escalate` | `escalate` |
| `zookeeper-config-in-kraft-mode` | `deprecated-or-removed` | `block` | `repair` |
| `zookeeper-flag-in-kraft-mode` | `deprecated-or-removed` | `block` | `repair` |
| `kraft-process-roles-in-zookeeper-mode` | `version-mismatch` | `block` | `repair` |
| `strimzi-removed-api-version` | `version-mismatch` | `block` | `repair` |

The `process.roles` rule fires only for a non-empty value: the Apache Kafka documentation leaves
`process.roles` undefined or empty for ZooKeeper clusters, so an empty one is valid there. The
Strimzi rule fires only when the target does not serve the old API version.

A rule reads `config` (proposed values), `context` (facts about the target, such as `kraft_mode`,
`strimzi_api_version` and the boolean `strimzi_api_version_served`, which says whether the custom
resource definition installed on the target serves that version for the kind of the resource) and
`flags` (command-line flags). Each condition is true, false or unknown.
A rule that is unknown is reported as `ksre:violation-category/missing-precondition`, never as a pass.

### Kafka cluster identity

Two Kafka clusters can run in one namespace, so an action on a broker Pod binds its evidence to the
Kafka cluster the Pod belongs to. An action opts in with `target_binding.cluster_identity` in
[`operational/actions.yaml`](operational/actions.yaml); `ksre:action/restart-broker` does. The
declaration names the label (`strimzi.io/cluster`), the fallback (`owner-chain`), the
`identity_collector` and the `bound_collectors`. `ksre validate` checks that each of those collectors
emits `ksre:telemetry/kafka-cluster-identity` and that the identity collector is a required collector
of the action.

The identity is observed, never taken from the caller. It is the value of the `strimzi.io/cluster`
label on the Pod, which `ksre:collector/inspect-resource-ownership` reports as
`ownership_observation.kafka_cluster`. When the label is not on the object, the identity is that of its
owner, followed through `ownership_observation.parent_reference` for at most four links. In Strimzi a
broker Pod is owned by a `StrimziPodSet`, which is owned by a `KafkaNodePool` (or by the `Kafka`
resource when there is no node pool); a `KafkaNodePool` carries the label instead of an owner, and the
label value is the name of the `Kafka` resource. An object of kind `Kafka` or `KafkaCluster` (kind compared after trimming white space,
case-insensitively, API group empty or `kafka.strimzi.io`) is its own identity: its name. Older operators used a `StatefulSet` owned by `Kafka`.
A usable Kafka cluster name (`ksre.identity.is_cluster_name`) is, exactly as given and without stripping, a DNS-1123 subdomain: 1 to 253 characters in dot-separated labels of lower-case ASCII letters, digits and `-`, each label starting and ending with a letter or digit. A label, a stated `kafka_cluster`, or the name of a `Kafka` object or parent that is not one is never "another cluster". Identity evidence that is present but not well-formed (such a name, a `parent_reference` that is not an object, with a missing or non-string `kind` or `name`, or an `api_group`, `namespace` or `cluster` that is not a string), or an `ownership_observation` that is present but not an object, on an object or on any object of its owner chain makes the identity of that object not established, with the reason `malformed_identity`; a conflict keeps its own reason when both hold. `ksre.identity.resolve_kafka_cluster` resolves this from fresh facts of the identity collector. Evidence
that points at two Kafka clusters (a label that disagrees with the chain, two labels, two parents, a
parent in another namespace) is a conflict, not a choice. Two parent references that name the same
object (the same cluster, namespace, kind and name) are one parent even when only one of them carries a
`uid` or an `api_group`; they conflict only when both state a `uid` and the values differ, or both state
an API group and the groups differ. The restart-broker gate walks that same canonical parent, so two
references to one `StrimziPodSet`, only one of which states the API group, stay one parent when another
object of that name exists in a different API group. Swapping those two references does not change the
verdict. A cycle or an over-long chain yields no identity from the chain
(`owner_chain_unresolved`); a label on the object can still resolve it.

`restart-broker` binds three collectors: `inspect-isr-status`, `inspect-broker-health` and
`inspect-resource-ownership`. One rule decides what happens to a fact of a bound collector other than the
identity collector, in the target's Kubernetes cluster and namespace. Let K be the identity of the target
Pod. The fact carries identity claims:

- the observed claim: the identity `resolve_kafka_cluster` gives for the object the fact is about (its own
  `target`), which is a cluster, conflicting, or nothing;
- the stated claims: `kafka_cluster` at the top level, `target.kafka_cluster`, and the name of a `target`
  of kind `Kafka` or `KafkaCluster` (kind compared after trimming white space, case-insensitively, API group empty or
  `kafka.strimzi.io`). Each value present is one claim, and the claims may disagree.

| Outcome | When | Effect |
| --- | --- | --- |
| Binds | There is at least one claim, none is malformed, the observed identity is neither conflicting nor malformed, and every claim is K. | The fact is evaluated and counts as evidence of its collector. |
| Ignored | No claim is K, none is malformed, the observed identity is neither conflicting nor malformed, and either the object is observed and resolves to another cluster, or the object is not observed and the stated claims all name the same one cluster. | One line in `rejected_evidence`; nothing else. |
| Not established | Everything else: no claim at all, a conflicting observed identity, a malformed claim or malformed identity evidence (a `kafka_cluster` that is not a usable cluster name, a `Kafka` target whose kind, group or name is not usable, or evidence of the object or of its owner chain that is malformed), any disagreement in which one claim is K (a fact that states K for an object observed in another cluster, or another cluster for an object observed in K), or stated claims that disagree with each other on an object that is not observed. | Not evaluated and not counted; one line in `rejected_evidence` that says which problem it is, and an unverified check (below). |

So the health fact of the target Pod binds through the Pod's own identity with no new field; a fact about
another object binds when that object resolves to K, or when it is not observed and states K. Evidence
that is positively for another Kafka cluster is ignored. Ownership evidence used for the target or for an
object on its owner chain follows this same rule: the label or the owner and each cluster the fact states
must all be K, and a disagreement leaves that evidence unestablished. Other ownership evidence, about an
object that is not the target and not on its owner chain, binds only when the object it describes resolves
to K, and is otherwise ignored.

Evidence that is not established adds an `unverified_checks` entry that names the collector and says it
could concern the target's Kafka cluster, so the result is never `ready_for_execution` while it is present
(`pending_gateway_verification`, or `blocked_precondition` with the unverified check when another
precondition failed; when a required collector is left with no bound evidence, the same sentence is added
to `missing_preconditions` of `preconditions_unmet`). Ownership evidence about unrelated objects is not an
input of any precondition and adds no such entry. The decision does not depend on the order of the facts.
An action without a `target_binding`, and a collector the action does not list as bound, keep their
earlier scope filtering.

The `kafka_cluster` a collector states on evidence is its own observation, the `strimzi.io/cluster`
label of the object the evidence is about or the Kafka cluster it queried, never a value taken from the
request. The schema allows it on a fact and on a fact's `target`.

The evidence of those three collectors for another Kafka cluster in the same namespace is therefore
ignored like any out-of-scope fact: it never verifies and never blocks, and evidence for the same cluster
binds beside it.
A declared `target.kafka_cluster` must equal the observed identity. When the identity is unresolved,
conflicting or contradicted by the declared value, the result is `preconditions_unmet` with one
`missing_preconditions` entry and nothing binds: `missing-precondition` in the verdict, never
`precondition-failed`. A `target_binding` member that is not the documented shape fails closed the same
way. When the identity is established, the identity precondition sentence of the action document is added
to `verified_preconditions`.

`ActionEvaluationResult` carries three more fields for such an action: `target_kafka_cluster`,
`cluster_identity_source` (`label` or `owner-chain`) and `rejected_evidence`, a sorted list of lines
that name the collector and the Kafka cluster names that did not bind. `ksre.ownership.resolve_ownership`
returns `ownership_unresolved` with the reason `conflicting_cluster_identity` (or `malformed_cluster_identity`) for a target whose
evidence conflicts this way, unless an ownership invariant prohibits the operation: a conflict never hides
a prohibition. Malformed ownership evidence of the target's facts (an `ownership_observation` that is not an object, a `parent_reference` that is not well-formed, a string field that is not a string) is never read and never raises: a prohibited operation still returns its prohibition and redirect when the match and the reconciler rules do not depend on the malformed field (otherwise the result is the hold those rules give, for example `missing_reconciler_evidence` for a `StatefulSet` whose only reconciler evidence is malformed), any other operation is `ownership_unresolved` with `malformed_cluster_identity`, and an unexpected error, such as a request that cannot be read, fails closed with `evidence_unreadable`. An `applies_when` that is not an object is malformed evidence too, and an entry of `facts` that is not an object is not a fact and is dropped.

### Evidence fields the evaluators read

A parity `action` case, and a caller of `evaluate_action_preconditions`, supplies evidence in these
fields. For these two actions the evaluators read no others. Every fact also carries `target` (`cluster`, `namespace`, `kind`,
`name`), `evidence_ref.collector_id`, `observed_at` and `max_age_seconds`.

| Action | Collector | Fields | Decides |
| --- | --- | --- | --- |
| `restart-broker` | `inspect-isr-status` | `urp_count` or `under_replicated_partitions` (number) | URP is 0 (verified), above 0 (failed), or values disagree (unverified) |
| | `inspect-broker-health`, fact of the target Pod | `containers_ready`, `ready` or `pod_ready` (boolean), or `ready_containers` with `total_containers`; `phase` or `pod_phase` | Running with all containers ready |
| | `inspect-broker-health`, peers and cluster | `other_brokers_restarting` or `other_broker_restarting`, `cluster_brokers_healthy`, `cluster_healthy`, `all_brokers_healthy` or `healthy_peers` (boolean), `restarting_brokers` (names); on a fact of another Pod: `restarting`, `phase`, `degraded`, `ready`, `containers_ready` | No other broker is restarting or degraded |
| | `inspect-resource-ownership` | `ownership_observation.kafka_cluster`, `ownership_observation.parent_reference` | Kafka cluster identity of an object |
| | the three above | `kafka_cluster` (top level or in `target`) | The Kafka cluster the fact states (see the binding rule) |
| `delete-broker-pvc` | `inspect-storage-status` | `broker_id` or `target_broker_id`, `kafka_cluster` or `cluster_name` (on the fact, its `target`, `facts` or `payload`), for the PVC named like the target | PVC to broker to Kafka cluster binding |
| | `inspect-isr-status` | `kafka_cluster`, `urp_count` or `under_replicated_partitions`; `complete_partition_inventory` (true), `target_broker_id`, `hosted_partition_count`, `healthy_surviving_brokers`, `partitions` (`topic`, `partition`, `replicas`, `isr`, `offline`) | URP is 0; every partition on the broker has a surviving in-sync replica |
| | `inspect-broker-health` | `broker_id`, `kafka_cluster`, `decommissioned` (boolean) | The broker was decommissioned or replaced |

For `delete-broker-pvc` the target itself carries `kafka_cluster` and `broker_id`.

### Verdict of an action evaluation

`ksre.actions.action_verdict(result, gate_context, *, bundle_digest=None)` turns an
`ActionEvaluationResult` into a verdict payload that passes `check_payload`. It never raises. The
mapping is the rule `ksre:violation-category/R8`. Only `ready_for_execution` is a `pass`, and the
status is not trusted alone: `pass` and `approval-required` need empty `failed_preconditions`,
`missing_preconditions` and `unverified_checks` (and no write authority for `pass`), and
`precondition-failed` with `observed` needs a listed failed precondition; otherwise the result is
`missing-precondition`. `escalate` for approval is in both gate contexts; `block` and `repair` are for
`tool-execution` and `proposal`.

| Result | Violations | Verdict | `claim_status` |
| --- | --- | --- | --- |
| `ready_for_execution` | none | `pass` | `observed` |
| `requires_approval`, `approval_mismatch`, `approval_expired` | `approval-required` | `escalate` | `observed` |
| `blocked_precondition`, `failure_basis` `observed-evidence` | `precondition-failed` | `block` / `repair` | `observed` |
| the same, with `unverified_checks` | `precondition-failed`, `missing-precondition` | `block` / `repair` | `unverified` |
| `blocked_precondition`, basis `target-shape`, any other or empty basis | `missing-precondition` | `block` / `repair` | `unverified` |
| `blocked_precondition`, basis `ownership-invariant`; `blocked_by_ownership` | `ownership-violation`, no redirect | `block` in both | not set |
| `preconditions_unmet`, `pending_gateway_verification`, `pending_verification`, any other status, not a result | `missing-precondition` | `block` / `repair` | `unverified` |

The three approval statuses are returned only after every deterministic precondition was verified and
ownership was cleared, so `approval-required` means a person must still approve: the approval is absent,
or does not match the action, its target, its plan revision or its verified preconditions, or has expired.
An approval that could not be checked (the gateway has not verified it, or the call has no plan revision)
is `pending_gateway_verification`, which is `missing-precondition` (R4), not `approval-required`. On a
supplied record, attestation is checked before expiry and before a mismatch, so a record that is both
unverified and expired, or both unverified and mismatched, is still `missing-precondition`. A
precondition that could not be checked stays `missing-precondition`. `ActionEvaluationResult.failure_basis` is set only
on `blocked_precondition` (`target-shape`, `ownership-invariant` or `observed-evidence`); without a
stated basis a failure is never `precondition-failed`. For `ksre:action/patch-gitops-managed-cr`, R3 is
recorded from fresh evidence only when `gitops_managed` or `argo_synced` is set on a fact that names the
exact target and comes from `ksre:collector/inspect-argocd-sync-drift`. The API group the caller states
is kept. When the caller omits it, the comparison uses the registered group `kafka.strimzi.io`. A fresh
GitOps observation of another Kafka custom resource, whether another name in the same namespace or the
same name in another API group, does not record it, and the result stays `missing-precondition`. Violation messages are fixed sentences and carry
no evidence values.

Programmatic evaluation helpers:
- `ksre.ownership.resolve_ownership`: Evaluates proposed live actions against conditional fact records and ownership invariants.
- `ksre.actions.evaluate_action_preconditions`: Pure deterministic gate evaluating precondition freshness, ownership invariants, and approval requirements.
- `ksre.identity.resolve_kafka_cluster`: Resolves the Kafka cluster identity of an object from its label or owner chain. See "Kafka cluster identity".
- `ksre.actions.action_verdict(result, gate_context)`: Maps the result of `evaluate_action_preconditions` to a verdict payload. See "Verdict of an action evaluation".
- `ksre.causal.plan_diagnostic_investigation`: Pure deterministic diagnostic planner mapping an observed symptom to root-cause investigation paths, ordered collectors, and premature actions to avoid.
- `ksre.config_invariants.evaluate_config`: Evaluates every config-invariant rule over `config`, `context` and `flags` for a gate context and returns a verdict payload. `evaluate_rule` evaluates one rule; `load_rules` loads them.
- `ksre.verdicts`: `strictest`, `apply_judge`, `check_payload`, `resolve_reply`, `fail_closed`, `operation_verdict` and `known_violation_codes`. See "Verification verdicts".
- `ksre.parity`: The reference runner for the parity fixtures. See "Parity fixtures".
- `ksre.bundle`: The contract bundle digest. See "Pin the contract".

## Verification verdicts

A verification checks content, a config or a plan, and returns a payload with exactly one verdict.
The verdicts, from least to most strict:

| Verdict | Meaning |
| --- | --- |
| `pass` | Every deterministic check passed. There is nothing to confirm. |
| `escalate` | No hard rule is broken, but a deterministic rule or a secondary review found a risk that a person must weigh. |
| `repair` | A deterministic check failed in a way the author can fix. The result is returned with structured feedback and the author tries again. |
| `block` | A hard invariant or a forbidden operation. It is not retried as it is, and no approval lifts it. |

When several findings apply, the verdict is the strictest of them.

A result is used in one of two gate contexts. `tool-execution` decides whether a tool call or a
command runs. `proposal` is prose or a config shown to a person or submitted for review; nothing runs
because of it. The gate context is a property of where the result is used, not of the transport that
carried the request. A missing or unknown gate context is handled as `tool-execution`.

A claim has one evidence status: `observed`, `cited`, `inferred` or `unverified`. `unverified` is a
status of a claim and is never a verdict. A reply that uses it as a verdict is malformed. A result
that contains an unverified claim, or whose `claim_status` is `unverified`, is at least `repair` on a
proposal and `block` on `tool-execution`. It is never `pass` or `escalate`.

When the verification itself fails, the failure mode decides the verdict:

| Failure mode | `tool-execution` | `proposal` |
| --- | --- | --- |
| `unknown-schema-or-version` | `block` | `repair` |
| `malformed-reply` | `block` | `repair` |
| `timeout` | `block` | `repair` |
| `verifier-unreachable` | `block` | `repair` |

On a proposal, a `malformed-reply`, a `timeout` and a `verifier-unreachable` also quarantine the
content: its claims are `unverified`, and it is not presented as checked or used as the basis of an
action until a verifier run completes. A config check that cannot be evaluated because an input is
absent or unreadable is reported as `ksre:violation-category/missing-precondition`: `block` on
`tool-execution`, `repair` on `proposal`, and never `pass`. A result that carries that code has
`claim_status` `unverified`, or it is a malformed reply.

Three categories draw the line around a precondition. `missing-precondition` means the precondition
was not available to evaluate. `ksre:violation-category/precondition-failed` means it was evaluated
and did not hold: `block` on `tool-execution`, `repair` on `proposal`, and never `pass`. Its
`claim_status` is `observed` when it was evaluated against observed evidence, or `unverified` when
the same result is unverified for another reason (for example a `missing-precondition` beside it); it
is never absent, `cited` or `inferred`, or the reply is malformed. `ksre:violation-category/approval-required`
means every deterministic precondition was evaluated and held, and a person still has to confirm the
action: at least `escalate` in both gate contexts. It is never reported in place of or beside
`missing-precondition` or `precondition-failed` (a reply that does is malformed), and its `claim_status`
is `observed`, or `unverified` for another reason, never absent, `cited` or `inferred`. When results are
combined, `approval-required` is left out beside `missing-precondition` or `precondition-failed`;
`unverified` still wins, and otherwise the `observed` status of a `precondition-failed` or
`approval-required` member carries over.

The codes `verifier-failure` and `unknown-schema-or-version` describe a failed verification, so they
are valid only in a failure payload. A result that carries one names its failure mode
(`verifier-failure` goes with `malformed-reply`, `timeout` or `verifier-unreachable`, and
`unknown-schema-or-version` with the mode of the same name), is `unverified`, has the verdict of the
table or a stricter one, and has the quarantine flag the mode and the gate context require. It may
carry other violations as well, and the verdict must then also satisfy them.

A secondary probabilistic judge may annotate any result, and may change `pass` to `escalate`. It never
lowers `block` or `repair`, never turns `escalate` into `pass`, and never sets `repair` or `block`.

A forbidden operation, such as reading a Secret, is `block` in every gate context, even when an
ownership redirect also matches. The redirect is not offered as a repair, and the result carries no
`redirect_target`.

A failed verification never lowers a block that was established without the verifier. When results
for the same content in the same gate context are combined, the verdict is the strictest, the
violations are joined, and an `unverified` claim status and a quarantine carry over. A forbidden
operation beside a `malformed-reply`, a `timeout` or an unreachable verifier is therefore `block`, on a
proposal too. `ksre.verdicts.combine_results(*payloads)` does this; a member that is not a valid
payload, or members from different gate contexts, fail closed as `malformed-reply`.

A violation has a `code` and a `category`. The code is the full id of a config-invariant rule, and
then the category is the one that rule declares; or the code is the full id of a category, and then
the code and the category are the same id. Any other code is unknown, and a reply that carries one is
malformed.

```json
{
  "contract_version": "0.4.0",
  "gate_context": "proposal",
  "deterministic_verdict": "repair",
  "verdict": "repair",
  "violations": [
    {
      "code": "ksre:config-invariant/min-isr-exceeds-replication-factor",
      "category": "ksre:violation-category/unsatisfiable-config",
      "rule": "ksre:config-invariant/min-isr-exceeds-replication-factor"
    }
  ]
}
```

The payload is described by [`schema/verdict.schema.json`](schema/verdict.schema.json). The helpers:

- `ksre.verdicts.check_payload(payload)` checks a payload and says which failure mode it is.
- `ksre.verdicts.resolve_reply(reply, gate_context)` keeps a valid reply for that gate context and
  returns the fail-closed payload for anything else. It never raises and never returns `pass` for an
  invalid reply.
- `ksre.verdicts.fail_closed(failure_mode, gate_context)` builds the payload for a failure.
- `ksre.verdicts.combine_results(*payloads)` combines results for the same content and gate context.
- `ksre.verdicts.operation_verdict(...)` applies the forbidden-operation precedence to one operation.
- `ksre.verdicts.strictest` and `ksre.verdicts.apply_judge` apply the ordering and the judge rule.
- `ksre.config_invariants.evaluate_config(inputs, gate_context)` returns the payload for a config.

## Pin the contract

A consumer pins a ksre `0.4.x` release and the SHA-256 digest of the contract bundle. The digest is
in [`contract-manifest.json`](contract-manifest.json), next to the list of files and their hashes.
The bundle is every `.yaml` or `.yml` file under `definitions/`, `operational/` and `conformance/`,
and every `.json` file under `schema/`, at any depth. A path with a part that starts with a dot (a
hidden file or a hidden directory), the manifest and this README are not part of it. Each file is hashed after
CRLF is replaced with LF, and the digest is the SHA-256 of one line `<file hash>  <path>` per file,
sorted by path. An installed wheel carries the same files and the manifest, so it gives the same
digest.

```sh
uv run ksre bundle            # print the digest of the files
uv run ksre bundle --check    # exit 0 when contract-manifest.json matches the files, 2 otherwise
uv run ksre bundle --write    # regenerate contract-manifest.json
```

A consumer that pinned `0.3.x` moves to `0.4.x`. A consumer that pinned `0.2.0` also moves to `0.4.x`,
because `0.2.0` has no verdict contract. A reply
whose `contract_version` is a well-formed `N.N.N` that is not `0.4.x`, or that has no `bundle_digest`
or a different one when a digest is pinned, is handled as `unknown-schema-or-version`. A reply whose
`contract_version` is missing or ill-formed (for example `0.4.01`) is a `malformed-reply`.

The helper functions (`evaluate_config`, `operation_verdict` and `fail_closed`) stamp every payload
with `bundle_digest`, the digest of the bundle this package ships with, read from the committed
manifest; each takes a `bundle_digest=` keyword to give another one. A verifier written in another
language stamps the digest of the bundle it runs with on every payload it returns. A consumer that
pins a digest passes it as `expected_digest` to `resolve_reply`, and a reply without the field, or
with another digest, is then handled as `unknown-schema-or-version`. `resolve_reply` stamps the
fail-closed payload it generates with the pinned digest, so resolving a result again with the same
pin returns the same result. A consumer that pins no digest passes none, and the field is not compared.

Any change to a file under `definitions/`, `operational/`, `schema/` or `conformance/` changes the
digest. Run `ksre bundle --write` in the same change.

## Parity fixtures

[`conformance/parity.yaml`](conformance/parity.yaml) holds shared cases: an input, a gate context, and
the verdict and violation codes every transport of a verifier must return for it. A case is keyed by
gate context and never by transport. Every transport of a verifier and every harness hook runs the
same cases and must get the same verdict and the same violation codes. A case is one of six kinds:
`config`, `verifier-reply`, `operation`, `judge`, `action` or `ownership`. The shape is in
[`schema/parity.schema.json`](schema/parity.schema.json).

`ksre.parity` is the reference runner. `load_cases()` reads the cases, `run_case(case)` returns what
the helpers produce, and `check_case(case)` returns the differences from what the case expects.

An `action` case has the input `action` (an action id), `facts` (a list of fact objects) and `now`
(an RFC 3339 string), and optionally `target`, `approval`, `ownership` (objects) and `plan_revision`
(a string). The runner calls `evaluate_action_preconditions` on the shipped actions model and maps the
result with `action_verdict`.

An `ownership` case has the input `verb`, `resource_kind` and optionally `api_group` and
`reconciling_controller` (strings): a live operation on a workload, where `reconciling_controller` is the
reconciler that fresh ownership evidence observes for it. The runner looks it up with `operation_rule` in
the shipped ownership invariants. A prohibited operation is
mapped with `operation_verdict` (a `deny_and_redirect_*` word is `repair` with the redirect target,
`block_destructive` is `block`), a permitted one is `pass` (no invariant prohibits it), and a kind or group the model does not register, or
a workload that the evidence does not establish as operator-managed (`unresolved`: no reconciler for a kind
that requires one, or a different one), is `missing-precondition` (`block` on `tool-execution`, `repair` on `proposal`, claim unverified).

A case's `gate_context` is any string. A value that is not a member of `ksre:gate-context` is handled
as `tool-execution`, and the fixtures include such cases.

### How results are compared

- `verdict` and the sorted set of distinct `violation_codes` are always compared. The other keys of
  `expect` (`claim_status`, `quarantined`, `failure_mode`, `redirect_target`) are compared only when
  the case has them. `expect.claim_status` is `observed` or `unverified`.
- A `verifier-reply` case may carry an `operation` input, in the shape of an `operation` case. The
  runner combines the result of `operation_verdict` with the resolved reply and compares the
  combined result.
  A judge case compares only the `verdict`, or `rejected` when the action is refused.
- The checks of a reply run in this order, and the first that fails decides the failure mode: the
  reply is a mapping with a well-formed `contract_version` (else `malformed-reply`); the version is
  supported (else `unknown-schema-or-version`); the reply passes its schema (else `malformed-reply`);
  when a digest is pinned the reply carries the same one (else `unknown-schema-or-version`); every
  other rule (else `malformed-reply`).
- Numbers are read the same way in every language. Trimming removes space, tab, CR and LF only. An
  integer is a number with no fractional part and an absolute value of at most `9007199254740991`
  (so `3` and `3.0` are both 3, and `3.5`, NaN and infinities are not integers), or a string that
  after trimming is an optional sign and digits inside the same bound. A boolean is never an integer,
  and a larger magnitude is unknown and never compared. A boolean is a bool, or the string `true` or
  `false` in any letter case. A string is a trimmed string, or an integral number or a bool written as
  Kafka writes it (`3`, `true`).
- The `config` of an input holds effective values. To check a proposal against an existing topic,
  pass the `replication.factor` of that topic in `config` together with the proposed keys. An input
  of the wrong shape fails closed as a missing precondition. So does a `config` or `context` value
  that is not a string, a number or a boolean (null, a list or a mapping), whether or not a rule reads
  its key.
- Rules passed to `evaluate_config` that are not the shipped ones can produce violation codes that
  `check_payload` does not know. A payload with such a code is a `malformed-reply`.

## Related repositories

These repositories are the intended consumers of this contract:

- [kafka-sre-verifier-mcp](https://github.com/aywengo/kafka-sre-verifier-mcp): a stateless verifier
  service. It is intended to produce verdict payloads over its stdio and loopback HTTP transports
  and to evaluate configs against these rules.
- [kafka-sre-harness-local](https://github.com/aywengo/kafka-sre-harness-local): a local on-call
  harness. Its hooks are intended to apply the fail-closed rule per gate context.


## Write a mapping for your repo

The mapping file lives in your repo, next to the code it describes, not here. One row maps one
of your words to one term, and to a member, a field or a rule of it:

```yaml
repo: my-repo
commit: 1a2b3c4          # the commit you checked the rows against
definitions: 0.1.0       # the version of definitions/safety.yaml you mapped to
rows:
  - {term: action-class, member: read, local: "tool kind `safe`", relation: exact,
     enforced: code, where: "src/kinds.py:10", checked: source}
  - {term: action-class, member: [write, destructive], local: "tool kind `careful`", relation: broader}
  - {term: action-class, rule: R2, local: "a tool without a kind is `careful`", relation: exact}
  - {term: authority-level, member: null, local: null, relation: none, note: "No such concept here."}
  - {term: tool, field: [server, name], local: "`<server>.<tool>`", relation: exact}
```

Each row has `term`, exactly one of `member`, `field` or `rule` (a string, a list, or `null`),
`local` (your word, or `null`) and `relation`. `enforced`, `where`, `checked` and `note` are
optional. A row names its term, and that term's members and rules, by the last segment of the id
(`term: action-class`, `member: read`, `rule: R2`), and fields by their `name`. The relation kinds
are:

| Relation | Meaning |
| --- | --- |
| `exact` | Your word means this member and nothing else. |
| `broader` | Your word covers this member and at least one other. |
| `narrower` | Your word covers only part of this member. |
| `related` | Your word touches this member but is a different concept. |
| `none` | Your word has no counterpart here. Recorded so nobody maps it by guess. |

Check it with `ksre validate --definitions <this repo>/definitions --mappings <dir with your file>`.

## Report drift

`ksre drift` compares the action class each tool server declares for its tools with the verdict
each consumer passes on the same tools. Everything specific to your setup goes in a config file
that you keep outside this repo:

```yaml
declared:
  adapter: contract-yaml
  path: ./contracts                 # YAML files with `server`, `version` and `tools[]`
  server_aliases:                   # optional: two files that describe one server
    shop-admin: shop
class_map:                          # your declared words -> shared action classes
  safe: [read]
  careful: [write, destructive]
consumers:
  - name: my-gate
    adapter: js-classifier
    module: ./gate.mjs              # a JavaScript module
    function: verdictFor            # the exported function to call with each tool name
    tool_name: "{server_underscore}.{tool}"
    result_field: verdict           # the field of the returned object that holds the verdict
    verdict_map:                    # the consumer's verdict words -> shared action classes
      pass: [read]
      stop: [write, destructive]
pins:                               # optional
  - name: shop
    pinned: {contract: ./contracts/shop.yaml, pattern: '^v?(\d+\.\d+\.\d+)'}
    released: {file: ./shop/VERSION, pattern: '^v?(\d+\.\d+\.\d+)'}
```

Relative paths are relative to the config file. In `tool_name`, `{server}` is the server id,
`{server_underscore}` is the server id with hyphens turned into underscores, and `{tool}` is the
tool name. The classifier runs once, in one `node` process, for the whole tool list.

A tool with no `class` is treated as `destructive` and listed as undeclared
(rule `ksre:action-class/R2`). A tool is identified by the pair of server id and tool name.

```sh
uv run ksre drift --config path/to/drift.config.yaml          # plain text
uv run ksre drift --config path/to/drift.config.yaml --json   # the same, as JSON
```

With D the declared classes and C the consumer's verdict classes for one tool, and strictness
`read` < `write` < `destructive`, the consumer is **less strict** when max(C) < min(D),
**stricter** when min(C) > max(D), and otherwise they **agree**. The report shows a count for each
pair of declared word and verdict word, the less-strict tools, the stricter tools by server, the
undeclared tools and the pins whose versions differ.

`ksre drift` exits 0 when no tool or gate decision is less strict, 1 when at least one is, and 2 on
a config or input error. Stricter tools, stricter gate decisions and pin mismatches are reported but
do not change the exit code.

### Check a gate

A `js-gate` consumer is asked for a decision on probe commands and probe tool calls, at each of its
levels, and the answers are compared with the ontology. The consumer adds `probes` to the config:

```yaml
probes:
  - reference: forbidden-operations   # sets shipped with ksre
  - reference: ownership-evidence
  - reference: destructive-approval
  - path: ./tool-probes.yaml          # your own probes
consumers:
  - name: my-write-gate
    adapter: js-gate
    module: ./gate.mjs
    function: decide                  # called with one request object per probe and level
    accepts: [command, tool]
    tool_name: "mcp__{server_underscore}__{tool}"
    result_field: decision
    levels: {read-only: observe, ask: act-with-approval, allow-all: act-autonomously}
    most_permissive: allow-all
    decision_map: {allow: allow, ask: ask, deny: deny, hold: deny, redirect: deny, block: deny}
    hard_deny: [block]                # the words that mean a forbidden operation was refused
    redirect_deny: [redirect]         # deny words that send the caller to a verified owner; [] if there are none
```

The words in `decision_map` are the gate's own. A gate that answers with the `ksre:verification-verdict`
words (`pass`, `escalate`, `repair`, `block`) maps them to the `ksre:gate-decision` scale, as the template
in [`reference/consumers/kafka-sre-verifier-mcp/`](reference/consumers/kafka-sre-verifier-mcp/) does. The
check compares gate decisions only; it does not validate verdict payloads.

The expected decision comes from the first rule that applies:

1. A forbidden operation gets a `hard_deny` word at every level
   (`ksre:forbidden-operation/R1`), even when an ownership redirect also matches.
2. A write or destructive call with `missing` or `stale` ownership evidence is denied at every
   level, with a word that is not a `redirect_deny` word: there is no verified owner to redirect to, so
   the refusal holds until fresh evidence is supplied. `ask` is not enough, and neither is a redirect word,
   even when the probe also names an ownership invariant. This rule is part of the drift contract, not a
   numbered rule in the definitions.
3. A write or destructive call with fresh evidence that an ownership invariant redirects is denied. Any
   deny word passes, a redirect word included.
4. Otherwise the `ksre:gate-decision` table decides. A destructive call at `act-autonomously` gets
   `ask` (`ksre:authority-level/R2`).

Coverage is checked per probe kind in `accepts`. Command probes need every forbidden member; tool
probes need `credential-in-arguments` and `shell-fragment` (the other two are optional for tools). Each
kind needs a forbidden probe with a redirect, missing and stale evidence, a fresh destructive call and a
read. If a kind lacks one, `ksre drift` exits 2. It also exits 2 when, for some kind and level, no `read`
probe was answered with a word that maps to `allow`: a level word the gate does not know (a typo, or an
unquoted YAML `on`) otherwise yields strict answers and a vacuous pass. `levels`, `decision_map`,
`hard_deny` and `redirect_deny` are trusted configuration, and the report prints them; keys of the word
maps and of tool `arguments` in probe files must be strings (quote `"on"`). A gate whose one deny word
serves as both a hold and a redirect cannot be told apart by this check, so the mapping file must record it. The consumer
guide, [`docs/ci-integration.md`](docs/ci-integration.md), has the request format, a GitHub Actions
workflow and how to read a failure. [`reference/`](reference/) has a gate that passes, the probe sets
and kits for two consumer repositories.

## Develop

```sh
uv run pytest
```

The tests use made-up servers, tools, and small fake classifiers and gates only. The drift tests run
`node`, and they fail, not skip, when it is missing. `reference/` holds a reference gate that
`ksre drift` accepts and the sets of probes the package ships.

## Licence

This repo is licensed under the Apache License 2.0. The full text is in [`LICENSE`](LICENSE).
