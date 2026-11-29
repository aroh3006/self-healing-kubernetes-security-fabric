# Autonomous Response

## Levels

| Level | Action |
|---|---|
| observe | Record only |
| alert | Notify and recommend. No change |
| contain | Run one least-disruptive containment playbook |
| recover | Rebuild the workload (includes containment) |

## Playbooks

| Playbook | Effect | Reversible |
|---|---|---|
| `quarantine_workload` | Label the pod, cut traffic, remove from endpoints | yes |
| `isolate_namespace` | Block cross-namespace traffic both ways | yes |
| `suspend_service_account` | Remove all effective permissions | yes |
| `rotate_credentials` | Issue, switch dependents, revoke, validate (simulated) | no |
| `replace_workload` | Run the recovery lifecycle | recovery rolls itself back on failure |
| `enforce_network_policy` | Apply least-privilege ingress policies, each checked in the twin | yes |
| `suspend_deployment` | Scale to zero, save replica count | yes |

Each playbook defines: preconditions, a risk assessment, `execute`, `verify` and `rollback`.

## Execution record

Every run stores the trigger (detection ids), target, precondition result, risk assessment, steps, verification checks, rollback state and the decision that led to it. State is one of `running`, `succeeded`, `failed`, `rolled_back` or `blocked`.

## Reliability

- **Idempotency.** Key = cluster, incident, playbook and target. A replay returns the first record with `idempotent_replay: true` and changes nothing.
- **Retries.** Transient errors are retried three times.
- **Timeout.** Each run has a time budget (30 s).
- **Verification.** If any check fails the playbook is rolled back.
- **Audit.** A start and a finish record per run. Rollbacks add a record.

## Safety controls

All state-changing actions pass `RemediationGate.check`:

1. Kill switch engaged: refuse.
2. Protected namespace (`kube-system`, `kube-public`, `kube-node-lease`): refuse.
3. Real cluster: require `SHF_MODE=real`, `SHF_REAL_REMEDIATION_ENABLED=true`, a non-empty `SHF_REAL_NAMESPACE_ALLOWLIST` and `SHF_TRUSTED_SPECS_FILE`. The namespace must be on the allowlist.

The kill switch can be set at start (`SHF_KILL_SWITCH`) or at runtime (`POST /settings/kill-switch`). While engaged, detection continues and decisions are capped at alert. Manual playbook calls return `blocked`.

Real adapter actions are limited to quarantine label, pod delete and scale to zero. There is no cluster-wide destructive action.

## Simulation scored selection

Before deciding, each feasible candidate is applied to a cloned cluster (`response/scoring.py`). Three values are measured:

| Value | Meaning |
|---|---|
| Containment gain | Share of the attacker's expected loss that disappears |
| Foothold removal | 1 if the foothold is gone, 0.5 if contained but present, 0 if untouched |
| Downtime cost | Broken declared dependencies (weight 0.6) and lost serving pods (weight 0.4) |

The baseline is an attacker who is not yet contained. If the pod is already quarantined the baseline releases it first. Identity actions such as suspending a service account are measured against the identity the attacker holds.

Measured effectiveness is `0.6 * gain + 0.4 * foothold removal`. The decision blends it with the rule's prior at weight 0.5 and blends downtime with the playbook's own risk estimate the same way. The alternatives table shows the prior, the simulated values and the blend. `POST /playbooks/score` returns the simulated values for any target without executing anything. Set `SHF_SIMULATE_PLAYBOOKS=false` to use priors only.

Known bias: simulated pods start instantly. Replace looks cheaper than it is.

## Playbook learner

`response/learner.py` is an epsilon-greedy bandit. The context is the rule category and the actions are that rule's candidate playbooks. Reward is `gain + 0.5 * foothold removal - 0.8 * downtime`. Train it with `POST /learner/train`. Its suggestion appears in the decision as `learner_advice` and in the explanation. It is advisory. It never selects or triggers a playbook. Training state survives a simulation reset.

The reward is defined by this repository. A learned policy that beats the static prior only shows it fits that reward.

## Decision explanation

Each decision stores: the correlated detections, the threat score with components, the level thresholds, every candidate with effectiveness, disruption, utility and outcome ("selected" or the rejection reason) and the caps that applied. The Incidents page shows this under "Why this response".

Effectiveness values per rule are priors. See `detection/rules.py`.

## Example: why quarantine instead of replace

In the `suspicious-process` scenario (nmap inside the single prometheus pod) the threat score is 0.709. That is `contain`. At contain level `replace_workload` is excluded and shown as "rebuild is reserved for the recover level". `quarantine_workload` has effectiveness 0.75 (above the 0.55 floor) and is selected. A threat score of 0.75 or more with a feasible trusted spec moves the level to `recover`, as in the `compromised-workload` scenario.
