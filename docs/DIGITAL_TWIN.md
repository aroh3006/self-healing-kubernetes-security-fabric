# Digital Twin

## What it does

The twin deep-copies the cluster model, applies proposed changes to the copy and compares before and after. The live cluster is never touched. Policy recommendations and the network playbook call it before they act.

## Supported changes

`network_policy`, `remove_network_policy`, `remove_binding`, `restore_binding`, `admission_policy`, `remove_admission_policy`, `quarantine_pod`, `isolate_namespace`, `suspend_service_account`, `suspend_deployment`.

The same `apply_change` function also applies approved changes to the live simulated cluster. What the twin tests is what gets applied.

## Metrics compared

| Metric | Meaning |
|---|---|
| Declared dependencies available | How many declared service calls still work |
| Cluster lateral exposure | Sum over pods of other namespaces, critical assets and workloads reachable |
| Privileged pods | Count |
| Deployments admission would reject | With the new policy |
| Blast radius (when a source is given) | Risk score, reachable workloads, critical assets, attack paths |

## Verdict

| Verdict | Meaning |
|---|---|
| `safe_and_effective` | No conflicts and at least one risk metric improves |
| `safe_but_no_measurable_benefit` | No conflicts and nothing improves |
| `conflicts` | A declared dependency breaks or admission would reject a trusted workload |
| `invalid` | A change could not be applied |

## Conflict example

Proposal: deny all ingress to `production/order-service`. The twin reports that `production/web-frontend -> production/order-service` would stop working and that dependency availability drops (for example from 5/5 to 4/5). The recommendation is marked `blocked` and apply is refused unless an admin forces it. The generated alternative allows only declared callers. It is `safe_and_effective` and reduces the lateral exposure.

## Scenario mode

`POST /digital-twin/scenario` applies changes one at a time and returns metrics after each step. Snapshots (`/digital-twin/snapshots`) store copies of the model for later comparison.

## Admission conflicts

A trusted deployment is one whose live template hash equals the stored trusted hash. If a new admission policy would reject such a deployment the twin reports a conflict. Offending untrusted deployments are listed but are not conflicts because they are what the policy is meant to stop.

## Limits

- The twin models only this project's cluster model.
- It sees only declared dependencies. Undeclared legitimate traffic would break silently.
- It does not model CNI behavior, DNS, service meshes or application level effects.
- The twin is as accurate as the cluster model. In real mode the model is built from discovery and may miss details.
