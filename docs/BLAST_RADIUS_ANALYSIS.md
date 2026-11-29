# Blast Radius Analysis

## Graph

`analytics/graph.py` builds a NetworkX directed graph from the `ClusterModel`.

Nodes: cluster, node, namespace, pod, container, service, service account, role, secret, deployment, the API server and an `internet` node.

| Edge | Meaning | Attack edge |
|---|---|---|
| `belongs_to` | Resource to namespace or cluster | no |
| `runs_on` | Pod to node | only when the pod is privileged |
| `controls` | Deployment to pod | no |
| `uses` | Pod to its service account and mounted secrets | yes |
| `communicates_with` | Pod to a service it can actually reach (policy aware) | yes |
| `exposes` | Service to its ready endpoints | yes |
| `has_permission` | Service account to secrets it can read and to the API | yes |
| `grants_access_to` | Secret to the service it authenticates to | yes |
| `hosts` | Node to its pods (after a privileged escape) | yes |
| `depends_on` | Deployment to a declared dependency | no |

Quarantined pods have no `communicates_with` edges. Network policies remove edges they block. Namespace isolation removes cross-namespace edges.

## Edge costs (assumptions)

| Edge | Cost |
|---|---|
| `exposes` | 0.2 |
| `uses` | 0.3 |
| `grants_access_to` | 0.4 |
| `has_permission` | 0.5 |
| `hosts` | 0.5 |
| `communicates_with` | 1.5 |
| privileged `runs_on` | 1.0 (9.0 when not privileged) |

Lower cost means easier for an attacker. The numbers are modelling choices, not measurements. Reachability is a bounded shortest path search (Dijkstra with a budget of 3.0). A path of cost up to 3.0 counts as reachable.

## Outputs

- Affected workloads, namespaces, services and secrets.
- Critical assets (criticality at least 0.85).
- Top attack paths to critical assets. Each has a score `criticality / (1 + cost)`.
- Privilege exposure: node escape, cross-namespace secret access.
- A risk score from 0 to 100 with its band.

## Risk score

```
score = 100 * sum(weight_i * value_i)
```

| Component | Weight | Value |
|---|---|---|
| severity | 0.25 | low 0.2, medium 0.45, high 0.75, critical 1.0 |
| criticality | 0.20 | criticality of the source resource |
| reachability | 0.20 | `0.5 * reachable_pod_fraction + 0.5 * min(1, critical_assets/3)` |
| privilege | 0.15 | node escape 0.9, cross-namespace secret read 1.0, some secrets up to 0.8, API access 0.3 |
| exposure | 0.10 | 1.0 if the internet reaches the source within budget, else 0.3 |
| dependency | 0.10 | share of declared dependencies that target this workload (scaled) |

Bands: below 25 low, below 50 medium, below 75 high, otherwise critical. The API returns every component with its value, weight, contribution and a plain reason. No number is unexplained. Tests check that contributions sum to the score and that severity raises the score.

## Probabilistic view

`analytics/probabilistic.py` answers a different question: how likely is the attacker to get each asset. Each attack edge carries a probability. The reach probability of a node is the best single path (Dijkstra on minus log p). Nodes below 0.05 are dropped.

| Edge | Probability |
|---|---|
| `uses`, `exposes` | 1.0 |
| `has_permission` | 0.9 |
| `grants_access_to` | 0.8 |
| call to a declared dependency | 0.6 |
| call to an undeclared service | 0.3 |
| privileged pod to its node | 0.6 |
| unprivileged pod to its node | 0.05 |
| `hosts` | 0.9 |

Expected loss is the sum of criticality times reach probability over pods, secrets, nodes and the API server. The result also gives the share of the maximum, the number of critical assets reachable and the best chance at one. It is part of every blast radius result under `probabilistic`. The values are assumptions. See [EXPERIMENTS.md](EXPERIMENTS.md) for how the two views compare.

## Attacker spread

`analytics/spread.py` runs many random attacker runs from one entry point. A hop succeeds with the edge probability and takes an exponentially distributed time (mean seconds per edge type are assumptions). A response that finishes at time T stops every later hop. The output compares loss, the chance of reaching a critical asset and the median time to it for several response times. Runs are reproducible for a seed. The endpoint is `POST /spread/simulate`.

## Sources

The analyzer accepts a pod, a deployment (resolved to a running pod), a secret (what the credential unlocks), a service account or a role binding (resolved to its service account).

## Pre-containment view

After a pod is quarantined the live graph no longer has its outgoing edges. The incident therefore keeps the highest-risk analysis it has seen (the pre-containment one) and stores the latest in `blast_radius_current`.

## Lateral exposure

`lateral_exposure(cluster)` sums, over all non-quarantined pods, the other namespaces, critical assets and workloads each can reach. The digital twin uses it to measure cluster wide improvement.

## Limits

- Build time grows with pods times services (see BENCHMARKS).
- The demo cluster is flat. Many services accept traffic from anywhere. Counts are high for that reason.
- Only the modelled relationship types are considered. Kernel exploits, supply chain issues and cloud metadata access are not.
- The Neo4j adapter is not implemented.
