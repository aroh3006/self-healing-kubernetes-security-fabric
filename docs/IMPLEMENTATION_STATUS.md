# Implementation Status

Status labels:

- **Implemented and tested**: has code and automated tests that pass.
- **Implemented, not tested live**: has code and unit tests with fake objects or fixtures. Never run against the real system.
- **Simulated**: behaves as designed inside the in-memory model only.
- **Planned**: not implemented.

## Components

| Component | Status | Notes |
|---|---|---|
| In-memory cluster model | Implemented and tested | Clusters, nodes, namespaces, pods, services, deployments, secrets metadata, service accounts, roles, bindings, network policies, admission policies, dependencies |
| Multi-cluster state isolation | Simulated | Two simulated clusters. State is keyed by cluster id. No real multi-cluster test |
| Real Kubernetes discovery | Implemented, not tested live | Fake API objects only. Secrets listed as metadata via `PartialObjectMetadata` |
| Real cluster remediation | Implemented, not tested live | Quarantine label, pod delete, scale to zero. Gated by four opt-ins and a namespace allowlist. Pod rebuild and credential change are not supported in real mode |
| Detection engine and 13 rules | Implemented and tested | Deterministic rules plus frequency baselines |
| Falco parser | Implemented and tested | Against fixtures. No live Falco |
| Tetragon parser | Implemented and tested | Against fixtures. No live Tetragon |
| Kubernetes audit parser | Implemented and tested | Against fixtures. No live audit webhook |
| eBPF sensor | Planned | Nothing is bundled |
| Attack graph and blast radius | Implemented and tested | NetworkX. Costs are modelling assumptions |
| Neo4j adapter | Planned | |
| Decision engine | Implemented and tested | Effectiveness values are priors blended with simulated scores. Neither is a measurement on a real cluster |
| Probabilistic blast radius | Simulated | Edge probabilities are assumptions |
| Attacker spread model | Simulated | Monte Carlo on assumed probabilities and hop times |
| Simulation scored playbooks | Simulated | Candidates applied to a cloned in-memory cluster |
| Playbook learner | Simulated | Advisory only. Rewarded by this repository's own scoring |
| Detection evaluation and evasive variants | Implemented and tested | Four variants pinned as known gaps |
| Falco rules file | Implemented, not tested live | Never run on a Falco binary. Matches the parser in tests |
| Quarantine deny policy manifest | Implemented, not tested live | The real adapter refuses to quarantine without it |
| Playbooks (7) | Implemented and tested in simulation | |
| Kill switch and remediation gate | Implemented and tested | |
| Recovery engine | Implemented and tested in simulation | Real mode cannot rebuild pods yet |
| Trusted spec store | Implemented and tested | File loader for real mode is untested live |
| Secret service | Simulated | Synthetic credentials. Only fingerprints stored |
| Kubernetes Secrets provider | Implemented, not tested live | Refuses rotation by design |
| External Secrets Operator and Vault | Planned | Provider classes raise "planned" |
| Policy store | Implemented and tested | Versioning, compare, rollback, validation |
| Kyverno and Gatekeeper export | Implemented, not tested live | YAML parsed and shape checked. Never applied |
| Recommendation engine | Implemented and tested | Four recommendation sources |
| Digital twin | Implemented and tested | Models the in-memory cluster only |
| Scenario library (10) | Implemented and tested | All pass |
| Audit log | Implemented and tested | Hash chain with verify |
| REST API and SSE | Implemented and tested | Includes a live socket test of the stream |
| Authentication and RBAC | Implemented and tested | API keys with three roles. Off by default |
| Rate limiting | Implemented and tested | In-memory fixed window per client address |
| Prometheus endpoint | Implemented and tested | Text format only. No Prometheus server was run |
| Grafana | Planned | |
| Dashboard (13 pages) | Implemented and tested | 30 component tests. One manual browser check |
| Playwright tests | Planned | Not run |
| Docker, Compose, Helm | Written, not built | No Docker daemon or Helm |

## Definition of done check

| Item | Result |
|---|---|
| Backend starts | Yes |
| Frontend starts and builds | Yes |
| Database initializes | Yes (SQLite) |
| Attack graph from real relationships | Yes |
| Playbooks, recovery, credential workflow, policies, twin | Yes in simulation |
| Scenarios reproducible | Yes |
| Dashboard on real backend data | Yes |
| Live updates | Yes (SSE) |
| Audit trail | Yes |
| Documentation | Yes |
| Commits or pushes | None |
