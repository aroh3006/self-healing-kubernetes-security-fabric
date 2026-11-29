# Threat Model

Scope: the platform itself. It holds the power to isolate and rebuild workloads. It is a high-value target and a possible source of outages.

## Assets

1. Remediation capability (quarantine, delete, scale).
2. Trusted deployment specifications.
3. The audit trail.
4. Cluster discovery data (topology and secret metadata).
5. API keys.

## Trust boundaries

```mermaid
flowchart LR
  SENS[Sensors] -->|events| API
  OP[Operators and dashboard] -->|API keys| API
  API --> CORE[Platform]
  CORE -->|gated| K8S[Cluster API]
  CORE --> DB[(Database)]
```

Event content from workloads is untrusted. Everything a compromised workload can say reaches the platform as data.

## Threats and mitigations

| # | Threat | Mitigation | Residual |
|---|---|---|---|
| 1 | Attacker forges events to trigger remediation against a healthy workload (denial of service) | Confidence floor, correlation, kill switch, protected namespaces, idempotency. Event ingestion needs analyst role when auth is on | A valid analyst key can still cause quarantines |
| 2 | Attacker tampers with a workload so recovery restores the malicious state | Recovery uses stored trusted specs and pinned digests, never live state | Compromise of the trusted store compromises recovery |
| 3 | Unapproved image slips into the trusted store | Digest must be pinned and in the approved set. Real mode loads only a reviewed file | Review quality |
| 4 | Remediation hits the wrong cluster or namespace | Gate: opt-in, allowlist, protected namespaces, cluster id on every record | Misconfigured allowlist |
| 5 | Secrets leak through logs or API | Metadata-only discovery, redacting logger and audit details, no value in any response, tests assert it | Third party libraries that log request bodies |
| 6 | Audit trail altered | Hash chain and verify endpoint | Whole chain rewrite by a database owner |
| 7 | Over-broad policy change breaks production | Twin validation, apply refused on conflicts, rollback, real clusters never mutated | Undeclared dependencies |
| 8 | API abuse and brute force | API keys with roles, constant-time comparison, rate limit | In-memory limiter per process, no key rotation |
| 9 | Platform credentials too strong | Read-only discovery role. Namespace-scoped remediation role example. No cluster-wide delete | Operators may grant more |
| 10 | Simulator used as an attack tool | Scenarios only mutate the in-memory model. They are refused in real mode | None known |
| 11 | Event flood | Dedupe, rate limit, batch cap of 1000 | Ingest is serialized. A flood slows legitimate events |
| 12 | Detection evasion | Out of scope for this version | Known gap |

## Out of scope

Kernel and runtime exploits against the platform host, supply chain attacks on dependencies, physical access and compromise of the Kubernetes control plane.

## Safe defaults

Simulation mode, auth off only for local use (the app warns when auth is off outside development), kill switch available, real remediation disabled, no destructive cluster-wide action exists.
