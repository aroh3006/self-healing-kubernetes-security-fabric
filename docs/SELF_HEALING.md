# Self-Healing and Immutable Recovery

## Principle

A compromised workload is never the source of its own recovery configuration. The replacement is built only from a previously approved specification with a pinned image digest.

## Trusted specifications

`recovery/trust.py` stores, per cluster and deployment: the pod template, labels, a SHA-256 hash of the template, who approved it and when. In simulation mode the platform captures the baseline at startup (`approved_by: bootstrap`). In real mode specs come only from the reviewed file in `SHF_TRUSTED_SPECS_FILE`. See `infrastructure/kubernetes/trusted-specs.example.json`.

The store also keeps the approved set of image digests and a snapshot of baseline network policies.

## Lifecycle

```mermaid
flowchart TD
  A[1 Assess] --> B[2 Containment]
  B --> C[3 Credential remediation]
  C --> D[4 Trusted config verification]
  D --> E[5 Fresh workload creation]
  E --> F[6 Health validation]
  F --> G[7 Network policy restoration]
  G --> H[8 Traffic restoration]
  H --> I[9 Recovery verification]
  A -. fail .-> X[Failed, nothing changed]
  B & C & D & E & F & G & H & I -. fail .-> R[Rollback to contained state]
```

| Step | What it does | Fails when |
|---|---|---|
| Assess | Find the owner deployment and its trusted spec | Pod missing, no owner, no trusted spec |
| Containment | Quarantine the pod if not already | Quarantine fails after retries |
| Credential remediation | Rotate every secret the pod mounts | A rotation fails validation |
| Trusted config verification | Check pinned digests and the approved digest set. Reset a drifted deployment template to the trusted one | Digest missing or not approved |
| Fresh workload creation | Create a pod from the trusted template (admission still applies) | Create fails after retries |
| Health validation | Phase, readiness, no privilege, digest approved, spec hash equals the trusted hash | Any check fails |
| Network policy restoration | Re-add baseline policies for the namespace that are missing | |
| Traffic restoration | Delete the old pod. Replace any sibling replica that drifted. Confirm the new pod is in the service endpoints | Pod not serving |
| Recovery verification | No untrusted pod for the app, old pod gone, replacement healthy, declared dependencies reachable | Any check fails |

## Failure handling

On any failure the engine deletes what it created (replacement and sibling replacements). The original stays quarantined. State becomes `rolled_back`. If the failure happens before containment (for example no trusted spec) nothing is touched and the state is `failed`. A gate refusal gives `blocked`.

Idempotency key: cluster, namespace, pod and incident. Replaying returns the first record.

## Recording

Each record holds step status with durations, checkpoints, the trusted image and digest, the new pod name, health checks, verification checks, the failure and the total duration. Start and finish are written to the audit log.

## Why replace drifted siblings

When a deployment template itself is tampered, every replica built from it is untrusted. Replacing only one pod would leave the rest. The engine resets the template and replaces siblings whose spec hash differs from the trusted hash. The `malicious-config` scenario tests this.

## Real mode

Real cluster recovery is not functional end to end. The adapter refuses `create_pod_from_spec` and `set_secret_version`. A real implementation would reset the deployment template to the trusted spec and delete the pod so the controller recreates it. That path is planned.

## Limits

Simulated pods start instantly. Stateful data is not repaired. Health checks are structural only.
