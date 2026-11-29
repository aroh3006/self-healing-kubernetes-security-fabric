"""Honest integration status. Shown in the API and the dashboard."""
from __future__ import annotations

IMPLEMENTED_TESTED = "implemented_tested"
IMPLEMENTED_UNTESTED = "implemented_untested"
SIMULATED = "simulated"
PLANNED = "planned"


def integrations() -> list[dict]:
    return [
        {"name": "In-memory cluster simulator", "status": IMPLEMENTED_TESTED, "kind": "infrastructure",
         "notes": "Full resource model, traffic, RBAC and admission semantics. Unit and scenario tested."},
        {"name": "Kubernetes API adapter (read-only discovery)", "status": IMPLEMENTED_UNTESTED, "kind": "infrastructure",
         "notes": "Maps API objects into the cluster model. Tested with fake API objects only. Not run against a live cluster."},
        {"name": "Kubernetes real-cluster remediation", "status": IMPLEMENTED_UNTESTED, "kind": "response",
         "notes": "Gated behind opt-in settings, a namespace allowlist and trusted specs. Limited to quarantine label, pod delete and scale. Not tested live."},
        {"name": "Falco JSON parser", "status": IMPLEMENTED_TESTED, "kind": "sensor",
         "notes": "Normalizes Falco alert JSON. Tested with fixture payloads. No live Falco connection exists."},
        {"name": "Tetragon JSON parser", "status": IMPLEMENTED_TESTED, "kind": "sensor",
         "notes": "Normalizes process_exec and process_kprobe records. Fixture tested. No live Tetragon."},
        {"name": "Kubernetes audit event parser", "status": IMPLEMENTED_TESTED, "kind": "sensor",
         "notes": "Normalizes audit log entries. Fixture tested. No live audit webhook."},
        {"name": "eBPF sensor", "status": PLANNED, "kind": "sensor", "notes": "No sensor is bundled. Runtime data comes from the simulator or parsed Falco and Tetragon output."},
        {"name": "Kyverno policy export", "status": IMPLEMENTED_UNTESTED, "kind": "policy",
         "notes": "Generates ClusterPolicy YAML. Never applied to a cluster by this project."},
        {"name": "OPA Gatekeeper constraint export", "status": IMPLEMENTED_UNTESTED, "kind": "policy",
         "notes": "Generates constraint YAML. Constraint templates must exist in the cluster. Never applied by this project."},
        {"name": "Digital twin", "status": IMPLEMENTED_TESTED, "kind": "analytics", "notes": "Simulates changes on a copy of the in-memory model only."},
        {"name": "Probabilistic blast radius and spread model", "status": SIMULATED, "kind": "analytics",
         "notes": "Edge probabilities and hop times are modelling assumptions. Results describe the in-memory model."},
        {"name": "Simulation scored playbook selection", "status": SIMULATED, "kind": "response",
         "notes": "Candidates are applied to a cloned in-memory cluster. Weights are modelling choices."},
        {"name": "Playbook learner (bandit)", "status": SIMULATED, "kind": "response",
         "notes": "Advisory. Trained on the repository's own reward. Not evidence about real clusters."},
        {"name": "Falco rules file", "status": IMPLEMENTED_UNTESTED, "kind": "sensor",
         "notes": "policies/falco/shf-rules.yaml matches the parser. Never run on a Falco binary."},
        {"name": "NetworkX attack graph", "status": IMPLEMENTED_TESTED, "kind": "analytics", "notes": "Built from actual model relationships."},
        {"name": "Neo4j adapter", "status": PLANNED, "kind": "analytics", "notes": "Not implemented."},
        {"name": "Simulated credential rotation", "status": SIMULATED, "kind": "identity",
         "notes": "Synthetic credentials. Only fingerprints are stored. No real credential changes."},
        {"name": "Kubernetes Secrets provider", "status": IMPLEMENTED_UNTESTED, "kind": "identity",
         "notes": "Declares that rotation must happen upstream. Cannot mint credentials."},
        {"name": "External Secrets Operator", "status": PLANNED, "kind": "identity", "notes": "Not implemented."},
        {"name": "HashiCorp Vault", "status": PLANNED, "kind": "identity", "notes": "Not implemented."},
        {"name": "Prometheus metrics endpoint", "status": IMPLEMENTED_TESTED, "kind": "observability",
         "notes": "Text exposition format at /api/v1/metrics/prometheus. No Prometheus server was run."},
        {"name": "Grafana dashboards", "status": PLANNED, "kind": "observability", "notes": "Not implemented."},
        {"name": "Hash chained audit log", "status": IMPLEMENTED_TESTED, "kind": "audit", "notes": "Tamper evident. Not a cryptographic immutability guarantee."},
        {"name": "Multi-cluster", "status": SIMULATED, "kind": "infrastructure",
         "notes": "State is isolated per cluster id. Two simulated clusters exist. No real multi-cluster deployment was tested."},
    ]
