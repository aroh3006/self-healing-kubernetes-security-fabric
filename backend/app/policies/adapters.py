"""Policy exporters for Kyverno, OPA Gatekeeper and Kubernetes NetworkPolicy.

Status: manifests are generated and shape-checked. They are never applied to a
real cluster by this project. They have not been tested against live Kyverno or
Gatekeeper installations.
"""
from __future__ import annotations

import yaml

_KYVERNO = {
    "disallow_privileged": {"msg": "Privileged containers are not allowed.",
                            "pattern": {"spec": {"containers": [{"=(securityContext)": {"=(privileged)": "false"}}]}}},
    "require_non_root": {"msg": "Containers must run as non-root.",
                         "pattern": {"spec": {"containers": [{"securityContext": {"runAsNonRoot": True}}]}}},
    "disallow_privilege_escalation": {"msg": "Privilege escalation is not allowed.",
                                      "pattern": {"spec": {"containers": [{"securityContext": {"allowPrivilegeEscalation": False}}]}}},
}
_GATEKEEPER = {
    "disallow_privileged": ("K8sPSPPrivilegedContainer", "k8spspprivilegedcontainer"),
    "require_non_root": ("K8sPSPAllowedUsers", "k8spspallowedusers"),
    "disallow_privilege_escalation": ("K8sPSPAllowPrivilegeEscalationContainer", "k8spspallowprivilegeescalationcontainer"),
    "disallow_host_path": ("K8sPSPHostFilesystem", "k8spsphostfilesystem"),
    "allowed_registries": ("K8sAllowedRepos", "k8sallowedrepos"),
}


def to_kyverno(policy_id: str, spec: dict) -> str:
    rule = spec["rule"]
    if rule == "allowed_registries":
        pattern = {"spec": {"containers": [{"image": " | ".join(p + "*" for p in spec.get("params", {}).get("prefixes", []))}]}}
        msg = "Images must come from approved registries."
    elif rule == "disallow_host_path":
        pattern, msg = {"spec": {"=(volumes)": [{"X(hostPath)": "null"}]}}, "hostPath volumes are not allowed."
    else:
        pattern, msg = _KYVERNO[rule]["pattern"], _KYVERNO[rule]["msg"]
    doc = {
        "apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": policy_id},
        "spec": {"validationFailureAction": "Enforce" if spec.get("enforce", True) else "Audit", "background": True,
                 "rules": [{"name": rule.replace("_", "-"), "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
                            "validate": {"message": msg, "pattern": pattern}}]},
    }
    return yaml.safe_dump(doc, sort_keys=False)


def to_gatekeeper(policy_id: str, spec: dict) -> str:
    kind, _ = _GATEKEEPER[spec["rule"]]
    params = {}
    if spec["rule"] == "allowed_registries":
        params = {"repos": spec.get("params", {}).get("prefixes", [])}
    elif spec["rule"] == "require_non_root":
        params = {"runAsUser": {"rule": "MustRunAsNonRoot"}}
    elif spec["rule"] == "disallow_privileged":
        params = {}
    doc = {"apiVersion": "constraints.gatekeeper.sh/v1beta1", "kind": kind, "metadata": {"name": policy_id},
           "spec": {"enforcementAction": "deny" if spec.get("enforce", True) else "dryrun",
                    "match": {"kinds": [{"apiGroups": [""], "kinds": ["Pod"]}]}, **({"parameters": params} if params else {})}}
    if spec.get("namespaces"):
        doc["spec"]["match"]["namespaces"] = spec["namespaces"]
    return yaml.safe_dump(doc, sort_keys=False)


def to_networkpolicy(spec: dict) -> str:
    ingress = []
    for r in spec["ingress_from"]:
        peer = {}
        if r.get("namespace") and r["namespace"] != "*":
            peer["namespaceSelector"] = {"matchLabels": {"kubernetes.io/metadata.name": r["namespace"]}}
        if r.get("app"):
            peer["podSelector"] = {"matchLabels": {"app": r["app"]}}
        elif not peer:
            peer["podSelector"] = {}
        ingress.append(peer)
    doc = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": spec["name"], "namespace": spec["namespace"]},
           "spec": {"podSelector": {"matchLabels": spec["pod_selector"]}, "policyTypes": ["Ingress"],
                    "ingress": [{"from": ingress}] if ingress else []}}
    return yaml.safe_dump(doc, sort_keys=False)


def export(kind: str, policy_id: str, spec: dict) -> dict:
    if kind == "admission":
        out = {"kyverno": to_kyverno(policy_id, spec)}
        if spec["rule"] in _GATEKEEPER:
            out["gatekeeper"] = to_gatekeeper(policy_id, spec)
        return out
    if kind == "network":
        return {"kubernetes": to_networkpolicy(spec)}
    return {}
