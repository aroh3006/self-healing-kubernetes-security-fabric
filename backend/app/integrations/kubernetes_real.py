"""Real Kubernetes adapter.

Status: IMPLEMENTED BUT NOT TESTED AGAINST A LIVE CLUSTER. The discovery code is
unit tested with fake API objects only. Secret values are never requested:
secrets are listed as metadata only.

Mutations are limited to three actions: a quarantine label, pod delete and scale
to zero. The label only isolates a pod when a deny policy selecting
shf/quarantined=true exists in the namespace (policies/network/quarantine-deny.yaml).
The adapter refuses to quarantine without it. Every mutation passes through a
guard callback that the platform wires to the remediation gate. Without the
opt-in settings the guard refuses.
"""
from __future__ import annotations

import json
from typing import Any, Callable

from ..core.errors import SafetyViolation
from ..simulator.model import (ClusterModel, ContainerSpec, Deployment, NetworkPolicy, Pod, PodSpec, Role, RoleBinding,
                               SecretMeta, Service, ServiceAccount)

SECRET_META_HEADERS = {"Accept": "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"}


def _labels(meta) -> dict:
    return dict(getattr(meta, "labels", None) or {})


class RealCluster(ClusterModel):
    def __init__(self, cluster_id: str, core: Any, apps: Any, rbac: Any, net: Any, guard: Callable[[str | None, str], None] | None = None):
        super().__init__(cluster_id, name=cluster_id, kind="real")
        self.core, self.apps, self.rbac, self.net = core, apps, rbac, net
        self.guard = guard or self._deny

    @staticmethod
    def _deny(namespace, action):
        raise SafetyViolation("real cluster remediation is not enabled", action=action)

    @classmethod
    def from_kubeconfig(cls, cluster_id: str, kubeconfig: str | None = None, guard=None) -> "RealCluster":
        from kubernetes import client, config  # imported lazily so simulation mode needs no cluster access

        config.load_kube_config(config_file=kubeconfig)
        return cls(cluster_id, client.CoreV1Api(), client.AppsV1Api(), client.RbacAuthorizationV1Api(), client.NetworkingV1Api(), guard)

    # ------------------------------------------------------------------ discovery
    def refresh(self) -> dict:
        self.nodes.clear(); self.namespaces.clear(); self.pods.clear(); self.deployments.clear(); self.services.clear()
        self.service_accounts.clear(); self.roles.clear(); self.role_bindings.clear(); self.secrets.clear(); self.network_policies.clear()
        for n in self.core.list_node().items:
            self.add_node(n.metadata.name)
        for ns in self.core.list_namespace().items:
            self.add_namespace(ns.metadata.name, labels=_labels(ns.metadata))
        for d in self.apps.list_deployment_for_all_namespaces().items:
            self.deployments[(d.metadata.namespace, d.metadata.name)] = Deployment(
                d.metadata.name, d.metadata.namespace, d.spec.replicas or 0, self._podspec(d.spec.template.spec),
                _labels(d.spec.template.metadata) or _labels(d.metadata), criticality=0.5)
        for p in self.core.list_pod_for_all_namespaces().items:
            owner = None
            for ref in (p.metadata.owner_references or []):
                if ref.kind == "ReplicaSet":
                    owner = ref.name.rsplit("-", 1)[0]
            lbl = _labels(p.metadata)
            self.pods[(p.metadata.namespace, p.metadata.name)] = Pod(
                p.metadata.name, p.metadata.namespace, p.spec.node_name or "", self._podspec(p.spec), lbl, owner, p.status.phase or "Unknown",
                self._ready(p), quarantined=lbl.get("shf/quarantined") == "true", built_from_hash="")
        for s in self.core.list_service_for_all_namespaces().items:
            ext = (s.spec.type or "") in ("LoadBalancer", "NodePort")
            self.services[(s.metadata.namespace, s.metadata.name)] = Service(
                s.metadata.name, s.metadata.namespace, dict(s.spec.selector or {}), (s.spec.ports[0].port if s.spec.ports else 0),
                "external" if ext else "internal")
        for a in self.core.list_service_account_for_all_namespaces().items:
            self.service_accounts[(a.metadata.namespace, a.metadata.name)] = ServiceAccount(a.metadata.name, a.metadata.namespace)
        for r in self.rbac.list_role_for_all_namespaces().items:
            self.roles[(r.metadata.namespace, r.metadata.name)] = Role(r.metadata.name, r.metadata.namespace, self._rules(r))
        for r in self.rbac.list_cluster_role().items:
            self.roles[(None, r.metadata.name)] = Role(r.metadata.name, None, self._rules(r))
        for b in self.rbac.list_role_binding_for_all_namespaces().items:
            self.role_bindings[(b.metadata.namespace, b.metadata.name)] = self._binding(b, b.metadata.namespace)
        for b in self.rbac.list_cluster_role_binding().items:
            self.role_bindings[(None, b.metadata.name)] = self._binding(b, None)
        for name, ns in self._secret_metadata():
            self.secrets[(ns, name)] = SecretMeta(name, ns)
        for np in self.net.list_network_policy_for_all_namespaces().items:
            rules = []
            for ing in (np.spec.ingress or []):
                for peer in (ing._from or []) if hasattr(ing, "_from") else []:
                    r = {}
                    if getattr(peer, "namespace_selector", None) is not None:
                        ml = peer.namespace_selector.match_labels or {}
                        r["namespace"] = ml.get("kubernetes.io/metadata.name", "*")
                    if getattr(peer, "pod_selector", None) is not None and (peer.pod_selector.match_labels or {}).get("app"):
                        r["app"] = peer.pod_selector.match_labels["app"]
                    rules.append(r)
            self.network_policies[(np.metadata.namespace, np.metadata.name)] = NetworkPolicy(
                np.metadata.name, np.metadata.namespace, dict((np.spec.pod_selector.match_labels or {}) if np.spec.pod_selector else {}), rules, "cluster")
        return self.summary()

    def _secret_metadata(self) -> list[tuple[str, str]]:
        """Metadata only. The Accept header asks the API server for PartialObjectMetadata so no data field is returned."""
        raw = self.core.list_secret_for_all_namespaces(_preload_content=False, _headers=SECRET_META_HEADERS)
        body = json.loads(raw.data) if hasattr(raw, "data") else raw
        out = []
        for item in body.get("items", []):
            out.append((item["metadata"]["name"], item["metadata"]["namespace"]))
        return out

    @staticmethod
    def _podspec(spec) -> PodSpec:
        cs = []
        for c in spec.containers or []:
            sc = getattr(c, "security_context", None)
            digest = ""
            cs.append(ContainerSpec(c.name, c.image, digest,
                                    privileged=bool(sc and getattr(sc, "privileged", False)),
                                    run_as_non_root=bool(sc and getattr(sc, "run_as_non_root", False)),
                                    allow_privilege_escalation=bool(sc and getattr(sc, "allow_privilege_escalation", False))))
        refs = []
        for v in (spec.volumes or []):
            if getattr(v, "secret", None) is not None:
                refs.append(v.secret.secret_name)
        return PodSpec(cs, spec.service_account_name or "default", refs)

    @staticmethod
    def _ready(p) -> bool:
        return any(c.type == "Ready" and c.status == "True" for c in (p.status.conditions or []))

    @staticmethod
    def _rules(r) -> list[dict]:
        return [{"resources": list(x.resources or []), "verbs": list(x.verbs or [])} for x in (r.rules or [])]

    @staticmethod
    def _binding(b, ns) -> RoleBinding:
        subs = [(s.namespace or ns or "", s.name) for s in (b.subjects or []) if s.kind == "ServiceAccount"]
        return RoleBinding(b.metadata.name, ns, b.role_ref.name, None if b.role_ref.kind == "ClusterRole" else ns, subs)

    # ------------------------------------------------------------------ gated mutations
    QUARANTINE_LABEL = "shf/quarantined"

    def has_quarantine_policy(self, namespace: str) -> bool:
        """True when a policy denies ingress and egress for pods labelled shf/quarantined=true."""
        for np in self.net.list_namespaced_network_policy(namespace).items:
            sel = (np.spec.pod_selector.match_labels or {}) if np.spec.pod_selector else {}
            types = set(np.spec.policy_types or [])
            if sel.get(self.QUARANTINE_LABEL) == "true" and {"Ingress", "Egress"} <= types and not np.spec.ingress and not np.spec.egress:
                return True
        return False

    def quarantine_pod(self, namespace: str, name: str) -> None:
        self.guard(namespace, "quarantine_pod")
        if not self.has_quarantine_policy(namespace):
            raise SafetyViolation(f"namespace {namespace} has no quarantine deny policy. A label alone does not isolate a pod",
                                  action="quarantine_pod", namespace=namespace)
        p = self.pod(namespace, name)
        self.core.patch_namespaced_pod(name, namespace, {"metadata": {"labels": {"shf/quarantined": "true"}}})
        super().quarantine_pod(namespace, name)
        p.quarantined = True

    def delete_pod(self, namespace: str, name: str) -> None:
        self.guard(namespace, "delete_pod")
        self.pod(namespace, name)
        self.core.delete_namespaced_pod(name, namespace)
        super().delete_pod(namespace, name)

    def suspend_deployment(self, namespace: str, name: str) -> None:
        self.guard(namespace, "suspend_deployment")
        self._dep(namespace, name)
        self.apps.patch_namespaced_deployment_scale(name, namespace, {"spec": {"replicas": 0}})
        super().suspend_deployment(namespace, name)

    def _unsupported(self, action: str):
        raise SafetyViolation(f"{action} is not supported against real clusters by this project", action=action)

    def isolate_namespace(self, namespace):
        self._unsupported("isolate_namespace")

    def suspend_service_account(self, namespace, name):
        self._unsupported("suspend_service_account")

    def add_network_policy(self, np):
        self._unsupported("add_network_policy")

    def set_admission_policy(self, *a, **k):
        self._unsupported("set_admission_policy")

    def set_secret_version(self, *a, **k):
        self._unsupported("set_secret_version")

    def create_pod_from_spec(self, *a, **k):
        self._unsupported("create_pod_from_spec")
