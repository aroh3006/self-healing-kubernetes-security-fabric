"""In-memory Kubernetes cluster model.

This is the single data model used by the simulator, the graph builder, the
digital twin and the real-cluster adapter (which fills it from API discovery).
All mutating operations keep relationships consistent.
"""
from __future__ import annotations

import copy
from dataclasses import asdict, dataclass, field
from typing import Any

from ..core.errors import AdmissionDenied, Conflict, NotFound
from ..core.util import now_iso, sha256_json, short_hash


class TransientError(Exception):
    """Injected or real transient failure. Callers may retry."""


def matches(selector: dict, labels: dict) -> bool:
    return all(labels.get(k) == v for k, v in selector.items())


@dataclass
class ContainerSpec:
    name: str
    image: str
    digest: str
    privileged: bool = False
    run_as_non_root: bool = True
    allow_privilege_escalation: bool = False
    capabilities_add: list[str] = field(default_factory=list)
    host_path_mounts: list[str] = field(default_factory=list)


@dataclass
class PodSpec:
    containers: list[ContainerSpec]
    service_account: str = "default"
    secret_refs: list[str] = field(default_factory=list)

    def spec_hash(self) -> str:
        return sha256_json(asdict(self))


@dataclass
class Pod:
    name: str
    namespace: str
    node: str
    spec: PodSpec
    labels: dict
    owner: str | None = None
    phase: str = "Running"
    ready: bool = True
    quarantined: bool = False
    restarts: int = 0
    created_at: str = field(default_factory=now_iso)
    secret_versions: dict[str, int] = field(default_factory=dict)
    # Ground truth used only by scenario assertions. Detection never reads it.
    compromised: bool = False
    built_from_hash: str = ""

    @property
    def app(self) -> str:
        return self.labels.get("app", self.name)


@dataclass
class Deployment:
    name: str
    namespace: str
    replicas: int
    template: PodSpec
    labels: dict
    criticality: float = 0.3
    suspended: bool = False
    saved_replicas: int | None = None


@dataclass
class Service:
    name: str
    namespace: str
    selector: dict
    port: int = 8080
    exposure: str = "internal"  # internal | external


@dataclass
class ServiceAccount:
    name: str
    namespace: str
    suspended: bool = False


@dataclass
class Role:
    name: str
    namespace: str | None  # None means cluster scoped
    rules: list[dict]  # {"resources": [...], "verbs": [...]}


@dataclass
class RoleBinding:
    name: str
    namespace: str | None
    role: str
    role_namespace: str | None
    subjects: list[tuple[str, str]]  # (namespace, service account)


@dataclass
class SecretMeta:
    name: str
    namespace: str
    version: int = 1
    exposed: bool = False
    criticality: float = 0.5
    type: str = "Opaque"
    grants: list[str] = field(default_factory=list)  # "namespace/service" this credential authenticates to


@dataclass
class NetworkPolicy:
    name: str
    namespace: str
    pod_selector: dict
    ingress_from: list[dict]
    managed_by: str = "baseline"


@dataclass
class Namespace:
    name: str
    labels: dict = field(default_factory=dict)
    isolated: bool = False
    criticality: float = 0.3


@dataclass
class Node:
    name: str


@dataclass
class Dependency:
    src_namespace: str
    src_app: str
    dst_namespace: str
    dst_service: str


class ClusterModel:
    def __init__(self, cluster_id: str, name: str | None = None, kind: str = "simulation"):
        self.cluster_id = cluster_id
        self.name = name or cluster_id
        self.kind = kind
        self.nodes: dict[str, Node] = {}
        self.namespaces: dict[str, Namespace] = {}
        self.deployments: dict[tuple[str, str], Deployment] = {}
        self.pods: dict[tuple[str, str], Pod] = {}
        self.services: dict[tuple[str, str], Service] = {}
        self.service_accounts: dict[tuple[str, str], ServiceAccount] = {}
        self.roles: dict[tuple[str | None, str], Role] = {}
        self.role_bindings: dict[tuple[str | None, str], RoleBinding] = {}
        self.secrets: dict[tuple[str, str], SecretMeta] = {}
        self.network_policies: dict[tuple[str, str], NetworkPolicy] = {}
        self.dependencies: list[Dependency] = []
        self.admission_policies: dict[str, dict] = {}
        self.change_log: list[dict] = []
        self._seq = 0
        self._fail: dict[str, int] = {}

    # ---------- plumbing ----------
    def clone(self) -> "ClusterModel":
        return copy.deepcopy(self)

    def fail_next(self, op: str, times: int = 1) -> None:
        self._fail[op] = self._fail.get(op, 0) + times

    def _maybe_fail(self, op: str) -> None:
        if self._fail.get(op, 0) > 0:
            self._fail[op] -= 1
            raise TransientError(f"injected failure in {op}")

    def _log(self, op: str, **kw) -> None:
        self.change_log.append({"ts": now_iso(), "op": op, **kw})
        del self.change_log[:-500]

    def _next(self) -> int:
        self._seq += 1
        return self._seq

    # ---------- builders ----------
    def add_node(self, name: str) -> Node:
        self.nodes[name] = Node(name)
        return self.nodes[name]

    def add_namespace(self, name: str, criticality: float = 0.3, labels: dict | None = None) -> Namespace:
        ns = self.namespaces.get(name) or Namespace(name, labels or {}, criticality=criticality)
        self.namespaces[name] = ns
        return ns

    def add_service_account(self, namespace: str, name: str) -> ServiceAccount:
        self._need_ns(namespace)
        sa = ServiceAccount(name, namespace)
        self.service_accounts[(namespace, name)] = sa
        return sa

    def add_secret(self, namespace: str, name: str, criticality: float = 0.5, grants: list[str] | None = None) -> SecretMeta:
        self._need_ns(namespace)
        s = SecretMeta(name, namespace, criticality=criticality, grants=grants or [])
        self.secrets[(namespace, name)] = s
        return s

    def add_role(self, name: str, rules: list[dict], namespace: str | None = None) -> Role:
        r = Role(name, namespace, rules)
        self.roles[(namespace, name)] = r
        return r

    def bind_role(self, name: str, role: str, subjects: list[tuple[str, str]], namespace: str | None = None, role_namespace: str | None = None) -> RoleBinding:
        rb = RoleBinding(name, namespace, role, role_namespace, subjects)
        self.role_bindings[(namespace, name)] = rb
        return rb

    def add_service(self, namespace: str, name: str, selector: dict, port: int = 8080, exposure: str = "internal") -> Service:
        self._need_ns(namespace)
        s = Service(name, namespace, selector, port, exposure)
        self.services[(namespace, name)] = s
        return s

    def add_dependency(self, src_ns: str, src_app: str, dst_ns: str, dst_service: str) -> None:
        self.dependencies.append(Dependency(src_ns, src_app, dst_ns, dst_service))

    def _need_ns(self, ns: str) -> None:
        if ns not in self.namespaces:
            raise NotFound(f"namespace {ns} not found")

    # ---------- admission ----------
    def evaluate_admission(self, namespace: str, template: PodSpec) -> list[dict]:
        violations = []
        for pid, pol in self.admission_policies.items():
            if pol.get("namespaces") and namespace not in pol["namespaces"]:
                continue
            rule = pol["rule"]
            for c in template.containers:
                msg = None
                if rule == "disallow_privileged" and c.privileged:
                    msg = f"container {c.name} is privileged"
                elif rule == "require_non_root" and not c.run_as_non_root:
                    msg = f"container {c.name} may run as root"
                elif rule == "disallow_privilege_escalation" and c.allow_privilege_escalation:
                    msg = f"container {c.name} allows privilege escalation"
                elif rule == "disallow_host_path" and c.host_path_mounts:
                    msg = f"container {c.name} mounts host paths"
                elif rule == "allowed_registries":
                    prefixes = pol.get("params", {}).get("prefixes", [])
                    if not any(c.image.startswith(p) for p in prefixes):
                        msg = f"image {c.image} is outside approved registries"
                if msg:
                    violations.append({"policy": pid, "rule": rule, "message": msg, "enforce": pol.get("enforce", True)})
        return violations

    def _admit(self, namespace: str, template: PodSpec, bypass: bool) -> None:
        if bypass:
            return
        blocking = [v for v in self.evaluate_admission(namespace, template) if v["enforce"]]
        if blocking:
            raise AdmissionDenied("admission policy denied the workload", violations=blocking)

    # ---------- workloads ----------
    def create_deployment(self, namespace: str, name: str, template: PodSpec, replicas: int = 1, labels: dict | None = None,
                          criticality: float = 0.3, bypass_admission: bool = False) -> Deployment:
        self._need_ns(namespace)
        if (namespace, name) in self.deployments:
            raise Conflict(f"deployment {namespace}/{name} exists")
        self._admit(namespace, template, bypass_admission)
        labels = labels or {"app": name}
        dep = Deployment(name, namespace, replicas, template, labels, criticality)
        self.deployments[(namespace, name)] = dep
        if (namespace, template.service_account) not in self.service_accounts:
            self.add_service_account(namespace, template.service_account)
        self.reconcile(namespace, name)
        self._log("create_deployment", namespace=namespace, name=name)
        return dep

    def update_deployment_template(self, namespace: str, name: str, template: PodSpec, bypass_admission: bool = False) -> Deployment:
        dep = self._dep(namespace, name)
        self._admit(namespace, template, bypass_admission)
        dep.template = template
        self._log("update_deployment", namespace=namespace, name=name)
        return dep

    def delete_deployment(self, namespace: str, name: str) -> None:
        self._dep(namespace, name)
        for key in [k for k, p in self.pods.items() if p.owner == name and p.namespace == namespace]:
            del self.pods[key]
        del self.deployments[(namespace, name)]
        self._log("delete_deployment", namespace=namespace, name=name)

    def _dep(self, namespace: str, name: str) -> Deployment:
        d = self.deployments.get((namespace, name))
        if not d:
            raise NotFound(f"deployment {namespace}/{name} not found")
        return d

    def pod(self, namespace: str, name: str) -> Pod:
        p = self.pods.get((namespace, name))
        if not p:
            raise NotFound(f"pod {namespace}/{name} not found")
        return p

    def _new_pod(self, dep_name: str, namespace: str, spec: PodSpec, labels: dict, owner: str | None) -> Pod:
        n = self._next()
        suffix = short_hash(self.cluster_id, namespace, dep_name, str(n), n=5)
        node_names = sorted(self.nodes) or ["node-0"]
        pod = Pod(name=f"{dep_name}-{suffix}", namespace=namespace, node=node_names[n % len(node_names)],
                  spec=copy.deepcopy(spec), labels=dict(labels), owner=owner, built_from_hash=spec.spec_hash())
        for ref in spec.secret_refs:
            s = self.secrets.get((namespace, ref))
            if s:
                pod.secret_versions[ref] = s.version
        self.pods[(namespace, pod.name)] = pod
        return pod

    def create_pod_from_spec(self, namespace: str, owner: str, spec: PodSpec, labels: dict, bypass_admission: bool = False) -> Pod:
        self._maybe_fail("create_pod")
        self._admit(namespace, spec, bypass_admission)
        pod = self._new_pod(owner, namespace, spec, labels, owner)
        self._log("create_pod", namespace=namespace, name=pod.name)
        return pod

    def reconcile(self, namespace: str | None = None, name: str | None = None) -> None:
        for (ns, dn), dep in list(self.deployments.items()):
            if namespace and ns != namespace or name and dn != name:
                continue
            desired = 0 if dep.suspended else dep.replicas
            owned = [p for p in self.pods.values() if p.namespace == ns and p.owner == dn]
            for _ in range(desired - len(owned)):
                self._new_pod(dn, ns, dep.template, dep.labels, dn)
            if len(owned) > desired:
                for p in sorted(owned, key=lambda x: x.created_at, reverse=True)[: len(owned) - desired]:
                    del self.pods[(ns, p.name)]

    def delete_pod(self, namespace: str, name: str) -> None:
        self._maybe_fail("delete_pod")
        self.pod(namespace, name)
        del self.pods[(namespace, name)]
        self._log("delete_pod", namespace=namespace, name=name)

    def pods_of_app(self, namespace: str, app: str) -> list[Pod]:
        return [p for p in self.pods.values() if p.namespace == namespace and p.labels.get("app") == app]

    def tamper_pod(self, namespace: str, name: str, digest: str | None = None, privileged: bool | None = None) -> Pod:
        """Simulation hook: mutate a running pod to model drift or compromise."""
        p = self.pod(namespace, name)
        p.compromised = True
        for c in p.spec.containers:
            if digest:
                c.digest = digest
            if privileged is not None:
                c.privileged = privileged
        return p

    # ---------- services and traffic ----------
    def service_endpoints(self, svc: Service) -> list[Pod]:
        return [p for p in self.pods.values() if p.namespace == svc.namespace and matches(svc.selector, p.labels)
                and p.ready and p.phase == "Running" and not p.quarantined]

    def ingress_allowed(self, src: Pod, dst: Pod) -> bool:
        pols = [np for (ns, _), np in self.network_policies.items() if ns == dst.namespace and matches(np.pod_selector, dst.labels)]
        if not pols:
            return True
        for np in pols:
            for rule in np.ingress_from:
                ns_ok = (src.namespace == np.namespace) if "namespace" not in rule else rule["namespace"] in ("*", src.namespace)
                app_ok = ("app" not in rule) or rule["app"] == src.labels.get("app")
                if ns_ok and app_ok:
                    return True
        return False

    def egress_allowed(self, src: Pod, dst: Pod) -> bool:
        if src.namespace != dst.namespace:
            if self.namespaces[src.namespace].isolated or self.namespaces[dst.namespace].isolated:
                return False
        return True

    def can_reach_pod(self, src: Pod, dst: Pod) -> bool:
        if src.quarantined or dst.quarantined:
            return False
        return self.egress_allowed(src, dst) and self.ingress_allowed(src, dst)

    def can_reach_service(self, src: Pod, svc: Service) -> bool:
        return any(self.can_reach_pod(src, ep) for ep in self.service_endpoints(svc))

    def reachable_pods(self, src: Pod) -> list[Pod]:
        return [p for p in self.pods.values() if p is not src and self.can_reach_pod(src, p)]

    def check_dependencies(self) -> list[dict]:
        out = []
        for d in self.dependencies:
            svc = self.services.get((d.dst_namespace, d.dst_service))
            srcs = [p for p in self.pods_of_app(d.src_namespace, d.src_app) if not p.quarantined and p.ready]
            if svc is None:
                status, ok = "destination service missing", False
            elif not srcs:
                status, ok = "no healthy source workload", False
            elif not self.service_endpoints(svc):
                status, ok = "destination has no endpoints", False
            else:
                ok = any(self.can_reach_service(s, svc) for s in srcs)
                status = "reachable" if ok else "blocked by network policy"
            out.append({"src": f"{d.src_namespace}/{d.src_app}", "dst": f"{d.dst_namespace}/{d.dst_service}", "ok": ok, "status": status})
        return out

    # ---------- identity ----------
    def sa_permissions(self, namespace: str, sa: str) -> list[dict]:
        acct = self.service_accounts.get((namespace, sa))
        if acct is None or acct.suspended:
            return []
        perms = []
        for rb in self.role_bindings.values():
            if (namespace, sa) not in [tuple(s) for s in rb.subjects]:
                continue
            role = self.roles.get((rb.role_namespace, rb.role))
            if not role:
                continue
            scope = "*" if rb.namespace is None else rb.namespace
            for rule in role.rules:
                for res in rule["resources"]:
                    for verb in rule["verbs"]:
                        perms.append({"resource": res, "verb": verb, "scope": scope, "role": role.name, "binding": rb.name})
        return perms

    def sa_can(self, namespace: str, sa: str, verb: str, resource: str, target_ns: str) -> bool:
        for p in self.sa_permissions(namespace, sa):
            if p["verb"] in (verb, "*") and p["resource"] in (resource, "*") and p["scope"] in ("*", target_ns):
                return True
        return False

    def secrets_readable_by(self, namespace: str, sa: str) -> list[SecretMeta]:
        return [s for s in self.secrets.values() if self.sa_can(namespace, sa, "get", "secrets", s.namespace)]

    # ---------- health ----------
    def health_check(self, pod: Pod, approved_digests: set[str] | None = None, expected_hash: str | None = None) -> dict:
        checks = [
            {"name": "phase_running", "ok": pod.phase == "Running"},
            {"name": "ready", "ok": pod.ready},
            {"name": "not_quarantined_state_known", "ok": True, "detail": "quarantined" if pod.quarantined else "serving"},
            {"name": "no_privileged_container", "ok": not any(c.privileged for c in pod.spec.containers)},
        ]
        if approved_digests is not None:
            checks.append({"name": "image_digest_approved", "ok": all(c.digest in approved_digests for c in pod.spec.containers)})
        if expected_hash is not None:
            checks.append({"name": "spec_matches_trusted_template", "ok": pod.spec.spec_hash() == expected_hash})
        return {"pod": f"{pod.namespace}/{pod.name}", "healthy": all(c["ok"] for c in checks), "checks": checks}

    # ---------- response primitives ----------
    def quarantine_pod(self, namespace: str, name: str) -> None:
        self._maybe_fail("quarantine_pod")
        p = self.pod(namespace, name)
        p.quarantined = True
        p.labels = {**p.labels, "shf/quarantined": "true"}
        self._log("quarantine_pod", namespace=namespace, name=name)

    def unquarantine_pod(self, namespace: str, name: str) -> None:
        p = self.pod(namespace, name)
        p.quarantined = False
        p.labels = {k: v for k, v in p.labels.items() if k != "shf/quarantined"}
        self._log("unquarantine_pod", namespace=namespace, name=name)

    def isolate_namespace(self, namespace: str) -> None:
        self._need_ns(namespace)
        self.namespaces[namespace].isolated = True
        self._log("isolate_namespace", namespace=namespace)

    def unisolate_namespace(self, namespace: str) -> None:
        self._need_ns(namespace)
        self.namespaces[namespace].isolated = False
        self._log("unisolate_namespace", namespace=namespace)

    def suspend_service_account(self, namespace: str, name: str) -> None:
        sa = self.service_accounts.get((namespace, name))
        if not sa:
            raise NotFound(f"service account {namespace}/{name} not found")
        sa.suspended = True
        self._log("suspend_sa", namespace=namespace, name=name)

    def resume_service_account(self, namespace: str, name: str) -> None:
        sa = self.service_accounts.get((namespace, name))
        if not sa:
            raise NotFound(f"service account {namespace}/{name} not found")
        sa.suspended = False
        self._log("resume_sa", namespace=namespace, name=name)

    def suspend_deployment(self, namespace: str, name: str) -> None:
        d = self._dep(namespace, name)
        if not d.suspended:
            d.saved_replicas = d.replicas
            d.suspended = True
        self.reconcile(namespace, name)
        self._log("suspend_deployment", namespace=namespace, name=name)

    def resume_deployment(self, namespace: str, name: str) -> None:
        d = self._dep(namespace, name)
        d.suspended = False
        if d.saved_replicas is not None:
            d.replicas = d.saved_replicas
        d.saved_replicas = None
        self.reconcile(namespace, name)
        self._log("resume_deployment", namespace=namespace, name=name)

    def add_network_policy(self, np: NetworkPolicy) -> None:
        self._need_ns(np.namespace)
        self.network_policies[(np.namespace, np.name)] = np
        self._log("add_network_policy", namespace=np.namespace, name=np.name)

    def remove_network_policy(self, namespace: str, name: str) -> NetworkPolicy | None:
        np = self.network_policies.pop((namespace, name), None)
        if np:
            self._log("remove_network_policy", namespace=namespace, name=name)
        return np

    def set_admission_policy(self, policy_id: str, rule: str, params: dict | None = None, enforce: bool = True, namespaces: list[str] | None = None) -> None:
        self.admission_policies[policy_id] = {"rule": rule, "params": params or {}, "enforce": enforce, "namespaces": namespaces}
        self._log("set_admission_policy", id=policy_id)

    def remove_admission_policy(self, policy_id: str) -> None:
        self.admission_policies.pop(policy_id, None)
        self._log("remove_admission_policy", id=policy_id)

    # ---------- secrets ----------
    def dependents_of_secret(self, namespace: str, name: str) -> list[Pod]:
        return [p for p in self.pods.values() if p.namespace == namespace and name in p.spec.secret_refs]

    def set_secret_version(self, namespace: str, name: str, version: int) -> list[str]:
        s = self.secrets.get((namespace, name))
        if not s:
            raise NotFound(f"secret {namespace}/{name} not found")
        s.version = version
        s.exposed = False
        updated = []
        for p in self.dependents_of_secret(namespace, name):
            p.secret_versions[name] = version
            updated.append(p.name)
        self._log("secret_version", namespace=namespace, name=name, version=version)
        return updated

    def remove_binding(self, namespace: str | None, name: str) -> RoleBinding | None:
        return self.role_bindings.pop((namespace, name), None)

    # ---------- views ----------
    def summary(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id, "name": self.name, "kind": self.kind,
            "nodes": len(self.nodes), "namespaces": len(self.namespaces), "deployments": len(self.deployments),
            "pods": len(self.pods), "services": len(self.services), "secrets": len(self.secrets),
            "service_accounts": len(self.service_accounts), "network_policies": len(self.network_policies),
            "quarantined_pods": sum(1 for p in self.pods.values() if p.quarantined),
            "unhealthy_pods": sum(1 for p in self.pods.values() if not (p.ready and p.phase == "Running")),
            "privileged_pods": sum(1 for p in self.pods.values() if any(c.privileged for c in p.spec.containers)),
        }

    def pod_view(self, p: Pod) -> dict:
        return {
            "name": p.name, "namespace": p.namespace, "node": p.node, "owner": p.owner, "phase": p.phase, "ready": p.ready,
            "quarantined": p.quarantined, "restarts": p.restarts, "labels": p.labels, "service_account": p.spec.service_account,
            "containers": [{"name": c.name, "image": c.image, "digest": c.digest, "privileged": c.privileged,
                            "run_as_non_root": c.run_as_non_root} for c in p.spec.containers],
            "secret_refs": p.spec.secret_refs, "secret_versions": p.secret_versions, "created_at": p.created_at,
        }

    def resources(self) -> dict[str, list[dict]]:
        return {
            "nodes": [{"name": n} for n in sorted(self.nodes)],
            "namespaces": [{"name": n.name, "isolated": n.isolated, "criticality": n.criticality} for n in self.namespaces.values()],
            "deployments": [{"name": d.name, "namespace": d.namespace, "replicas": d.replicas, "suspended": d.suspended,
                             "criticality": d.criticality, "service_account": d.template.service_account,
                             "images": [c.image for c in d.template.containers]} for d in self.deployments.values()],
            "pods": [self.pod_view(p) for p in self.pods.values()],
            "services": [{"name": s.name, "namespace": s.namespace, "selector": s.selector, "port": s.port, "exposure": s.exposure,
                          "endpoints": [p.name for p in self.service_endpoints(s)]} for s in self.services.values()],
            "service_accounts": [{"name": a.name, "namespace": a.namespace, "suspended": a.suspended,
                                  "permissions": len(self.sa_permissions(a.namespace, a.name))} for a in self.service_accounts.values()],
            "roles": [{"name": r.name, "namespace": r.namespace, "rules": r.rules} for r in self.roles.values()],
            "role_bindings": [{"name": b.name, "namespace": b.namespace, "role": b.role, "subjects": b.subjects} for b in self.role_bindings.values()],
            "secrets": [{"name": s.name, "namespace": s.namespace, "version": s.version, "exposed": s.exposed, "type": s.type,
                         "criticality": s.criticality} for s in self.secrets.values()],
            "network_policies": [{"name": n.name, "namespace": n.namespace, "pod_selector": n.pod_selector,
                                  "ingress_from": n.ingress_from, "managed_by": n.managed_by} for n in self.network_policies.values()],
            "admission_policies": [{"id": k, **v} for k, v in self.admission_policies.items()],
            "dependencies": [asdict(d) for d in self.dependencies],
        }
