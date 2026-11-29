"""Response playbooks.

Every playbook defines preconditions, a risk assessment, execution, verification
and rollback. They operate on a ClusterModel through its primitives only.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


from ..policies.network import generate_segmentation
from ..simulator.model import ClusterModel, NetworkPolicy


@dataclass
class Ctx:
    cluster: ClusterModel
    target: dict
    platform: Any
    incident_id: str | None = None
    actor: str = "response-engine"
    state: dict = field(default_factory=dict)  # rollback information written by execute()


class Playbook:
    name = ""
    title = ""
    description = ""
    disruption = 0.3  # prior estimate of service disruption, 0..1
    reversible = True

    def preconditions(self, ctx: Ctx) -> list[str]:
        return []

    def assess_risk(self, ctx: Ctx) -> dict:
        return {"estimated_disruption": self.disruption, "notes": []}

    def execute(self, ctx: Ctx) -> list[str]:
        raise NotImplementedError

    def verify(self, ctx: Ctx) -> list[dict]:
        return []

    def rollback(self, ctx: Ctx) -> list[str]:
        return []

    def info(self) -> dict:
        return {"name": self.name, "title": self.title, "description": self.description,
                "estimated_disruption": self.disruption, "reversible": self.reversible}


def _pod(ctx: Ctx):
    c, t = ctx.cluster, ctx.target
    ns, name = t.get("namespace"), t.get("pod")
    p = c.pods.get((ns, name)) if name else None
    if p is None and t.get("kind") == "deployment":
        pods = c.pods_of_app(ns, t.get("name", ""))
        p = pods[0] if pods else None
    return p


class QuarantineWorkload(Playbook):
    name, title = "quarantine_workload", "Workload quarantine"
    description = "Cut the pod off from all traffic and remove it from service endpoints. The pod keeps running for forensics."
    disruption = 0.3

    def preconditions(self, ctx):
        p = _pod(ctx)
        return [] if p else ["target pod does not exist"]

    def assess_risk(self, ctx):
        p = _pod(ctx)
        peers = [x for x in ctx.cluster.pods_of_app(p.namespace, p.app) if x is not p and not x.quarantined] if p else []
        notes = [f"{len(peers)} healthy replica(s) of {p.app} remain to serve traffic" if peers else f"{p.app if p else '?'} has no other replica, the service will lose all endpoints"] if p else []
        return {"estimated_disruption": 0.15 if peers else 0.6, "notes": notes, "remaining_replicas": len(peers)}

    def execute(self, ctx):
        p = _pod(ctx)
        ctx.state["pod"] = (p.namespace, p.name)
        if p.quarantined:
            ctx.state["already"] = True
            return [f"{p.namespace}/{p.name} was already quarantined (no change)"]
        ctx.cluster.quarantine_pod(p.namespace, p.name)
        ctx.state["changed"] = True
        return [f"quarantined {p.namespace}/{p.name}"]

    def verify(self, ctx):
        ns, name = ctx.state["pod"]
        c = ctx.cluster
        p = c.pods[(ns, name)]
        others = [x for x in c.pods.values() if x is not p]
        return [
            {"name": "pod_marked_quarantined", "ok": p.quarantined},
            {"name": "no_peer_can_reach_pod", "ok": not any(c.can_reach_pod(o, p) for o in others)},
            {"name": "pod_not_in_service_endpoints", "ok": all(p.name not in [e.name for e in c.service_endpoints(s)] for s in c.services.values())},
        ]

    def rollback(self, ctx):
        if ctx.state.get("changed"):
            ns, name = ctx.state["pod"]
            ctx.cluster.unquarantine_pod(ns, name)
            return [f"released quarantine of {ns}/{name}"]
        return []


class IsolateNamespace(Playbook):
    name, title = "isolate_namespace", "Namespace isolation"
    description = "Block all cross-namespace traffic into and out of a namespace."
    disruption = 0.7

    def preconditions(self, ctx):
        ns = ctx.target.get("namespace")
        return [] if ns in ctx.cluster.namespaces else [f"namespace {ns} does not exist"]

    def assess_risk(self, ctx):
        ns = ctx.target["namespace"]
        broken = [d for d in ctx.cluster.check_dependencies() if (d["src"].startswith(ns + "/") != d["dst"].startswith(ns + "/"))]
        return {"estimated_disruption": 0.9 if broken else 0.4, "notes": [f"{len(broken)} cross-namespace dependencies will be interrupted"],
                "interrupted_dependencies": [f"{d['src']} -> {d['dst']}" for d in broken]}

    def execute(self, ctx):
        ns = ctx.target["namespace"]
        if ctx.cluster.namespaces[ns].isolated:
            return [f"namespace {ns} already isolated"]
        ctx.cluster.isolate_namespace(ns)
        ctx.state["changed"] = True
        return [f"isolated namespace {ns}"]

    def verify(self, ctx):
        c, ns = ctx.cluster, ctx.target["namespace"]
        inside = [p for p in c.pods.values() if p.namespace == ns]
        outside = [p for p in c.pods.values() if p.namespace != ns]
        return [{"name": "namespace_flag_set", "ok": c.namespaces[ns].isolated},
                {"name": "no_cross_namespace_traffic", "ok": not any(c.can_reach_pod(a, b) or c.can_reach_pod(b, a) for a in inside for b in outside)}]

    def rollback(self, ctx):
        if ctx.state.get("changed"):
            ctx.cluster.unisolate_namespace(ctx.target["namespace"])
            return [f"removed isolation from {ctx.target['namespace']}"]
        return []


class SuspendServiceAccount(Playbook):
    name, title = "suspend_service_account", "Service account suspension"
    description = "Disable all permissions granted to a service account."
    disruption = 0.4

    def _sa(self, ctx):
        t = ctx.target
        ns = t.get("sa_namespace") or t.get("namespace")
        sa = t.get("sa")
        if not sa:
            p = _pod(ctx)
            if p:
                ns, sa = p.namespace, p.spec.service_account
        return ns, sa

    def preconditions(self, ctx):
        ns, sa = self._sa(ctx)
        return [] if (ns, sa) in ctx.cluster.service_accounts else [f"service account {ns}/{sa} not found"]

    def assess_risk(self, ctx):
        ns, sa = self._sa(ctx)
        users = [p.name for p in ctx.cluster.pods.values() if p.namespace == ns and p.spec.service_account == sa]
        perms = len(ctx.cluster.sa_permissions(ns, sa))
        return {"estimated_disruption": 0.2 if perms == 0 else 0.45, "notes": [f"{len(users)} pods use this account", f"{perms} permissions will be lost"], "dependent_pods": users}

    def execute(self, ctx):
        ns, sa = self._sa(ctx)
        ctx.state["sa"] = (ns, sa)
        if ctx.cluster.service_accounts[(ns, sa)].suspended:
            return [f"{ns}/{sa} already suspended"]
        ctx.cluster.suspend_service_account(ns, sa)
        ctx.state["changed"] = True
        return [f"suspended service account {ns}/{sa}"]

    def verify(self, ctx):
        ns, sa = ctx.state["sa"]
        return [{"name": "service_account_suspended", "ok": ctx.cluster.service_accounts[(ns, sa)].suspended},
                {"name": "no_effective_permissions", "ok": not ctx.cluster.sa_permissions(ns, sa)},
                {"name": "cannot_read_secrets", "ok": not ctx.cluster.secrets_readable_by(ns, sa)}]

    def rollback(self, ctx):
        if ctx.state.get("changed"):
            ns, sa = ctx.state["sa"]
            ctx.cluster.resume_service_account(ns, sa)
            return [f"resumed service account {ns}/{sa}"]
        return []


class RotateCredentials(Playbook):
    name, title = "rotate_credentials", "Credential rotation workflow"
    description = "Issue a new credential version, switch dependents, revoke the old version, validate."
    disruption = 0.35
    reversible = False

    def _targets(self, ctx):
        t = ctx.target
        if t.get("kind") == "secret":
            return [(t["namespace"], t["name"])]
        p = _pod(ctx)
        return [(p.namespace, r) for r in p.spec.secret_refs if (p.namespace, r) in ctx.cluster.secrets] if p else []

    def preconditions(self, ctx):
        ts = self._targets(ctx)
        if not ts:
            return ["no secrets identified for rotation"]
        bad = [f"{n}/{s}" for n, s in ts if (n, s) not in ctx.cluster.secrets]
        return [f"secret {b} not found" for b in bad]

    def assess_risk(self, ctx):
        deps = {f"{n}/{s}": [p.name for p in ctx.cluster.dependents_of_secret(n, s)] for n, s in self._targets(ctx)}
        return {"estimated_disruption": self.disruption, "notes": ["dependents are switched to the new version before the old one is revoked"], "dependents": deps}

    def execute(self, ctx):
        out = []
        ctx.state["rotations"] = []
        for n, s in self._targets(ctx):
            r = ctx.platform.secrets.rotate(ctx.cluster, n, s, reason=f"incident {ctx.incident_id}", actor=ctx.actor)
            ctx.state["rotations"].append(r)
            out.append(f"rotated {n}/{s}: v{r['from_version']} -> v{r['to_version']} (simulated={r['mode'] == 'simulation'})")
        return out

    def verify(self, ctx):
        return [{"name": f"rotation_validated:{r['secret']}", "ok": r["validated"]} for r in ctx.state.get("rotations", [])]

    def rollback(self, ctx):
        return ["credential rotation is not reversible: the previous version is revoked by design"]


class ReplaceWorkload(Playbook):
    name, title = "replace_workload", "Compromised workload replacement"
    description = "Run the immutable recovery lifecycle: contain, rotate, verify trusted spec, rebuild, validate, restore traffic."
    disruption = 0.5

    def preconditions(self, ctx):
        p = _pod(ctx)
        if not p:
            return ["target pod does not exist"]
        if not p.owner:
            return ["pod has no owning deployment"]
        if not ctx.platform.trust.get(ctx.cluster.cluster_id, p.namespace, p.owner):
            return ["no trusted deployment specification is registered"]
        return []

    def assess_risk(self, ctx):
        p = _pod(ctx)
        return {"estimated_disruption": 0.3 if len(ctx.cluster.pods_of_app(p.namespace, p.app)) > 1 else 0.5,
                "notes": ["a fresh pod is built only from the approved specification and pinned image digest"]}

    def execute(self, ctx):
        p = _pod(ctx)
        rec = ctx.platform.recovery.recover(ctx.cluster, p.namespace, p.name, ctx.incident_id, actor=ctx.actor)
        ctx.state["recovery"] = rec
        if rec["state"] != "succeeded":
            raise RuntimeError(f"recovery {rec['state']}: {rec['failure']}")
        return [f"recovery {rec['recovery_id']} succeeded in {rec['duration_ms']} ms, new pod {rec['new_pod']}"]

    def verify(self, ctx):
        rec = ctx.state.get("recovery") or {}
        return [{"name": "recovery_succeeded", "ok": rec.get("state") == "succeeded"}] + (rec.get("verification") or {}).get("checks", [])

    def rollback(self, ctx):
        return ["recovery engine already restored the contained state on failure"]


class EnforceNetworkPolicy(Playbook):
    name, title = "enforce_network_policy", "Network policy enforcement"
    description = "Apply least-privilege ingress policies derived from declared dependencies. Each policy is checked in the digital twin first."
    disruption = 0.25

    def _source(self, ctx):
        return _pod(ctx)

    def _proposals(self, ctx):
        return generate_segmentation(ctx.cluster, self._source(ctx), set(ctx.platform.settings.protected_namespaces))

    def preconditions(self, ctx):
        if not self._proposals(ctx):
            return ["no undeclared reachable destinations need restriction"]
        return []

    def assess_risk(self, ctx):
        props = self._proposals(ctx)
        res = ctx.platform.twin.evaluate(ctx.cluster, [{"type": "network_policy", "policy": p} for p in props])
        return {"estimated_disruption": 0.1 if res["safe"] else 0.7, "notes": [f"twin verdict: {res['verdict']}"] + [c["detail"] for c in res["conflicts"]],
                "twin": {"verdict": res["verdict"], "availability": res["availability"], "effectiveness": res["effectiveness"]}}

    def execute(self, ctx):
        applied, skipped = [], []
        for pol in self._proposals(ctx):
            res = ctx.platform.twin.evaluate(ctx.cluster, [{"type": "network_policy", "policy": pol}])
            if not res["safe"]:
                skipped.append(f"{pol['namespace']}/{pol['name']}: {res['conflicts'][0]['detail']}")
                continue
            ctx.cluster.add_network_policy(NetworkPolicy(pol["name"], pol["namespace"], pol["pod_selector"], pol["ingress_from"], "shf-response"))
            applied.append((pol["namespace"], pol["name"]))
        ctx.state["applied"] = applied
        ctx.state["skipped"] = skipped
        return [f"applied {a[0]}/{a[1]}" for a in applied] + [f"skipped {s}" for s in skipped]

    def verify(self, ctx):
        c = ctx.cluster
        src = self._source(ctx)
        deps = c.check_dependencies()
        checks = [{"name": "policies_present", "ok": all(k in c.network_policies for k in ctx.state["applied"])},
                  {"name": "declared_dependencies_available", "ok": all(d["ok"] for d in deps), "detail": [d for d in deps if not d["ok"]]}]
        if src:
            leftovers = [s.name for s in c.services.values() if s.namespace not in ctx.platform.settings.protected_namespaces
                         and s.exposure != "external" and c.can_reach_service(src, s) and not any(d.src_namespace == src.namespace and d.src_app == src.app and
                                                                      d.dst_namespace == s.namespace and d.dst_service == s.name for d in c.dependencies)
                         and not (s.namespace == src.namespace and s.name == src.app)]
            checks.append({"name": "source_cannot_reach_undeclared_services", "ok": not leftovers, "detail": leftovers})
        return checks

    def rollback(self, ctx):
        out = []
        for ns, name in ctx.state.get("applied", []):
            ctx.cluster.remove_network_policy(ns, name)
            out.append(f"removed network policy {ns}/{name}")
        return out


class SuspendDeployment(Playbook):
    name, title = "suspend_deployment", "Suspicious deployment suspension"
    description = "Scale a suspect deployment to zero. The previous replica count is saved for rollback."
    disruption = 0.6

    def _dep(self, ctx):
        t = ctx.target
        ns = t.get("namespace")
        name = t.get("name") or (ctx.cluster.pods[(ns, t["pod"])].owner if (ns, t.get("pod")) in ctx.cluster.pods else None)
        return ns, name

    def preconditions(self, ctx):
        ns, name = self._dep(ctx)
        return [] if (ns, name) in ctx.cluster.deployments else [f"deployment {ns}/{name} not found"]

    def assess_risk(self, ctx):
        ns, name = self._dep(ctx)
        d = ctx.cluster.deployments[(ns, name)]
        dependents = [x for x in ctx.cluster.dependencies if x.dst_service == name and x.dst_namespace == ns]
        return {"estimated_disruption": 0.8 if dependents else 0.3, "notes": [f"{len(dependents)} declared callers depend on {name}", f"criticality {d.criticality}"]}

    def execute(self, ctx):
        ns, name = self._dep(ctx)
        ctx.state["dep"] = (ns, name)
        if ctx.cluster.deployments[(ns, name)].suspended:
            return [f"{ns}/{name} already suspended"]
        ctx.cluster.suspend_deployment(ns, name)
        ctx.state["changed"] = True
        return [f"suspended deployment {ns}/{name}"]

    def verify(self, ctx):
        ns, name = ctx.state["dep"]
        return [{"name": "deployment_suspended", "ok": ctx.cluster.deployments[(ns, name)].suspended},
                {"name": "no_running_pods", "ok": not any(p.owner == name and p.namespace == ns for p in ctx.cluster.pods.values())}]

    def rollback(self, ctx):
        if ctx.state.get("changed"):
            ns, name = ctx.state["dep"]
            ctx.cluster.resume_deployment(ns, name)
            return [f"resumed {ns}/{name}"]
        return []


PLAYBOOKS: dict[str, Playbook] = {p.name: p for p in (
    QuarantineWorkload(), IsolateNamespace(), SuspendServiceAccount(), RotateCredentials(), ReplaceWorkload(),
    EnforceNetworkPolicy(), SuspendDeployment())}
