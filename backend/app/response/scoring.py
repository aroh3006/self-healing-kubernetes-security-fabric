"""Score candidate playbooks by simulating them on a throwaway copy of the cluster.

For each candidate the action is applied to a clone. Three things are measured:

- containment gain: how much of the attacker's expected loss disappears
- persistence removal: whether the attacker's foothold is gone (1), neutralised
  but still present (0.5) or untouched (0)
- downtime cost: broken declared dependencies and lost serving pods

The live cluster is never touched. The numbers describe the in-memory model.
The weights are modelling choices.
"""
from __future__ import annotations

from ..analytics import probabilistic
from ..analytics.graph import BlastRadiusAnalyzer, build_graph
from ..policies.network import generate_segmentation
from ..simulator.model import ClusterModel, NetworkPolicy

W_GAIN, W_PERSIST = 0.6, 0.4
W_DEP, W_PODS = 0.6, 0.4


def _source(c: ClusterModel, g, target: dict) -> str | None:
    return BlastRadiusAnalyzer().source_node(g, target)


def _loss(g, src: str | None) -> float:
    if src is None or src not in g:
        return 0.0
    return probabilistic.analyze(g, src)["expected_loss"]


def _pod_of(c: ClusterModel, target: dict):
    ns = target.get("namespace")
    if target.get("pod") and (ns, target["pod"]) in c.pods:
        return c.pods[(ns, target["pod"])]
    pods = c.pods_of_app(ns, target.get("name", "")) if ns else []
    return pods[0] if pods else None


def _serving(c: ClusterModel) -> int:
    return sum(1 for p in c.pods.values() if p.ready and not p.quarantined)


def _apply(c: ClusterModel, name: str, target: dict, protected: set[str]) -> tuple[str, float | None]:
    """Apply the action to the clone. Returns (foothold state, forced loss or None)."""
    pod = _pod_of(c, target)
    ns = target.get("namespace")
    if name == "quarantine_workload" and pod:
        c.quarantine_pod(pod.namespace, pod.name)
        return "contained", None
    if name == "replace_workload" and pod and pod.owner:
        c.delete_pod(pod.namespace, pod.name)
        c.reconcile(pod.namespace, pod.owner)
        return "removed", 0.0
    if name == "suspend_deployment":
        dep = target.get("name") or (pod.owner if pod else None)
        if dep and (ns, dep) in c.deployments:
            c.suspend_deployment(ns, dep)
            return "removed", 0.0
    if name == "isolate_namespace" and ns in c.namespaces:
        c.isolate_namespace(ns)
        return "contained", None
    if name == "suspend_service_account":
        sa_ns = target.get("sa_namespace") or ns
        sa = target.get("sa") or (pod.spec.service_account if pod else None)
        if (sa_ns, sa) in c.service_accounts:
            c.suspend_service_account(sa_ns, sa)
            return "contained", None
    if name == "rotate_credentials":
        refs = [(ns, target["name"])] if target.get("kind") == "secret" else [(pod.namespace, r) for r in pod.spec.secret_refs] if pod else []
        hit = False
        for key in refs:
            if key in c.secrets:
                c.secrets[key].grants = []  # the stolen credential no longer unlocks anything
                c.secrets[key].exposed = False
                hit = True
        if hit:
            return ("removed" if target.get("kind") == "secret" else "contained"), None
    if name == "enforce_network_policy":
        for pol in generate_segmentation(c, pod, protected):
            c.add_network_policy(NetworkPolicy(pol["name"], pol["namespace"], pol["pod_selector"], pol["ingress_from"], "sim"))
        return "untouched", None
    return "untouched", None


def _loss_target(c: ClusterModel, name: str, target: dict) -> dict:
    """An identity action is measured against the identity the attacker holds. Other actions use the foothold."""
    if name == "suspend_service_account":
        pod = _pod_of(c, target)
        sa = target.get("sa") or (pod.spec.service_account if pod else None)
        sa_ns = target.get("sa_namespace") or (pod.namespace if pod else target.get("namespace"))
        if sa:
            return {"kind": "service_account", "namespace": sa_ns, "sa": sa, "sa_namespace": sa_ns}
    return target


def simulate(c: ClusterModel, name: str, target: dict, protected: set[str] | None = None) -> dict | None:
    protected = protected or {"kube-system", "kube-public", "kube-node-lease"}
    # The baseline is an attacker who is NOT yet contained. If the pod is already quarantined
    # the baseline releases it, otherwise every later candidate would show a gain of zero.
    base = c.clone()
    pod0 = _pod_of(base, target)
    if pod0 is not None and pod0.quarantined:
        base.unquarantine_pod(pod0.namespace, pod0.name)
    ltarget = _loss_target(base, name, target)
    g0 = build_graph(base)
    src0 = _source(base, g0, ltarget)
    if src0 is None:
        return None
    before = _loss(g0, src0)
    deps_before = {(d["src"], d["dst"]) for d in c.check_dependencies() if not d["ok"]}
    serving_before = _serving(c)
    twin = base.clone()
    foothold, forced = _apply(twin, name, target, protected)
    g1 = build_graph(twin)
    src1 = _source(twin, g1, ltarget)
    after = forced if forced is not None else (_loss(g1, src1) if src1 else 0.0)
    gain = max(0.0, min(1.0, (before - after) / before)) if before > 0 else 0.0
    persistence = {"removed": 1.0, "contained": 0.5}.get(foothold, 0.0)
    broken = [d for d in twin.check_dependencies() if not d["ok"] and (d["src"], d["dst"]) not in deps_before]
    total_deps = max(1, len(twin.dependencies))
    lost = max(0, serving_before - _serving(twin))
    downtime = min(1.0, W_DEP * len(broken) / total_deps + W_PODS * lost / max(1, serving_before))
    return {
        "playbook": name, "loss_before": round(before, 3), "loss_after": round(after, 3),
        "containment_gain": round(gain, 3), "persistence_removal": persistence, "foothold": foothold,
        "downtime_cost": round(downtime, 3), "broken_dependencies": [f"{d['src']} -> {d['dst']}" for d in broken],
        "effectiveness": round(W_GAIN * gain + W_PERSIST * persistence, 3),
    }
