"""Network segmentation generator.

Builds least-privilege ingress policies from the declared dependency graph.
"""
from __future__ import annotations

from ..simulator.model import ClusterModel, Pod


def declared_callers(c: ClusterModel, ns: str, app: str) -> list[dict]:
    out = []
    for d in c.dependencies:
        if d.dst_namespace == ns and d.dst_service == app:
            rule = {"namespace": d.src_namespace, "app": d.src_app}
            if rule not in out:
                out.append(rule)
    return out


def _selected_by_policy(c: ClusterModel, ns: str, app: str) -> bool:
    return any(np.namespace == ns and np.pod_selector.get("app") == app for np in c.network_policies.values())


def generate_segmentation(c: ClusterModel, source: Pod | None = None, protected: set[str] | None = None) -> list[dict]:
    """Return policy dicts that restrict ingress to declared callers.

    With a source pod only destinations the source can reach but should not are covered.
    """
    protected = protected or {"kube-system", "kube-public", "kube-node-lease"}
    proposals = []
    for (ns, name), svc in c.services.items():
        if ns in protected or _selected_by_policy(c, ns, svc.name) or svc.exposure == "external":
            continue  # external entry points keep their open ingress
        app = svc.selector.get("app", svc.name)
        callers = declared_callers(c, ns, app)
        if source is not None:
            if not c.can_reach_service(source, svc):
                continue
            if any(r["namespace"] == source.namespace and r["app"] == source.app for r in callers):
                continue
            if source.namespace == ns and source.app == app:
                continue
        elif not any(p.namespace != ns for p in c.pods.values()):
            continue
        proposals.append({
            "name": f"shf-restrict-{app}", "namespace": ns, "pod_selector": {"app": app}, "ingress_from": callers,
            "managed_by": "shf-recommendation",
            "rationale": (f"{ns}/{app} accepts traffic from any workload. Declared callers: "
                          f"{', '.join(r['namespace'] + '/' + r['app'] for r in callers) or 'none'}."),
        })
    return proposals


def naive_deny_all(ns: str, app: str) -> dict:
    """A deliberately blunt proposal. Useful to show the twin catching a conflict."""
    return {"name": f"deny-all-{app}", "namespace": ns, "pod_selector": {"app": app}, "ingress_from": [], "managed_by": "manual"}
