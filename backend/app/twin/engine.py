"""Security digital twin.

The twin is a deep copy of the simulated cluster model. Proposed defensive
changes are applied to the copy, the graph and connectivity are recomputed, and
before/after metrics are compared. The live cluster is never touched.
Limitation: it simulates the in-memory model only. It does not predict real
CNI behaviour or application level effects.
"""
from __future__ import annotations

import threading

from ..analytics.graph import BlastRadiusAnalyzer, build_graph, lateral_exposure
from ..core.errors import FabricError
from ..core.util import new_id, now_iso
from ..simulator.model import ClusterModel, NetworkPolicy


def apply_change(m: ClusterModel, change: dict) -> str:
    """Apply one change to a model. Used both by the twin and by real simulated remediation."""
    t = change["type"]
    if t == "network_policy":
        p = change["policy"]
        m.add_network_policy(NetworkPolicy(p["name"], p["namespace"], p["pod_selector"], p["ingress_from"], p.get("managed_by", "shf")))
        return f"network policy {p['namespace']}/{p['name']} applied"
    if t == "remove_network_policy":
        m.remove_network_policy(change["namespace"], change["name"])
        return "network policy removed"
    if t == "remove_binding":
        rb = m.remove_binding(change.get("namespace"), change["name"])
        return f"role binding {change['name']} {'removed' if rb else 'not found'}"
    if t == "admission_policy":
        m.set_admission_policy(change["id"], change["rule"], change.get("params"), change.get("enforce", True), change.get("namespaces"))
        return f"admission policy {change['id']} enforced"
    if t == "remove_admission_policy":
        m.remove_admission_policy(change["id"])
        return f"admission policy {change['id']} removed"
    if t == "restore_binding":
        b = change["binding"]
        m.bind_role(b["name"], b["role"], [tuple(x) for x in b["subjects"]], b.get("namespace"), b.get("role_namespace"))
        return f"role binding {b['name']} restored"
    if t == "quarantine_pod":
        m.quarantine_pod(change["namespace"], change["pod"])
        return "pod quarantined"
    if t == "isolate_namespace":
        m.isolate_namespace(change["namespace"])
        return "namespace isolated"
    if t == "suspend_service_account":
        m.suspend_service_account(change["namespace"], change["name"])
        return "service account suspended"
    if t == "suspend_deployment":
        m.suspend_deployment(change["namespace"], change["name"])
        return "deployment suspended"
    raise FabricError(f"unknown change type {t}")


def metrics(m: ClusterModel, source: dict | None, severity: str = "high", trusted_keys: set | None = None) -> dict:
    g = build_graph(m)
    lat = lateral_exposure(m, g)
    deps = m.check_dependencies()
    out = {
        "lateral_exposure_total": lat["total"],
        "lateral_per_pod": lat["per_pod"],
        "dependencies_ok": sum(1 for d in deps if d["ok"]),
        "dependencies_total": len(deps),
        "broken_dependencies": [d for d in deps if not d["ok"]],
        "privileged_pods": sum(1 for p in m.pods.values() if any(c.privileged for c in p.spec.containers)),
        "pods_serving": sum(1 for p in m.pods.values() if p.ready and not p.quarantined),
        "would_reject": [],
    }
    for (ns, name), d in m.deployments.items():
        v = [x for x in m.evaluate_admission(ns, d.template) if x["enforce"]]
        if v:
            out["would_reject"].append({"deployment": f"{ns}/{name}", "violations": [x["message"] for x in v],
                                        "trusted": bool(trusted_keys and (ns, name) in trusted_keys)})
    if source:
        br = BlastRadiusAnalyzer().analyze(m, source, severity, g)
        out["blast"] = {"counts": br["counts"], "risk": br["risk"]["score"], "band": br["risk"]["band"],
                        "attack_paths": len(br["attack_paths"]), "affected_workloads": br["affected_workloads"],
                        "affected_namespaces": br["affected_namespaces"], "critical_assets": br["critical_assets"]}
    return out


class DigitalTwin:
    def __init__(self):
        self._snaps: dict[str, dict] = {}
        self._lock = threading.RLock()

    def snapshot(self, c: ClusterModel, label: str = "baseline") -> dict:
        sid = new_id("snap")
        with self._lock:
            self._snaps[sid] = {"id": sid, "label": label, "cluster_id": c.cluster_id, "taken_at": now_iso(), "model": c.clone()}
        return self.snapshot_info(sid)

    def snapshot_info(self, sid: str) -> dict:
        s = self._snaps[sid]
        return {"id": s["id"], "label": s["label"], "cluster_id": s["cluster_id"], "taken_at": s["taken_at"], "summary": s["model"].summary()}

    def snapshots(self) -> list[dict]:
        return [self.snapshot_info(s) for s in self._snaps]

    def evaluate(self, c: ClusterModel, changes: list[dict], source: dict | None = None, severity: str = "high",
                 trusted_keys: set | None = None, base: ClusterModel | None = None) -> dict:
        """Apply changes to a copy of the cluster and compare before and after."""
        twin = (base or c).clone()
        before = metrics(twin, source, severity, trusted_keys)
        applied, errors = [], []
        for ch in changes:
            try:
                applied.append(apply_change(twin, ch))
            except FabricError as e:
                errors.append({"change": ch, "error": e.message})
        after = metrics(twin, source, severity, trusted_keys)
        conflicts = []
        before_broken = {(d["src"], d["dst"]) for d in before["broken_dependencies"]}
        for d in after["broken_dependencies"]:
            if (d["src"], d["dst"]) not in before_broken:
                conflicts.append({"type": "dependency_broken", "detail": f"{d['src']} -> {d['dst']} would stop working ({d['status']})"})
        for r in after["would_reject"]:
            if r["trusted"]:
                conflicts.append({"type": "admission_rejects_trusted_workload", "detail": f"{r['deployment']}: {'; '.join(r['violations'])}"})
        exp_b, exp_a = before["lateral_exposure_total"], after["lateral_exposure_total"]
        reduction = (exp_b - exp_a) / exp_b if exp_b else 0.0
        blast_delta = None
        if source and "blast" in before:
            blast_delta = {"risk_before": before["blast"]["risk"], "risk_after": after["blast"]["risk"],
                           "workloads_before": before["blast"]["counts"]["workloads"], "workloads_after": after["blast"]["counts"]["workloads"],
                           "critical_before": before["blast"]["counts"]["critical_assets"], "critical_after": after["blast"]["counts"]["critical_assets"],
                           "paths_before": before["blast"]["attack_paths"], "paths_after": after["blast"]["attack_paths"]}
        improved = reduction > 0 or (blast_delta and (blast_delta["risk_after"] < blast_delta["risk_before"]))
        admission_gain = len(before["would_reject"]) < len(after["would_reject"]) or after["privileged_pods"] < before["privileged_pods"]
        if errors:
            verdict = "invalid"
        elif conflicts:
            verdict = "conflicts"
        elif improved or admission_gain:
            verdict = "safe_and_effective"
        else:
            verdict = "safe_but_no_measurable_benefit"
        return {
            "verdict": verdict, "safe": not conflicts and not errors, "applied": applied, "errors": errors, "conflicts": conflicts,
            "before": before, "after": after,
            "effectiveness": {"lateral_exposure_reduction": round(reduction, 3), "blast": blast_delta},
            "availability": {"dependencies_before": f"{before['dependencies_ok']}/{before['dependencies_total']}",
                             "dependencies_after": f"{after['dependencies_ok']}/{after['dependencies_total']}"},
            "evaluated_at": now_iso(),
        }

    def run_scenario(self, c: ClusterModel, steps: list[dict], source: dict | None = None) -> dict:
        """Apply steps one at a time on a copy. Report metrics after each step."""
        twin = c.clone()
        timeline = [{"step": "baseline", "metrics": metrics(twin, source)}]
        for i, ch in enumerate(steps, 1):
            try:
                msg = apply_change(twin, ch)
                ok = True
            except FabricError as e:
                msg, ok = e.message, False
            timeline.append({"step": f"{i}:{ch['type']}", "ok": ok, "message": msg, "metrics": metrics(twin, source)})
        return {"timeline": timeline}
