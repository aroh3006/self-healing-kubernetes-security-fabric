"""Policy store (versioning, validation, comparison, rollback), RBAC evaluation
and the recommendation engine. Real cluster policies are never mutated here."""
from __future__ import annotations

import threading
from dataclasses import asdict

from ..core.audit import AuditLog
from ..core.errors import Conflict, FabricError, NotFound, SafetyViolation
from ..core.util import new_id, now_iso, short_hash
from ..simulator.model import ClusterModel
from ..twin.engine import DigitalTwin, apply_change, metrics
from . import adapters
from .network import generate_segmentation

ADMISSION_RULES = {"disallow_privileged", "require_non_root", "disallow_privilege_escalation", "disallow_host_path", "allowed_registries"}


def validate_spec(kind: str, spec: dict) -> list[str]:
    errs = []
    if kind == "admission":
        if spec.get("rule") not in ADMISSION_RULES:
            errs.append(f"rule must be one of {sorted(ADMISSION_RULES)}")
        if spec.get("rule") == "allowed_registries" and not spec.get("params", {}).get("prefixes"):
            errs.append("allowed_registries requires params.prefixes")
    elif kind == "network":
        for k in ("name", "namespace", "pod_selector", "ingress_from"):
            if k not in spec:
                errs.append(f"missing field {k}")
        if "ingress_from" in spec and not isinstance(spec["ingress_from"], list):
            errs.append("ingress_from must be a list")
        if spec.get("namespace") in ("kube-system", "kube-public", "kube-node-lease"):
            errs.append("protected namespace")
    elif kind == "rbac":
        if "name" not in spec:
            errs.append("missing field name")
    else:
        errs.append(f"unknown policy kind {kind}")
    return errs


def to_change(kind: str, policy_id: str, spec: dict) -> dict:
    if kind == "admission":
        return {"type": "admission_policy", "id": policy_id, **spec}
    if kind == "network":
        return {"type": "network_policy", "policy": spec}
    if kind == "rbac":
        return {"type": "remove_binding", "namespace": spec.get("namespace"), "name": spec["name"]}
    raise FabricError(f"unknown kind {kind}")


def diff_specs(a: dict, b: dict, path: str = "") -> list[dict]:
    out = []
    for k in sorted(set(a) | set(b)):
        p = f"{path}.{k}" if path else k
        if k not in a:
            out.append({"path": p, "change": "added", "new": b[k]})
        elif k not in b:
            out.append({"path": p, "change": "removed", "old": a[k]})
        elif isinstance(a[k], dict) and isinstance(b[k], dict):
            out += diff_specs(a[k], b[k], p)
        elif a[k] != b[k]:
            out.append({"path": p, "change": "modified", "old": a[k], "new": b[k]})
    return out


class PolicyStore:
    def __init__(self, audit: AuditLog):
        self.audit = audit
        self._p: dict[str, dict] = {}
        self._lock = threading.RLock()

    def list(self) -> list[dict]:
        return [self.view(p) for p in self._p.values()]

    def view(self, p: dict) -> dict:
        cur = p["versions"][-1]
        return {"id": p["id"], "name": p["name"], "kind": p["kind"], "cluster_id": p["cluster_id"], "current_version": cur["version"],
                "spec": cur["spec"], "applied": p["applied"], "versions": [{k: v for k, v in x.items() if k != "spec"} for x in p["versions"]],
                "exports": adapters.export(p["kind"], p["id"], cur["spec"]) if not validate_spec(p["kind"], cur["spec"]) else {},
                "validation_errors": validate_spec(p["kind"], cur["spec"])}

    def get(self, pid: str) -> dict:
        if pid not in self._p:
            raise NotFound(f"policy {pid} not found")
        return self._p[pid]

    def create(self, pid: str, name: str, kind: str, cluster_id: str, spec: dict, author: str, comment: str = "", applied: bool = False) -> dict:
        errs = validate_spec(kind, spec)
        if errs:
            raise FabricError("policy validation failed", errors=errs)
        with self._lock:
            if pid in self._p:
                raise Conflict(f"policy {pid} exists")
            self._p[pid] = {"id": pid, "name": name, "kind": kind, "cluster_id": cluster_id, "applied": applied,
                            "versions": [{"version": 1, "spec": spec, "created_at": now_iso(), "author": author, "comment": comment}]}
        self.audit.append(author, "policy.create", pid, "ok", details={"kind": kind, "version": 1})
        return self.view(self._p[pid])

    def new_version(self, pid: str, spec: dict, author: str, comment: str = "") -> dict:
        p = self.get(pid)
        errs = validate_spec(p["kind"], spec)
        if errs:
            raise FabricError("policy validation failed", errors=errs)
        with self._lock:
            v = p["versions"][-1]["version"] + 1
            p["versions"].append({"version": v, "spec": spec, "created_at": now_iso(), "author": author, "comment": comment})
        self.audit.append(author, "policy.version", pid, "ok", details={"version": v})
        return self.view(p)

    def compare(self, pid: str, v1: int, v2: int) -> dict:
        p = self.get(pid)
        by = {x["version"]: x for x in p["versions"]}
        if v1 not in by or v2 not in by:
            raise NotFound("version not found")
        return {"policy": pid, "from": v1, "to": v2, "diff": diff_specs(by[v1]["spec"], by[v2]["spec"])}

    def rollback(self, pid: str, to_version: int, author: str) -> dict:
        p = self.get(pid)
        old = next((x for x in p["versions"] if x["version"] == to_version), None)
        if not old:
            raise NotFound("version not found")
        out = self.new_version(pid, dict(old["spec"]), author, f"rollback to v{to_version}")
        self.audit.append(author, "policy.rollback", pid, "ok", details={"to": to_version})
        return out


# ---------------- RBAC evaluation ----------------
def evaluate_rbac(c: ClusterModel) -> list[dict]:
    findings = []
    for (rns, rname), role in c.roles.items():
        for rule in role.rules:
            if "*" in rule["resources"] or "*" in rule["verbs"]:
                findings.append({"id": f"rbac-wildcard-{rname}", "severity": "high", "subject": f"role {rname}",
                                 "issue": "wildcard resources or verbs", "recommendation": "replace wildcards with explicit resources and verbs"})
    for (bns, bname), rb in c.role_bindings.items():
        role = c.roles.get((rb.role_namespace, rb.role))
        if not role:
            continue
        reads_secrets = any("secrets" in r["resources"] and ({"get", "list"} & set(r["verbs"])) for r in role.rules)
        if reads_secrets and bns is None:
            for ns, sa in rb.subjects:
                findings.append({"id": f"rbac-cluster-secrets-{bname}", "severity": "critical", "subject": f"{ns}/{sa}",
                                 "issue": f"service account can read secrets in every namespace through cluster binding {bname}",
                                 "recommendation": "remove the cluster wide binding or scope it to one namespace",
                                 "change": {"type": "remove_binding", "namespace": bns, "name": bname},
                                 "binding": {"name": bname, "namespace": bns, "role": rb.role, "role_namespace": rb.role_namespace,
                                             "subjects": [list(s) for s in rb.subjects]}})
        for ns, sa in rb.subjects:
            if not any(p.namespace == ns and p.spec.service_account == sa for p in c.pods.values()):
                findings.append({"id": f"rbac-unused-{bname}-{sa}", "severity": "low", "subject": f"{ns}/{sa}",
                                 "issue": "binding grants permissions to a service account no running pod uses",
                                 "recommendation": "remove the binding"})
    return findings


# ---------------- recommendations ----------------
class RecommendationEngine:
    def __init__(self, twin: DigitalTwin, audit: AuditLog, gate=None):
        self.twin, self.audit, self.gate = twin, audit, gate
        self.items: dict[str, dict] = {}
        self._lock = threading.RLock()

    def list(self) -> list[dict]:
        return sorted(self.items.values(), key=lambda r: r["created_at"], reverse=True)

    def get(self, rid: str) -> dict:
        if rid not in self.items:
            raise NotFound(f"recommendation {rid} not found")
        return self.items[rid]

    def _make(self, c: ClusterModel, title: str, kind: str, explanation: str, benefit: str, impact: str, changes: list[dict],
              rollback: list[dict], sources: list[str], trusted_keys: set, source: dict | None = None) -> dict | None:
        sig = short_hash(kind, str(sorted(str(ch) for ch in changes)), c.cluster_id, n=12)
        rid = f"rec-{sig}"
        with self._lock:
            ex = self.items.get(rid)
            if ex and ex["status"] in ("proposed", "validated", "applied", "blocked"):
                if sources:
                    ex["sources"] = sorted(set(ex["sources"]) | set(sources))
                return None
        res = self.twin.evaluate(c, changes, source=source, trusted_keys=trusted_keys)
        status = "validated" if res["safe"] else "blocked"
        rec = {"id": rid, "cluster_id": c.cluster_id, "title": title, "kind": kind, "explanation": explanation,
               "expected_benefit": benefit, "operational_impact": impact, "changes": changes, "rollback": {"changes": rollback},
               "sources": sources, "status": status, "created_at": now_iso(),
               "validation": {"verdict": res["verdict"], "safe": res["safe"], "conflicts": res["conflicts"], "effectiveness": res["effectiveness"],
                              "availability": res["availability"], "evaluated_at": res["evaluated_at"]},
               "exports": {}}
        for ch in changes:
            if ch["type"] == "admission_policy":
                rec["exports"].update(adapters.export("admission", ch["id"], ch))
            elif ch["type"] == "network_policy":
                rec["exports"][f"kubernetes/{ch['policy']['name']}"] = adapters.to_networkpolicy(ch["policy"])
        with self._lock:
            self.items[rid] = rec
        self.audit.append("recommendation-engine", "policy.recommend", rid, status, details={"title": title, "verdict": res["verdict"]})
        return rec

    def generate(self, c: ClusterModel, detections: list[dict], incidents: list[dict], failed_actions: list[dict], trusted_keys: set,
                 protected: set[str]) -> list[dict]:
        new = []
        det_ids = lambda cats: [d["detection_id"] for d in detections if d["category"] in cats and d["cluster_id"] == c.cluster_id]  # noqa: E731

        # 1. privileged workloads
        priv_pods = [p for p in c.pods.values() if any(ct.privileged for ct in p.spec.containers)]
        srcs = det_ids({"privileged_container"})
        if (priv_pods or srcs) and "disallow-privileged" not in c.admission_policies:
            names = ", ".join(f"{p.namespace}/{p.name}" for p in priv_pods) or "none currently running"
            r = self._make(c, "Block privileged containers at admission", "admission",
                           f"Privileged containers can reach the node and every workload on it. Currently privileged: {names}.",
                           "Prevents creation of privileged workloads in all namespaces.",
                           "Existing privileged pods keep running until recreated. Workloads that legitimately need privilege (none found among trusted deployments) would be rejected.",
                           [{"type": "admission_policy", "id": "disallow-privileged", "rule": "disallow_privileged", "enforce": True,
                             "namespaces": None}],
                           [{"type": "remove_admission_policy", "id": "disallow-privileged"}], srcs, trusted_keys)
            if r:
                new.append(r)

        # 2. non-root
        root = [d for d in c.deployments.values() if any(not ct.run_as_non_root for ct in d.template.containers)]
        if root and "require-non-root" not in c.admission_policies and (priv_pods or srcs or det_ids({"privilege_change"})):
            r = self._make(c, "Require non-root containers", "admission",
                           f"{len(root)} deployment(s) allow running as root: " + ", ".join(f"{d.namespace}/{d.name}" for d in root),
                           "Reduces impact of container compromise and privilege escalation.",
                           "Images that assume root will fail admission until fixed.",
                           [{"type": "admission_policy", "id": "require-non-root", "rule": "require_non_root", "enforce": True, "namespaces": None}],
                           [{"type": "remove_admission_policy", "id": "require-non-root"}],
                           det_ids({"privilege_change", "privileged_container"}), trusted_keys)
            if r:
                new.append(r)

        # 3. RBAC reductions
        trigger = det_ids({"sa_misuse", "api_abuse"})
        for f in evaluate_rbac(c):
            if f.get("change") and f["severity"] in ("critical", "high"):
                r = self._make(c, f"Remove cluster wide secret access for {f['subject']}", "rbac", f["issue"],
                               "Removes a path from a low trust workload to secrets in every namespace.",
                               "Workloads relying on the binding lose secret read access. Check for legitimate use first.",
                               [f["change"]], [{"type": "restore_binding", "binding": f["binding"]}], trigger, trusted_keys,
                               source={"kind": "service_account", "namespace": f["subject"].split("/")[0], "sa": f["subject"].split("/")[1],
                                       "sa_namespace": f["subject"].split("/")[0]})
                if r:
                    new.append(r)

        # 4. network segmentation
        lateral = [d for d in detections if d["category"] in ("lateral_movement", "unexpected_network") and d["cluster_id"] == c.cluster_id]
        sources = {(d["namespace"], d["pod"]) for d in lateral}
        for ns, pod in sources:
            p = c.pods.get((ns, pod))
            if not p:
                continue
            props = generate_segmentation(c, p, protected)
            if not props:
                continue
            chg = [{"type": "network_policy", "policy": {k: v for k, v in x.items() if k != "rationale"}} for x in props]
            r = self._make(c, f"Restrict ingress to declared callers (triggered by {ns}/{p.app})", "network",
                           " ".join(x["rationale"] for x in props),
                           "Limits lateral movement. Only declared dependencies keep access.",
                           "Undeclared callers lose access. Declared dependencies are preserved (validated in the digital twin).",
                           chg, [{"type": "remove_network_policy", "namespace": x["namespace"], "name": x["name"]} for x in props],
                           [d["detection_id"] for d in lateral if (d["namespace"], d["pod"]) == (ns, pod)], trusted_keys,
                           source={"kind": "pod", "namespace": ns, "pod": pod})
            if r:
                new.append(r)

        # 5. failed remediation follow-up
        for fa in failed_actions:
            if fa.get("playbook") == "replace_workload" and fa.get("error"):
                target = fa["target"]
                r = self._make(c, f"Register a trusted spec for {target.get('namespace')}/{target.get('pod') or target.get('name')}", "operational",
                               f"Automated recovery failed: {fa['error']}.",
                               "Allows immutable recovery next time.", "No cluster change. Requires human review of the deployment template.",
                               [], [], [fa["response_id"]], trusted_keys)
                if r:
                    new.append(r)
        return new

    def apply(self, rid: str, c: ClusterModel, actor: str, force: bool = False, trusted_keys: set | None = None) -> dict:
        rec = self.get(rid)
        if c.kind == "real":
            raise SafetyViolation("policies are never applied to real clusters by this service. Export the manifest and review it.")
        if self.gate:
            self.gate.check(c, None, "policy.apply")
        if rec["status"] == "applied":
            return rec
        if not rec["changes"]:
            raise FabricError("this recommendation has no automated change")
        # revalidate against current state
        res = self.twin.evaluate(c, rec["changes"], trusted_keys=trusted_keys)
        rec["validation"].update({"verdict": res["verdict"], "safe": res["safe"], "conflicts": res["conflicts"], "reevaluated_at": res["evaluated_at"]})
        if not res["safe"] and not force:
            rec["status"] = "blocked"
            raise Conflict("digital twin found conflicts, refusing to apply", conflicts=res["conflicts"])
        before = metrics(c, None)
        for ch in rec["changes"]:
            apply_change(c, ch)
        after = metrics(c, None)
        rec["applied_at"] = now_iso()
        rec["status"] = "applied"
        rec["post_apply"] = {"dependencies_ok": f"{after['dependencies_ok']}/{after['dependencies_total']}",
                             "lateral_exposure_before": before["lateral_exposure_total"], "lateral_exposure_after": after["lateral_exposure_total"],
                             "privileged_pods": after["privileged_pods"]}
        self.audit.append(actor, "policy.apply", rid, "ok", verification=f"dependencies {rec['post_apply']['dependencies_ok']}",
                          details={"title": rec["title"], "forced": force, **rec["post_apply"]})
        return rec

    def rollback(self, rid: str, c: ClusterModel, actor: str) -> dict:
        rec = self.get(rid)
        if rec["status"] != "applied":
            raise FabricError(f"recommendation is {rec['status']}, nothing to roll back")
        for ch in rec["rollback"]["changes"]:
            apply_change(c, ch)
        rec["status"] = "rolled_back"
        rec["rolled_back_at"] = now_iso()
        self.audit.append(actor, "policy.rollback", rid, "ok", details={"title": rec["title"]})
        return rec
