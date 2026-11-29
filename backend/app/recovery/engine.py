"""Self-healing recovery lifecycle.

assess -> contain -> credential remediation -> trusted config verification ->
fresh workload -> health validation -> network policy restoration ->
traffic restoration -> recovery verification
"""
from __future__ import annotations

import copy
import threading
import time

from ..core.audit import AuditLog
from ..core.errors import FabricError, SafetyViolation
from ..core.reliability import retry
from ..core.util import new_id, now_iso
from ..identity.secrets import SecretService
from ..simulator.model import ClusterModel, TransientError
from .trust import TrustedSpecStore


class RecoveryFailed(Exception):
    def __init__(self, step: str, reason: str):
        super().__init__(f"{step}: {reason}")
        self.step, self.reason = step, reason


class RecoveryEngine:
    def __init__(self, trust: TrustedSpecStore, secrets: SecretService, audit: AuditLog, gate=None):
        self.trust, self.secrets, self.audit = trust, secrets, audit
        self.gate = gate  # RemediationGate for real clusters
        self.records: dict[str, dict] = {}
        self._by_key: dict[str, str] = {}
        self._lock = threading.RLock()

    def list(self) -> list[dict]:
        return sorted(self.records.values(), key=lambda r: r["started_at"], reverse=True)

    def get(self, rid: str) -> dict | None:
        return self.records.get(rid)

    def recover(self, cluster: ClusterModel, namespace: str, pod_name: str, incident_id: str | None = None,
                actor: str = "recovery-engine", rotate_secrets: bool = True, attempts: int = 3) -> dict:
        key = f"{cluster.cluster_id}/{namespace}/{pod_name}/{incident_id or 'manual'}"
        with self._lock:
            if key in self._by_key:
                existing = self.records[self._by_key[key]]
                if existing["state"] in ("succeeded", "running"):
                    return {**existing, "idempotent_replay": True}
            rec = {
                "recovery_id": new_id("rec"), "incident_id": incident_id, "cluster_id": cluster.cluster_id,
                "target": f"{namespace}/{pod_name}", "state": "running", "started_at": now_iso(), "finished_at": None,
                "duration_ms": None, "trusted_image": None, "trusted_digest": None, "new_pod": None, "steps": [],
                "checkpoints": [], "health": None, "verification": None, "failure": None, "rolled_back": False, "mode": cluster.kind,
            }
            self.records[rec["recovery_id"]] = rec
            self._by_key[key] = rec["recovery_id"]
        t_start = time.perf_counter()
        ctx: dict = {"new_pod": None, "old_quarantined_by_us": False}
        self.audit.append(actor, "recovery.start", rec["target"], "started", details={"recovery_id": rec["recovery_id"], "incident": incident_id})
        try:
            self._run(cluster, namespace, pod_name, rec, ctx, rotate_secrets, attempts)
            rec["state"] = "succeeded"
        except SafetyViolation as e:
            rec["failure"] = {"step": "safety_gate", "reason": e.message}
            rec["state"] = "blocked"
        except RecoveryFailed as f:
            rec["failure"] = {"step": f.step, "reason": f.reason}
            self._rollback(cluster, namespace, pod_name, rec, ctx)
            rec["state"] = "rolled_back" if rec["rolled_back"] else "failed"
        except (FabricError, TransientError) as e:
            rec["failure"] = {"step": "unexpected", "reason": str(e)}
            self._rollback(cluster, namespace, pod_name, rec, ctx)
            rec["state"] = "rolled_back" if rec["rolled_back"] else "failed"
        rec["finished_at"] = now_iso()
        rec["duration_ms"] = round((time.perf_counter() - t_start) * 1000, 2)
        self.audit.append(actor, "recovery.finish", rec["target"], rec["state"],
                          verification="; ".join(f"{c['name']}={'ok' if c['ok'] else 'FAIL'}" for c in (rec["verification"] or {}).get("checks", [])),
                          details={"recovery_id": rec["recovery_id"], "duration_ms": rec["duration_ms"], "failure": rec["failure"], "new_pod": rec["new_pod"]})
        return rec

    # -- internals --
    def _step(self, rec: dict, name: str):
        s = {"name": name, "status": "running", "started_at": now_iso(), "duration_ms": None, "detail": ""}
        rec["steps"].append(s)
        s["_t0"] = time.perf_counter()
        return s

    @staticmethod
    def _done(s: dict, ok: bool, detail: str = "") -> None:
        s["duration_ms"] = round((time.perf_counter() - s.pop("_t0")) * 1000, 2)
        s["status"] = "ok" if ok else "failed"
        s["detail"] = detail

    def _run(self, c: ClusterModel, ns: str, pod_name: str, rec: dict, ctx: dict, rotate: bool, attempts: int) -> None:
        if self.gate is not None:
            self.gate.check(c, ns, "recover")
        # 1 assess
        s = self._step(rec, "assess")
        old = c.pods.get((ns, pod_name))
        if old is None:
            self._done(s, False, "workload not found")
            raise RecoveryFailed("assess", "workload not found")
        if not old.owner or (ns, old.owner) not in c.deployments:
            self._done(s, False, "workload has no owning deployment to restore")
            raise RecoveryFailed("assess", "workload has no owning deployment")
        dep_name = old.owner
        trusted = self.trust.get(c.cluster_id, ns, dep_name)
        if not trusted:
            self._done(s, False, "no trusted specification exists")
            raise RecoveryFailed("assess", "no trusted specification for deployment, refusing to rebuild from live state")
        self._done(s, True, f"owner deployment {dep_name}, trusted spec {trusted['hash'][:12]}")
        rec["checkpoints"].append("assessed")

        # 2 containment
        s = self._step(rec, "containment")
        if not old.quarantined:
            retry(lambda: c.quarantine_pod(ns, pod_name), attempts, exceptions=(TransientError,))
            ctx["old_quarantined_by_us"] = True
        self._done(s, old.quarantined, "quarantined and removed from service endpoints")
        rec["checkpoints"].append("contained")

        # 3 credential remediation
        s = self._step(rec, "credential_remediation")
        if rotate and old.spec.secret_refs:
            results = []
            for ref in old.spec.secret_refs:
                if (ns, ref) in c.secrets:
                    r = self.secrets.rotate(c, ns, ref, reason=f"recovery of {pod_name}", actor="recovery-engine")
                    results.append(f"{ref}: v{r['from_version']}->v{r['to_version']} validated={r['validated']}")
                    if not r["validated"]:
                        self._done(s, False, "; ".join(results))
                        raise RecoveryFailed("credential_remediation", f"rotation of {ref} failed validation")
            self._done(s, True, "; ".join(results) or "no secrets referenced")
        else:
            self._done(s, True, "no credentials to rotate")
        rec["checkpoints"].append("credentials_remediated")

        # 4 trusted configuration verification
        s = self._step(rec, "trusted_config_verification")
        v = self.trust.verify_template(c.cluster_id, ns, dep_name, c.deployments[(ns, dep_name)].template)
        if not v["trusted"]:
            self._done(s, False, "; ".join(v["reasons"]))
            raise RecoveryFailed("trusted_config_verification", "; ".join(v["reasons"]))
        approved = self.trust.approved_digests(c.cluster_id)
        bad = [cn.name for cn in trusted["template"].containers if cn.digest not in approved]
        if bad:
            self._done(s, False, f"unapproved digest in {bad}")
            raise RecoveryFailed("trusted_config_verification", f"image digest of {bad} is not approved")
        rec["trusted_image"] = trusted["template"].containers[0].image
        rec["trusted_digest"] = trusted["template"].containers[0].digest
        detail = "live deployment template drifted from trusted spec, resetting it" if v["drift"] else "live template matches trusted spec"
        if v["drift"]:
            c.deployments[(ns, dep_name)].template = copy.deepcopy(trusted["template"])
        self._done(s, True, detail)
        rec["checkpoints"].append("config_verified")

        # 5 fresh workload
        s = self._step(rec, "fresh_workload_creation")
        new = retry(lambda: c.create_pod_from_spec(ns, dep_name, copy.deepcopy(trusted["template"]), trusted["labels"], bypass_admission=False),
                    attempts, exceptions=(TransientError,))
        ctx["new_pod"] = new.name
        rec["new_pod"] = new.name
        self._done(s, True, f"created {new.name} from trusted template")
        rec["checkpoints"].append("fresh_created")

        # 6 health validation
        s = self._step(rec, "health_validation")
        health = c.health_check(new, approved_digests=approved, expected_hash=trusted["hash"])
        rec["health"] = health
        if not health["healthy"]:
            self._done(s, False, "replacement failed health checks")
            raise RecoveryFailed("health_validation", "replacement workload unhealthy")
        self._done(s, True, "replacement passed health checks")
        rec["checkpoints"].append("healthy")

        # 7 network policy restoration
        s = self._step(rec, "network_policy_restoration")
        restored = []
        for key, pol in self.trust.baseline_policies(c.cluster_id).items():
            if key[0] == ns and key not in c.network_policies:
                c.add_network_policy(copy.deepcopy(pol))
                restored.append(pol.name)
        self._done(s, True, f"restored baseline policies: {restored}" if restored else "baseline policies already in place")
        rec["checkpoints"].append("policies_restored")

        # 8 traffic restoration (old pod removed, new pod serves)
        s = self._step(rec, "traffic_restoration")
        retry(lambda: c.delete_pod(ns, pod_name), attempts, exceptions=(TransientError,))
        replaced_siblings = []
        for sib in list(c.pods_of_app(ns, new.labels.get("app", ""))):
            if sib.name == new.name or (sib.spec.spec_hash() == trusted["hash"] and not sib.compromised):
                continue
            # a sibling replica built from a drifted template is not trustworthy either
            fresh = retry(lambda: c.create_pod_from_spec(ns, dep_name, copy.deepcopy(trusted["template"]), trusted["labels"]),
                          attempts, exceptions=(TransientError,))
            if not c.health_check(fresh, approved, trusted["hash"])["healthy"]:
                raise RecoveryFailed("traffic_restoration", f"replacement for sibling {sib.name} unhealthy")
            ctx.setdefault("siblings", []).append(fresh.name)
            retry(lambda: c.delete_pod(ns, sib.name), attempts, exceptions=(TransientError,))
            replaced_siblings.append(sib.name)
        svc_ok = all(new.name in [p.name for p in c.service_endpoints(sv)] for sv in c.services.values()
                     if sv.namespace == ns and all(new.labels.get(k) == val for k, val in sv.selector.items()))
        self._done(s, svc_ok, ("old workload removed, replacement is in service endpoints" if svc_ok else "replacement missing from endpoints")
                   + (f"; also replaced drifted replicas {replaced_siblings}" if replaced_siblings else ""))
        if not svc_ok:
            raise RecoveryFailed("traffic_restoration", "replacement not serving")
        rec["checkpoints"].append("traffic_restored")

        # 9 verification
        s = self._step(rec, "recovery_verification")
        deps = c.check_dependencies()
        app = new.labels.get("app")
        related = [d for d in deps if d["src"] == f"{ns}/{app}" or d["dst"].endswith(f"/{app}") and d["dst"].startswith(f"{ns}/")]
        checks = [
            {"name": "no_untrusted_pod_for_app", "ok": all(p.spec.spec_hash() == trusted["hash"] and not p.compromised for p in c.pods_of_app(ns, app))},
            {"name": "compromised_pod_removed", "ok": (ns, pod_name) not in c.pods},
            {"name": "replacement_healthy", "ok": c.health_check(new, approved, trusted["hash"])["healthy"]},
            {"name": "declared_dependencies_available", "ok": all(d["ok"] for d in related), "detail": [d for d in related if not d["ok"]]},
        ]
        rec["verification"] = {"checks": checks, "dependencies": related}
        ok = all(x["ok"] for x in checks)
        self._done(s, ok, "all checks passed" if ok else "verification failed")
        if not ok:
            raise RecoveryFailed("recovery_verification", "post-recovery verification failed")
        rec["checkpoints"].append("verified")

    def _rollback(self, c: ClusterModel, ns: str, pod_name: str, rec: dict, ctx: dict) -> None:
        """Return to the safe contained state. The compromised pod stays quarantined."""
        s = self._step(rec, "rollback")
        detail = []
        try:
            if ctx.get("new_pod") and (ns, ctx["new_pod"]) in c.pods:
                c.delete_pod(ns, ctx["new_pod"])
                detail.append(f"removed replacement {ctx['new_pod']}")
            for sib in ctx.get("siblings", []):
                if (ns, sib) in c.pods:
                    c.delete_pod(ns, sib)
                    detail.append(f"removed sibling replacement {sib}")
            old = c.pods.get((ns, pod_name))
            if old is not None and old.quarantined:
                detail.append("original remains quarantined")
            rec["rolled_back"] = bool(detail)
            self._done(s, True, "; ".join(detail) or "nothing to undo")
        except (FabricError, TransientError) as e:
            self._done(s, False, f"rollback incomplete: {e}")
