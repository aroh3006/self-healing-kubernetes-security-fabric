"""Playbook executor: idempotency, retries, verification, rollback and audit."""
from __future__ import annotations

import threading
import time

from ..core.audit import AuditLog
from ..core.errors import FabricError, NotFound, SafetyViolation
from ..core.reliability import Deadline, DeadlineExceeded, retry
from ..core.util import new_id, now_iso
from ..simulator.model import ClusterModel, TransientError
from .playbooks import PLAYBOOKS, Ctx
from .safety import RemediationGate


def target_key(t: dict) -> str:
    return "/".join(str(t.get(k, "")) for k in ("kind", "namespace", "pod", "name", "sa"))


class ResponseExecutor:
    def __init__(self, platform, audit: AuditLog, gate: RemediationGate, timeout_s: float = 30.0):
        self.platform, self.audit, self.gate, self.timeout_s = platform, audit, gate, timeout_s
        self.records: dict[str, dict] = {}
        self._ctx: dict[str, Ctx] = {}
        self._by_key: dict[str, str] = {}
        self._lock = threading.RLock()

    def list(self) -> list[dict]:
        return sorted(self.records.values(), key=lambda r: r["started_at"], reverse=True)

    def get(self, rid: str) -> dict:
        r = self.records.get(rid)
        if not r:
            raise NotFound(f"response {rid} not found")
        return r

    def execute(self, cluster: ClusterModel, playbook: str, target: dict, incident_id: str | None = None,
                trigger: list[str] | None = None, actor: str = "response-engine", decision: dict | None = None) -> dict:
        pb = PLAYBOOKS.get(playbook)
        if not pb:
            raise NotFound(f"playbook {playbook} not found")
        key = f"{cluster.cluster_id}:{incident_id or 'manual'}:{playbook}:{target_key(target)}"
        with self._lock:
            prior = self._by_key.get(key)
            if prior and self.records[prior]["state"] in ("succeeded", "running"):
                return {**self.records[prior], "idempotent_replay": True}
            ctx = Ctx(cluster, target, self.platform, incident_id, actor)
            rec = {
                "response_id": new_id("rsp"), "incident_id": incident_id, "cluster_id": cluster.cluster_id, "playbook": playbook,
                "title": pb.title, "trigger": trigger or [], "target": target, "state": "running", "started_at": now_iso(),
                "finished_at": None, "duration_ms": None, "preconditions": {"ok": None, "failures": []}, "risk_assessment": None,
                "steps": [], "verification": [], "rollback": {"available": pb.reversible, "executed": False, "steps": []},
                "decision": decision, "mode": cluster.kind, "simulated": cluster.kind != "real", "error": None,
            }
            self.records[rec["response_id"]] = rec
            self._ctx[rec["response_id"]] = ctx
            self._by_key[key] = rec["response_id"]
        t0 = time.perf_counter()
        ns = target.get("namespace") or target.get("sa_namespace")
        self.audit.append(actor, f"response.{playbook}.start", f"{cluster.cluster_id}/{target_key(target)}", "started",
                          details={"response_id": rec["response_id"], "incident": incident_id, "trigger": trigger})
        try:
            self.gate.check(cluster, ns, playbook)
            fails = pb.preconditions(ctx)
            rec["preconditions"] = {"ok": not fails, "failures": fails}
            if fails:
                raise FabricError("preconditions failed: " + "; ".join(fails))
            rec["risk_assessment"] = pb.assess_risk(ctx)
            deadline = Deadline(self.timeout_s)

            def attempt():
                deadline.check(playbook)
                return pb.execute(ctx)

            steps = retry(attempt, attempts=3, exceptions=(TransientError,),
                          on_retry=lambda i, e: rec["steps"].append({"ts": now_iso(), "step": f"retry {i}: {e}", "ok": False}))
            rec["steps"].extend({"ts": now_iso(), "step": s, "ok": True} for s in steps)
            checks = pb.verify(ctx)
            rec["verification"] = checks
            if checks and not all(c["ok"] for c in checks):
                rec["error"] = "verification failed"
                self._rollback(pb, ctx, rec)
                rec["state"] = "rolled_back" if rec["rollback"]["executed"] else "failed"
            else:
                rec["state"] = "succeeded"
        except SafetyViolation as e:
            rec["state"], rec["error"] = "blocked", e.message
        except (FabricError, DeadlineExceeded, TransientError, RuntimeError) as e:
            rec["error"] = getattr(e, "message", str(e))
            if ctx.state:
                self._rollback(pb, ctx, rec)
            rec["state"] = "rolled_back" if rec["rollback"]["executed"] else "failed"
        rec["finished_at"] = now_iso()
        rec["duration_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        self.audit.append(actor, f"response.{playbook}.finish", f"{cluster.cluster_id}/{target_key(target)}", rec["state"],
                          verification=", ".join(f"{c['name']}={'ok' if c['ok'] else 'FAIL'}" for c in rec["verification"]),
                          details={"response_id": rec["response_id"], "error": rec["error"], "duration_ms": rec["duration_ms"], "steps": [s["step"] for s in rec["steps"]]})
        if hasattr(self.platform, "bus"):
            self.platform.bus.publish("response", {"response_id": rec["response_id"], "playbook": playbook, "state": rec["state"], "incident_id": incident_id})
        return rec

    def _rollback(self, pb, ctx: Ctx, rec: dict) -> None:
        try:
            steps = pb.rollback(ctx)
            rec["rollback"]["steps"] = steps
            rec["rollback"]["executed"] = bool(steps) and pb.reversible
            self.audit.append(ctx.actor, f"response.{pb.name}.rollback", f"{ctx.cluster.cluster_id}", "ok" if steps else "noop",
                              details={"response_id": rec["response_id"], "steps": steps})
        except FabricError as e:
            rec["rollback"]["steps"] = [f"rollback failed: {e.message}"]

    def rollback_response(self, rid: str, actor: str = "operator") -> dict:
        rec = self.get(rid)
        ctx = self._ctx.get(rid)
        pb = PLAYBOOKS[rec["playbook"]]
        if not pb.reversible:
            raise FabricError("this playbook is not reversible")
        if rec["rollback"]["executed"]:
            return rec
        if rec["state"] != "succeeded" or ctx is None:
            raise FabricError(f"cannot roll back a response in state {rec['state']}")
        self.gate.check(ctx.cluster, ctx.target.get("namespace"), "rollback")
        ctx.actor = actor
        self._rollback(pb, ctx, rec)
        rec["state"] = "rolled_back"
        return rec
