"""Analysis, response, recovery, secrets, policies, twin, simulations, audit, metrics and stream."""
from __future__ import annotations

import asyncio
import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from ...core.errors import NotFound
from ...core.security import current_role, require_role
from ...policies.network import naive_deny_all
from ...response.playbooks import PLAYBOOKS
from ...services.platform import Platform
from ...simulator import scenarios as scn
from ..deps import get_platform

router = APIRouter()
viewer = Depends(require_role("viewer"))
analyst = Depends(require_role("analyst"))
admin = Depends(require_role("admin"))


# ---- graph and blast radius ----
@router.get("/attack-graph", dependencies=[viewer])
def attack_graph(cluster_id: str | None = None, incident_id: str | None = None, namespace: str | None = None, pod: str | None = None,
                 structural: bool = True, p: Platform = Depends(get_platform)):
    src = {"kind": "pod", "namespace": namespace, "pod": pod} if namespace and pod else None
    return p.graph(cluster_id or p.settings.default_cluster_id, src, incident_id, structural)


@router.get("/blast-radius", dependencies=[viewer])
def blast_radius(namespace: str, pod: str | None = None, kind: str = "pod", name: str | None = None, sa: str | None = None,
                 cluster_id: str | None = None, severity: str = "high", p: Platform = Depends(get_platform)):
    c = p.cluster(cluster_id or p.settings.default_cluster_id)
    target = {"kind": kind, "namespace": namespace, "pod": pod or "", "name": name or "", "sa": sa or "", "sa_namespace": namespace}
    return p.analyzer.analyze(c, target, severity)


# ---- spread, scoring, learner, evaluation ----
class SpreadBody(BaseModel):
    cluster_id: str = "cluster-01"
    target: dict[str, Any]
    trials: int = Field(400, ge=50, le=5000)
    response_times: list[float] = Field(default_factory=lambda: [5.0, 30.0, 120.0])
    horizon: float = Field(900.0, gt=10, le=7200)
    seed: int = 7


@router.post("/spread/simulate", dependencies=[analyst])
def spread_sim(body: SpreadBody, p: Platform = Depends(get_platform)):
    from ...analytics import spread

    with p.lock:
        return spread.simulate(p.cluster(body.cluster_id), body.target, trials=body.trials, seed=body.seed, horizon=body.horizon,
                               response_times=body.response_times)


class ScoreBody(BaseModel):
    cluster_id: str = "cluster-01"
    target: dict[str, Any]
    playbooks: list[str] | None = None


@router.post("/playbooks/score", dependencies=[analyst])
def score_playbooks(body: ScoreBody, p: Platform = Depends(get_platform)):
    """Simulate playbooks on a cloned cluster. Nothing is executed."""
    from ...response import scoring

    with p.lock:
        c = p.cluster(body.cluster_id)
        names = body.playbooks or list(PLAYBOOKS)
        out = []
        for n in names:
            if n not in PLAYBOOKS:
                raise HTTPException(404, f"playbook {n} not found")
            out.append(scoring.simulate(c, n, body.target, set(p.settings.protected_namespaces)) or {"playbook": n, "error": "target not found"})
        return out


@router.get("/learner", dependencies=[viewer])
def learner_state(p: Platform = Depends(get_platform)):
    lr = p.learner
    return {"episodes": lr.episodes, "report": lr.report, "q": {k: dict(v) for k, v in lr.q.items()},
            "note": "Advisory only. The reward is defined by this repository's scoring model."}


class TrainBody(BaseModel):
    episodes: int = Field(600, ge=20, le=5000)
    seed: int = 0
    eval_per_rule: int = Field(20, ge=3, le=100)


@router.post("/learner/train", dependencies=[analyst])
def learner_train(body: TrainBody, p: Platform = Depends(get_platform)):
    from ...simulator.demo import build_demo_cluster

    with p.lock:
        rep = p.learner.train(lambda: build_demo_cluster("learner"), body.episodes, body.seed, set(p.settings.protected_namespaces), body.eval_per_rule)
        p.audit.append("operator", "learner.train", "learner", "ok", details={"episodes": body.episodes, "seed": body.seed})
        return rep


class EvalBody(BaseModel):
    trials: int = Field(50, ge=5, le=500)
    benign: int = Field(5000, ge=100, le=50000)
    seed: int = 11


@router.post("/simulations/evaluation", dependencies=[analyst])
def run_evaluation(body: EvalBody, p: Platform = Depends(get_platform)):
    from ...simulator import evaluation

    if p.settings.mode != "simulation":
        raise HTTPException(403, "evaluation only runs in simulation mode")
    res = evaluation.evaluate(body.trials, body.benign, body.seed)
    p.last_evaluation = res
    p.audit.append("operator", "evaluation.run", "detection", "ok", details={"trials": body.trials, "benign": body.benign})
    return res


@router.get("/simulations/evaluation", dependencies=[viewer])
def last_evaluation(p: Platform = Depends(get_platform)):
    return p.last_evaluation


# ---- incidents ----
@router.get("/incidents", dependencies=[viewer])
def incidents(limit: int = Query(100, le=500), p: Platform = Depends(get_platform)):
    return p.store.list("incident", None, limit)


@router.get("/incidents/{incident_id}", dependencies=[viewer])
def incident(incident_id: str, p: Platform = Depends(get_platform)):
    inc = p.store.get("incident", incident_id)
    if not inc:
        raise HTTPException(404, "incident not found")
    inc["detections"] = [d for d in (p.store.get("detection", i) for i in inc["detection_ids"]) if d]
    inc["responses"] = [p.executor.records.get(r) or p.store.get("response", r) for r in inc["response_ids"]]
    inc["recoveries"] = [p.recovery.get(r) or p.store.get("recovery", r) for r in inc["recovery_ids"]]
    return inc


# ---- responses ----
@router.get("/responses", dependencies=[viewer])
def responses(p: Platform = Depends(get_platform)):
    return p.executor.list()


@router.get("/responses/{rid}", dependencies=[viewer])
def response(rid: str, p: Platform = Depends(get_platform)):
    return p.executor.get(rid)


@router.post("/responses/{rid}/rollback", dependencies=[analyst])
def rollback_response(rid: str, p: Platform = Depends(get_platform)):
    with p.lock:
        rec = p.executor.rollback_response(rid)
        p.store.put("response", rid, rec, rec["cluster_id"])
        return rec


@router.get("/playbooks", dependencies=[viewer])
def playbooks():
    return [pb.info() for pb in PLAYBOOKS.values()]


class ExecuteBody(BaseModel):
    cluster_id: str = "cluster-01"
    target: dict[str, Any]
    incident_id: str | None = None


@router.post("/playbooks/{name}/execute", dependencies=[analyst])
def execute_playbook(name: str, body: ExecuteBody, p: Platform = Depends(get_platform)):
    with p.lock:
        c = p.cluster(body.cluster_id)
        rec = p.executor.execute(c, name, body.target, body.incident_id, actor="operator")
        p.store.put("response", rec["response_id"], rec, c.cluster_id)
        return rec


# ---- recovery ----
@router.get("/recovery", dependencies=[viewer])
def recoveries(p: Platform = Depends(get_platform)):
    return p.recovery.list()


@router.get("/recovery/trusted-specs", dependencies=[viewer])
def trusted_specs(cluster_id: str | None = None, p: Platform = Depends(get_platform)):
    return p.trust.list(cluster_id)


@router.get("/recovery/{rid}", dependencies=[viewer])
def recovery(rid: str, p: Platform = Depends(get_platform)):
    r = p.recovery.get(rid)
    if not r:
        raise HTTPException(404, "recovery not found")
    return r


class RecoverBody(BaseModel):
    cluster_id: str = "cluster-01"
    namespace: str
    pod: str


@router.post("/recovery", dependencies=[analyst])
def start_recovery(body: RecoverBody, p: Platform = Depends(get_platform)):
    with p.lock:
        c = p.cluster(body.cluster_id)
        rec = p.recovery.recover(c, body.namespace, body.pod, None, actor="operator")
        p.store.put("recovery", rec["recovery_id"], rec, c.cluster_id)
        return rec


# ---- secrets ----
@router.get("/secrets", dependencies=[viewer])
def secrets(cluster_id: str | None = None, p: Platform = Depends(get_platform)):
    return p.secrets.inventory(p.cluster(cluster_id or p.settings.default_cluster_id))


@router.get("/secrets/providers", dependencies=[viewer])
def providers():
    from ...identity.secrets import PROVIDERS

    return [{"name": x.name, "status": x.status, "mode": x.mode} for x in PROVIDERS]


class SecretRef(BaseModel):
    cluster_id: str = "cluster-01"
    namespace: str
    name: str
    reason: str = "operator request"


@router.post("/secrets/exposure", dependencies=[analyst])
def mark_exposed(body: SecretRef, p: Platform = Depends(get_platform)):
    with p.lock:
        out = p.secrets.mark_exposed(p.cluster(body.cluster_id), body.namespace, body.name, body.reason)
        p.audit.append("operator", "secret.exposure", f"{body.namespace}/{body.name}", "recorded", details={"reason": body.reason})
        return out


@router.post("/secrets/rotate", dependencies=[analyst])
def rotate(body: SecretRef, p: Platform = Depends(get_platform)):
    with p.lock:
        c = p.cluster(body.cluster_id)
        p.gate.check(c, body.namespace, "rotate_credentials")
        out = p.secrets.rotate(c, body.namespace, body.name, body.reason, actor="operator")
        p.audit.append("operator", "secret.rotate", f"{body.namespace}/{body.name}", "ok" if out["validated"] else "failed",
                       verification="validated" if out["validated"] else "validation failed",
                       details={"from": out["from_version"], "to": out["to_version"], "simulated": out["mode"] == "simulation"})
        return out


# ---- policies ----
class PolicyBody(BaseModel):
    id: str
    name: str
    kind: str
    cluster_id: str = "cluster-01"
    spec: dict[str, Any]
    comment: str = ""


@router.get("/policies", dependencies=[viewer])
def policies(cluster_id: str | None = None, p: Platform = Depends(get_platform)):
    c = p.cluster(cluster_id or p.settings.default_cluster_id)
    stored = p.policy_store.list()
    live = [{"id": k, **v, "source": "cluster"} for k, v in c.admission_policies.items()]
    nets = [{"namespace": n.namespace, "name": n.name, "pod_selector": n.pod_selector, "ingress_from": n.ingress_from, "managed_by": n.managed_by}
            for n in c.network_policies.values()]
    return {"stored": stored, "live_admission": live, "live_network": nets}


@router.post("/policies", dependencies=[analyst])
def create_policy(body: PolicyBody, p: Platform = Depends(get_platform)):
    return p.policy_store.create(body.id, body.name, body.kind, body.cluster_id, body.spec, "operator", body.comment)


class VersionBody(BaseModel):
    spec: dict[str, Any]
    comment: str = ""


@router.post("/policies/{pid}/versions", dependencies=[analyst])
def policy_version(pid: str, body: VersionBody, p: Platform = Depends(get_platform)):
    return p.policy_store.new_version(pid, body.spec, "operator", body.comment)


@router.get("/policies/rbac-findings", dependencies=[viewer])
def rbac(cluster_id: str | None = None, p: Platform = Depends(get_platform)):
    return p.rbac_findings(cluster_id or p.settings.default_cluster_id)


@router.get("/policies/{pid}/compare", dependencies=[viewer])
def compare(pid: str, v1: int, v2: int, p: Platform = Depends(get_platform)):
    return p.policy_store.compare(pid, v1, v2)


class RollbackBody(BaseModel):
    to_version: int


@router.post("/policies/{pid}/rollback", dependencies=[analyst])
def rollback_policy(pid: str, body: RollbackBody, p: Platform = Depends(get_platform)):
    return p.policy_store.rollback(pid, body.to_version, "operator")


@router.get("/policy-recommendations", dependencies=[viewer])
def recommendations(p: Platform = Depends(get_platform)):
    return p.recs.list()


@router.post("/policy-recommendations/refresh", dependencies=[analyst])
def refresh_recs(cluster_id: str | None = None, p: Platform = Depends(get_platform)):
    with p.lock:
        return p.refresh_recommendations(cluster_id or p.settings.default_cluster_id)


class ApplyBody(BaseModel):
    force: bool = False


@router.post("/policy-recommendations/{rid}/apply", dependencies=[analyst])
def apply_rec(rid: str, body: ApplyBody, request: Request, role: str = Depends(current_role), p: Platform = Depends(get_platform)):
    if body.force and role != "admin":
        raise HTTPException(403, "force requires admin")
    with p.lock:
        rec = p.recs.get(rid)
        c = p.cluster(rec["cluster_id"])
        return p.recs.apply(rid, c, "operator", body.force, p.trusted_keys(c))


@router.post("/policy-recommendations/{rid}/rollback", dependencies=[analyst])
def rollback_rec(rid: str, p: Platform = Depends(get_platform)):
    with p.lock:
        rec = p.recs.get(rid)
        return p.recs.rollback(rid, p.cluster(rec["cluster_id"]), "operator")


# ---- digital twin ----
class TwinBody(BaseModel):
    cluster_id: str = "cluster-01"
    changes: list[dict[str, Any]]
    source: dict[str, Any] | None = None
    severity: str = "high"


@router.post("/digital-twin/evaluate", dependencies=[analyst])
def twin_eval(body: TwinBody, p: Platform = Depends(get_platform)):
    with p.lock:
        c = p.cluster(body.cluster_id)
        return p.twin.evaluate(c, body.changes, body.source, body.severity, p.trusted_keys(c))


@router.post("/digital-twin/scenario", dependencies=[analyst])
def twin_scenario(body: TwinBody, p: Platform = Depends(get_platform)):
    with p.lock:
        return p.twin.run_scenario(p.cluster(body.cluster_id), body.changes, body.source)


@router.get("/digital-twin/snapshots", dependencies=[viewer])
def snapshots(p: Platform = Depends(get_platform)):
    return p.twin.snapshots()


@router.post("/digital-twin/snapshots", dependencies=[analyst])
def take_snapshot(cluster_id: str | None = None, label: str = "manual", p: Platform = Depends(get_platform)):
    with p.lock:
        return p.twin.snapshot(p.cluster(cluster_id or p.settings.default_cluster_id), label)


@router.get("/digital-twin/samples", dependencies=[viewer])
def twin_samples(cluster_id: str | None = None, p: Platform = Depends(get_platform)):
    """Ready made proposals so the UI can demonstrate the twin, including a deliberately blunt one."""
    c = p.cluster(cluster_id or p.settings.default_cluster_id)
    ns = "production"
    return [
        {"title": "Deny all ingress to order-service (blunt)", "source": {"kind": "pod", "namespace": "staging", "pod": next(iter(x.name for x in c.pods_of_app("staging", "test-runner")), "")},
         "changes": [{"type": "network_policy", "policy": naive_deny_all(ns, "order-service")}]},
        {"title": "Allow only web-frontend into order-service", "source": {"kind": "pod", "namespace": "staging", "pod": next(iter(x.name for x in c.pods_of_app("staging", "test-runner")), "")},
         "changes": [{"type": "network_policy", "policy": {"name": "order-ingress", "namespace": ns, "pod_selector": {"app": "order-service"},
                                                           "ingress_from": [{"namespace": ns, "app": "web-frontend"}]}}]},
        {"title": "Block privileged containers", "source": None,
         "changes": [{"type": "admission_policy", "id": "disallow-privileged", "rule": "disallow_privileged", "enforce": True}]},
        {"title": "Remove cluster wide secret reader from test-sa", "source": {"kind": "service_account", "namespace": "staging", "sa": "test-sa", "sa_namespace": "staging"},
         "changes": [{"type": "remove_binding", "namespace": None, "name": "ci-secrets"}]},
    ]


# ---- simulations ----
_runs: list[dict] = []


@router.get("/simulations/scenarios", dependencies=[viewer])
def scenario_catalog():
    return scn.catalog()


class RunBody(BaseModel):
    scenario_id: str
    reset: bool = True


@router.post("/simulations/run", dependencies=[analyst])
def run(body: RunBody, p: Platform = Depends(get_platform)):
    if p.settings.mode != "simulation":
        raise HTTPException(403, "scenarios only run in simulation mode")
    res = scn.run_scenario(p, body.scenario_id, body.reset)
    _runs.append({k: res[k] for k in ("scenario", "title", "passed", "duration_ms", "started_at")})
    del _runs[:-50]
    return res


@router.get("/simulations/runs", dependencies=[viewer])
def runs():
    return list(reversed(_runs))


@router.post("/simulations/reset", dependencies=[admin])
def reset(p: Platform = Depends(get_platform)):
    if p.settings.mode != "simulation":
        raise HTTPException(403, "reset only in simulation mode")
    p.reset()
    return {"status": "reset", "clusters": list(p.clusters)}


# ---- audit ----
@router.get("/audit", dependencies=[viewer])
def audit(limit: int = Query(200, le=1000), offset: int = 0, action: str | None = None, p: Platform = Depends(get_platform)):
    return {"total": p.audit.count(), "records": p.audit.list(limit, offset, action)}


@router.get("/audit/verify", dependencies=[viewer])
def audit_verify(p: Platform = Depends(get_platform)):
    return p.audit.verify()


# ---- metrics ----
@router.get("/metrics", dependencies=[viewer])
def metrics(p: Platform = Depends(get_platform)):
    return p.metrics()


@router.get("/metrics/prometheus", dependencies=[viewer], response_class=PlainTextResponse)
def prom(p: Platform = Depends(get_platform)):
    m = p.metrics()
    lines = []

    def g(name, help_, value, labels=""):
        lines.extend([f"# HELP {name} {help_}", f"# TYPE {name} gauge", f"{name}{labels} {value}"])

    g("shf_events_ingested_total", "Events ingested", m["events_ingested"])
    g("shf_detections_total", "Detections created", m["detections"])
    g("shf_incidents_open", "Open incidents", m["incidents_open"])
    g("shf_quarantined_workloads", "Quarantined workloads", m["quarantined_workloads"])
    g("shf_current_risk_score", "Highest open incident risk score", m["current_risk_score"])
    g("shf_kill_switch_engaged", "Kill switch state", 1 if m["kill_switch"] else 0)
    for sev, n in m["detections_by_severity"].items():
        g("shf_detections_by_severity", "Detections by severity", n, f'{{severity="{sev}"}}')
    return "\n".join(lines) + "\n"


# ---- live stream (SSE) ----
@router.get("/stream")
async def stream(request: Request, p: Platform = Depends(get_platform), _role: str = Depends(require_role("viewer"))):
    loop, q = p.bus.subscribe()

    async def gen():
        try:
            yield f"event: hello\ndata: {json.dumps({'mode': p.settings.mode, 'kill_switch': p.kill_switch.engaged})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=15)
                    yield f"id: {msg['id']}\nevent: {msg['topic']}\ndata: {json.dumps(msg['data'], default=str)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            p.bus.unsubscribe(loop, q)

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
