"""Health, settings, clusters, events and detections."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from ...core.config import validate_environment
from ...core.security import require_role
from ...detection import adapters
from ...integrations.status import integrations
from ...schemas.events import RuntimeEvent
from ...services.platform import Platform
from ..deps import get_platform

router = APIRouter()
viewer = Depends(require_role("viewer"))
analyst = Depends(require_role("analyst"))
admin = Depends(require_role("admin"))
VERSION = "0.1.0"


@router.get("/health")
def health(p: Platform = Depends(get_platform)):
    try:
        db_ok = p.store.count("event") >= 0
    except Exception:
        db_ok = False
    return {"status": "ok" if db_ok else "degraded", "version": VERSION, "mode": p.settings.mode, "database": "ok" if db_ok else "error",
            "clusters": list(p.clusters), "kill_switch": p.kill_switch.engaged, "autonomous_response": p.autonomous,
            "started_at": p.started_at, "warnings": validate_environment(p.settings)}


@router.get("/capabilities", dependencies=[viewer])
def capabilities():
    return {"integrations": integrations()}


@router.get("/settings", dependencies=[viewer])
def get_settings_view(p: Platform = Depends(get_platform)):
    s = p.settings
    return {"mode": s.mode, "auth_enabled": s.auth_enabled, "autonomous_response": p.autonomous, "kill_switch": p.kill_switch.engaged,
            "real_remediation_allowed": s.real_remediation_allowed(), "protected_namespaces": s.protected_namespaces,
            "dedupe_window_seconds": s.dedupe_window_seconds, "correlation_window_seconds": s.correlation_window_seconds,
            "rate_limit_per_minute": s.rate_limit_per_minute}


class Toggle(BaseModel):
    engaged: bool | None = None
    enabled: bool | None = None


@router.post("/settings/kill-switch", dependencies=[admin])
def kill_switch(body: Toggle, p: Platform = Depends(get_platform)):
    if body.engaged is None:
        raise HTTPException(422, "engaged is required")
    p.kill_switch.set(body.engaged)
    p.audit.append("operator", "killswitch.set", "platform", "engaged" if body.engaged else "released")
    p.bus.publish("settings", {"kill_switch": body.engaged})
    return {"kill_switch": p.kill_switch.engaged}


@router.post("/settings/autonomy", dependencies=[admin])
def autonomy(body: Toggle, p: Platform = Depends(get_platform)):
    if body.enabled is None:
        raise HTTPException(422, "enabled is required")
    p.autonomous = body.enabled
    p.audit.append("operator", "autonomy.set", "platform", "enabled" if body.enabled else "disabled")
    p.bus.publish("settings", {"autonomous_response": body.enabled})
    return {"autonomous_response": p.autonomous}


# ---- clusters ----
@router.get("/clusters", dependencies=[viewer])
def clusters(p: Platform = Depends(get_platform)):
    return [c.summary() for c in p.clusters.values()]


@router.get("/clusters/{cluster_id}", dependencies=[viewer])
def cluster(cluster_id: str, p: Platform = Depends(get_platform)):
    c = p.cluster(cluster_id)
    return {**c.summary(), "dependency_status": c.check_dependencies()}


@router.get("/namespaces", dependencies=[viewer])
def namespaces(cluster_id: str | None = None, p: Platform = Depends(get_platform)):
    out = []
    for c in p.clusters.values():
        if cluster_id and c.cluster_id != cluster_id:
            continue
        for ns in c.namespaces.values():
            out.append({"cluster_id": c.cluster_id, "name": ns.name, "isolated": ns.isolated, "criticality": ns.criticality,
                        "pods": sum(1 for x in c.pods.values() if x.namespace == ns.name),
                        "deployments": sum(1 for k in c.deployments if k[0] == ns.name)})
    return out


@router.get("/workloads", dependencies=[viewer])
def workloads(cluster_id: str | None = None, namespace: str | None = None, p: Platform = Depends(get_platform)):
    out = []
    for c in p.clusters.values():
        if cluster_id and c.cluster_id != cluster_id:
            continue
        for pod in c.pods.values():
            if namespace and pod.namespace != namespace:
                continue
            out.append({"cluster_id": c.cluster_id, **c.pod_view(pod)})
    return out


@router.get("/resources", dependencies=[viewer])
def resources(cluster_id: str | None = None, p: Platform = Depends(get_platform)):
    c = p.cluster(cluster_id or p.settings.default_cluster_id)
    return {"cluster": c.summary(), **c.resources()}


# ---- events ----
@router.get("/events", dependencies=[viewer])
def events(limit: int = Query(100, le=1000), cluster_id: str | None = None, p: Platform = Depends(get_platform)):
    return p.store.list("event", cluster_id, limit)


@router.post("/events", dependencies=[analyst])
def post_event(event: RuntimeEvent, p: Platform = Depends(get_platform)):
    return p.ingest(event, actor="api")


@router.post("/events/batch", dependencies=[analyst])
def post_batch(events_: list[RuntimeEvent], p: Platform = Depends(get_platform)):
    if len(events_) > 1000:
        raise HTTPException(413, "batch limited to 1000 events")
    return [p.ingest(e, actor="api") for e in events_]


class SensorPayload(BaseModel):
    cluster_id: str = "cluster-01"
    payload: dict[str, Any]


def _sensor(fn, body: SensorPayload, p: Platform):
    try:
        ev = fn(body.payload, body.cluster_id)
    except (ValueError, KeyError) as e:
        raise HTTPException(422, f"unsupported payload: {e}")
    return p.ingest(ev, actor="sensor")


@router.post("/events/falco", dependencies=[analyst])
def falco(body: SensorPayload, p: Platform = Depends(get_platform)):
    return _sensor(adapters.from_falco, body, p)


@router.post("/events/tetragon", dependencies=[analyst])
def tetragon(body: SensorPayload, p: Platform = Depends(get_platform)):
    return _sensor(adapters.from_tetragon, body, p)


@router.post("/events/k8s-audit", dependencies=[analyst])
def k8s_audit(body: SensorPayload, p: Platform = Depends(get_platform)):
    return _sensor(adapters.from_k8s_audit, body, p)


# ---- detections ----
@router.get("/detections", dependencies=[viewer])
def detections(limit: int = Query(200, le=1000), cluster_id: str | None = None, p: Platform = Depends(get_platform)):
    return p.store.list("detection", cluster_id, limit)


@router.get("/threats", dependencies=[viewer])
def threats(p: Platform = Depends(get_platform)):
    """Open detections with their incident status and recommended action."""
    incs = {i["incident_id"]: i for i in p.incidents.values()}
    out = []
    for d in p.detection.detections.values():
        if d.status != "open":
            continue
        inc = incs.get(d.incident_id or "")
        out.append({**d.model_dump(), "incident_status": inc["status"] if inc else None})
    return sorted(out, key=lambda x: x["created_at"], reverse=True)


@router.post("/detections/{detection_id}/false-positive", dependencies=[analyst])
def false_positive(detection_id: str, p: Platform = Depends(get_platform)):
    with p.lock:
        if detection_id not in p.detection.detections:
            raise HTTPException(404, "detection not found")
        d = p.detection.mark_false_positive(detection_id)
        p.store.put("detection", d.detection_id, d.model_dump(), d.cluster_id)
        p.audit.append("operator", "detection.false_positive", detection_id, "ok", details={"rule": d.rule_id, "fingerprint": d.fingerprint})
        return d


@router.get("/detection-rules", dependencies=[viewer])
def rules(p: Platform = Depends(get_platform)):
    return p.detection.rule_catalog()


@router.patch("/detection-rules/{rule_id}", dependencies=[admin])
def patch_rule(rule_id: str, updates: dict[str, Any], p: Platform = Depends(get_platform)):
    try:
        cfg = p.detection.configure(rule_id, updates)
    except KeyError:
        raise HTTPException(404, "rule not found")
    except ValueError as e:
        raise HTTPException(422, str(e))
    p.audit.append("operator", "rule.configure", rule_id, "ok", details=updates)
    return cfg


@router.get("/baselines", dependencies=[viewer])
def baselines(p: Platform = Depends(get_platform)):
    return p.detection.baselines.summary()
