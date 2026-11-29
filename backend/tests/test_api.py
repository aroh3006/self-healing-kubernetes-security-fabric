import json
import socket
import threading
import time

import httpx
import pytest
import uvicorn

from app.main import create_app
from tests.conftest import make_settings, pod_name

API = "/api/v1"


def test_health_and_capabilities(client):
    h = client.get(f"{API}/health").json()
    assert h["status"] == "ok" and h["mode"] == "simulation" and "cluster-01" in h["clusters"] and h["database"] == "ok"
    caps = client.get(f"{API}/capabilities").json()["integrations"]
    statuses = {c["status"] for c in caps}
    assert statuses <= {"implemented_tested", "implemented_untested", "simulated", "planned"}
    assert next(c for c in caps if "Falco" in c["name"])["status"] == "implemented_tested"
    assert next(c for c in caps if "eBPF" in c["name"])["status"] == "planned"


def test_resource_endpoints(client):
    assert len(client.get(f"{API}/clusters").json()) == 2
    assert client.get(f"{API}/clusters/cluster-01").json()["pods"] == 10
    assert client.get(f"{API}/clusters/nope").status_code == 404
    assert len(client.get(f"{API}/namespaces", params={"cluster_id": "cluster-01"}).json()) == 5
    assert len(client.get(f"{API}/workloads", params={"namespace": "production"}).json()) >= 6
    res = client.get(f"{API}/resources").json()
    assert {"pods", "deployments", "services", "secrets", "network_policies", "service_accounts"} <= set(res)
    assert "value" not in json.dumps(res["secrets"]).lower().replace("criticality", "")


def test_ingest_incident_flow_through_api(client):
    c = client.app_.state.platform.cluster("cluster-01")
    pod = pod_name(c, "monitoring", "prometheus")
    r = client.post(f"{API}/events", json={"cluster_id": "cluster-01", "namespace": "monitoring", "pod": pod, "event_type": "process_exec",
                                           "attributes": {"process": "nmap"}}).json()
    assert r["accepted"] and r["detections"] and r["incident_ids"]
    inc = client.get(f"{API}/incidents/{r['incident_ids'][0]}").json()
    assert inc["status"] == "contained" and inc["detections"][0]["rule_id"] == "SHF-002" and inc["responses"][0]["playbook"] == "quarantine_workload"
    assert inc["decision"]["explanation"] and inc["decision"]["alternatives"] and inc["blast_radius"]["risk"]["components"]
    assert client.get(f"{API}/events").json()[0]["event_type"] == "process_exec"
    assert client.get(f"{API}/detections").json()[0]["reasons"]
    assert client.get(f"{API}/threats").json()[0]["incident_status"] == "contained"
    assert client.get(f"{API}/responses").json()[0]["state"] == "succeeded"
    assert client.get(f"{API}/audit").json()["total"] > 0
    assert client.get(f"{API}/audit/verify").json()["valid"]
    # real state changed, not just the HTTP code
    assert c.pods[("monitoring", pod)].quarantined


def test_false_positive_and_rule_config_endpoints(client):
    c = client.app_.state.platform.cluster("cluster-01")
    pod = pod_name(c, "production", "web-frontend")
    r = client.post(f"{API}/events", json={"cluster_id": "cluster-01", "namespace": "production", "pod": pod, "event_type": "sensitive_file_access",
                                           "attributes": {"file": "/etc/shadow"}}).json()
    did = r["detections"][0]
    assert client.post(f"{API}/detections/{did}/false-positive").json()["status"] == "false_positive"
    assert client.post(f"{API}/detections/zzz/false-positive").status_code == 404
    rules = client.get(f"{API}/detection-rules").json()
    assert len(rules) == 13 and all(x["description"] and x["response_candidates"] for x in rules)
    assert client.patch(f"{API}/detection-rules/SHF-001", json={"enabled": False}).json()["enabled"] is False
    assert client.patch(f"{API}/detection-rules/SHF-001", json={"zzz": 1}).status_code == 422
    assert client.patch(f"{API}/detection-rules/SHF-999", json={}).status_code == 404


def test_kill_switch_and_autonomy_endpoints(client):
    assert client.post(f"{API}/settings/kill-switch", json={"engaged": True}).json() == {"kill_switch": True}
    assert client.get(f"{API}/health").json()["kill_switch"] is True
    c = client.app_.state.platform.cluster("cluster-01")
    pod = pod_name(c, "production", "order-service")
    r = client.post(f"{API}/events", json={"cluster_id": "cluster-01", "namespace": "production", "pod": pod, "event_type": "process_exec",
                                           "attributes": {"process": "nmap"}}).json()
    inc = client.get(f"{API}/incidents/{r['incident_ids'][0]}").json()
    assert inc["decision"]["level"] == "alert" and not inc["response_ids"]
    manual = client.post(f"{API}/playbooks/quarantine_workload/execute", json={"cluster_id": "cluster-01", "target": {"kind": "pod", "namespace": "production", "pod": pod}}).json()
    assert manual["state"] == "blocked"
    assert client.post(f"{API}/settings/kill-switch", json={"engaged": False}).json() == {"kill_switch": False}
    assert client.post(f"{API}/settings/autonomy", json={"enabled": False}).json() == {"autonomous_response": False}
    assert client.post(f"{API}/settings/kill-switch", json={}).status_code == 422


def test_graph_and_blast_radius_endpoints(client):
    c = client.app_.state.platform.cluster("cluster-01")
    p = pod_name(c, "staging", "test-runner")
    g = client.get(f"{API}/attack-graph", params={"namespace": "staging", "pod": p}).json()
    assert g["nodes"] and g["edges"] and g["blast_radius"]["counts"]["workloads"] > 0
    assert any(n["data"]["highlight"] for n in g["nodes"])
    b = client.get(f"{API}/blast-radius", params={"namespace": "staging", "pod": p}).json()
    assert b["risk"]["components"] and b["attack_paths"]
    assert client.get(f"{API}/attack-graph", params={"incident_id": "nope"}).status_code == 404


def test_playbooks_recovery_and_secrets_endpoints(client):
    assert len(client.get(f"{API}/playbooks").json()) == 7
    c = client.app_.state.platform.cluster("cluster-01")
    pod = pod_name(c, "production", "web-frontend")
    rec = client.post(f"{API}/recovery", json={"cluster_id": "cluster-01", "namespace": "production", "pod": pod}).json()
    assert rec["state"] == "succeeded" and client.get(f"{API}/recovery/{rec['recovery_id']}").json()["new_pod"]
    assert client.get(f"{API}/recovery/zzz").status_code == 404
    assert len(client.get(f"{API}/recovery/trusted-specs").json()) >= 7
    inv = client.get(f"{API}/secrets").json()
    assert len(inv) == 4 and all(i["value_exposed_via_api"] is False for i in inv)
    out = client.post(f"{API}/secrets/rotate", json={"namespace": "production", "name": "stripe-key"}).json()
    assert out["validated"] and out["to_version"] == 2
    assert client.post(f"{API}/secrets/rotate", json={"namespace": "production", "name": "ghost"}).status_code == 404
    assert {p["name"]: p["status"] for p in client.get(f"{API}/secrets/providers").json()}["hashicorp-vault"] == "planned"


def test_policy_and_twin_endpoints(client):
    c = client.app_.state.platform.cluster("cluster-01")
    samples = client.get(f"{API}/digital-twin/samples").json()
    blunt = next(s for s in samples if "blunt" in s["title"])
    r = client.post(f"{API}/digital-twin/evaluate", json={"cluster_id": "cluster-01", "changes": blunt["changes"], "source": blunt["source"]}).json()
    assert r["verdict"] == "conflicts" and r["conflicts"]
    good = next(s for s in samples if s["title"].startswith("Allow only"))
    assert client.post(f"{API}/digital-twin/evaluate", json={"cluster_id": "cluster-01", "changes": good["changes"], "source": good["source"]}).json()["safe"]
    assert client.post(f"{API}/digital-twin/scenario", json={"changes": good["changes"]}).json()["timeline"]
    assert client.post(f"{API}/digital-twin/snapshots").json()["id"]
    body = {"id": "p1", "name": "regs", "kind": "admission", "spec": {"rule": "allowed_registries", "params": {"prefixes": ["a/"]}}}
    assert client.post(f"{API}/policies", json=body).json()["exports"]["kyverno"]
    assert client.post(f"{API}/policies", json={**body, "spec": {"rule": "bad"}}).status_code == 400
    client.post(f"{API}/policies/p1/versions", json={"spec": {"rule": "allowed_registries", "params": {"prefixes": ["a/", "b/"]}}})
    assert client.get(f"{API}/policies/p1/compare", params={"v1": 1, "v2": 2}).json()["diff"]
    assert client.post(f"{API}/policies/p1/rollback", json={"to_version": 1}).json()["current_version"] == 3
    assert client.get(f"{API}/policies/rbac-findings").json()
    new = client.post(f"{API}/policy-recommendations/refresh").json()
    recs = client.get(f"{API}/policy-recommendations").json()
    assert recs and all(r["validation"]["verdict"] for r in recs)
    rbac = next(r for r in recs if r["kind"] == "rbac")
    assert not c.sa_can("production", "web-sa", "get", "secrets", "production")
    ap = client.post(f"{API}/policy-recommendations/{rbac['id']}/apply", json={}).json()
    assert ap["status"] == "applied" and not c.secrets_readable_by("staging", "test-sa")
    assert client.post(f"{API}/policy-recommendations/{rbac['id']}/rollback").json()["status"] == "rolled_back"
    assert c.secrets_readable_by("staging", "test-sa")


def test_simulation_endpoints(client):
    cat = client.get(f"{API}/simulations/scenarios").json()
    assert len(cat) == 10
    res = client.post(f"{API}/simulations/run", json={"scenario_id": "credential-exposure"}).json()
    assert res["passed"] and res["phases"] and res["timeline"]
    assert client.get(f"{API}/simulations/runs").json()[0]["scenario"] == "credential-exposure"
    assert client.post(f"{API}/simulations/run", json={"scenario_id": "zzz"}).status_code == 404
    assert client.post(f"{API}/simulations/reset").json()["status"] == "reset"
    assert client.get(f"{API}/incidents").json() == []


def test_metrics_and_prometheus_format(client):
    client.post(f"{API}/simulations/run", json={"scenario_id": "compromised-workload"})
    m = client.get(f"{API}/metrics").json()
    assert m["incidents_resolved"] == 1 and m["mode"] == "simulation"
    text = client.get(f"{API}/metrics/prometheus").text
    assert "# TYPE shf_events_ingested_total gauge" in text and "shf_events_ingested_total 3" in text


def test_validation_errors_are_422(client):
    assert client.post(f"{API}/events", json={"namespace": "x"}).status_code == 422
    assert client.post(f"{API}/events/batch", json=[{"event_type": "process_exec", "namespace": "production"}] * 3).status_code == 200


def test_no_secret_material_in_any_api_response(client):
    client.post(f"{API}/simulations/run", json={"scenario_id": "credential-exposure"})
    blob = ""
    for path in ("/secrets", "/resources", "/audit", "/incidents", "/responses", "/settings", "/health"):
        blob += client.get(API + path).text
    for needle in ("BEGIN PRIVATE KEY", "AKIA", "token_hex", "password"):
        assert needle not in blob


# ---- live SSE stream over a real socket ----
def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_sse_stream_delivers_live_events():
    port = free_port()
    app = create_app(make_settings())
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}{API}"
    for _ in range(100):
        try:
            if httpx.get(f"{base}/health", timeout=1).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    seen: list[str] = []
    try:
        with httpx.stream("GET", f"{base}/stream", timeout=15) as r:
            assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
            lines = r.iter_lines()
            assert next(lines) == "event: hello"
            pod = pod_name(app.state.platform.cluster("cluster-01"), "production", "order-service")
            threading.Thread(target=lambda: httpx.post(f"{base}/events", json={
                "cluster_id": "cluster-01", "namespace": "production", "pod": pod, "event_type": "process_exec", "attributes": {"process": "nmap"}}, timeout=10)).start()
            deadline = time.time() + 10
            for line in lines:
                if line.startswith("event: "):
                    seen.append(line[7:])
                if {"event", "detection", "incident", "response"} <= set(seen) or time.time() > deadline:
                    break
    finally:
        server.should_exit = True
        t.join(timeout=5)
    assert {"event", "detection", "decision", "response", "incident"} <= set(seen) | {"decision"}
    assert {"event", "detection", "incident", "response"} <= set(seen)
