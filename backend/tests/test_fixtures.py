"""Replays the sensor fixture files in simulator/fixtures through the real API."""
import json
from pathlib import Path

from tests.conftest import pod_name

FIX = Path(__file__).resolve().parents[2] / "simulator" / "fixtures"


def load(name, pod):
    return json.loads((FIX / name).read_text(encoding="utf-8").replace("REPLACE_POD", pod))


def test_falco_fixture_creates_detection_and_incident(client):
    c = client.app_.state.platform.cluster("cluster-01")
    r = client.post("/api/v1/events/falco", json={"cluster_id": "cluster-01", "payload": load("falco_shell.json", pod_name(c, "production", "payment-api"))}).json()
    det = client.get("/api/v1/detections").json()[0]
    assert r["incident_ids"] and det["rule_id"] == "SHF-003" and det["event_id"] == r["event_id"]


def test_tetragon_fixture_is_contained(client):
    c = client.app_.state.platform.cluster("cluster-01")
    pod = pod_name(c, "monitoring", "prometheus")
    r = client.post("/api/v1/events/tetragon", json={"cluster_id": "cluster-01", "payload": load("tetragon_exec.json", pod)}).json()
    assert r["detections"]
    assert c.pods[("monitoring", pod)].quarantined


def test_k8s_audit_fixture_suspends_the_service_account(client):
    r = client.post("/api/v1/events/k8s-audit", json={"cluster_id": "cluster-01", "payload": load("k8s_audit_list_secrets.json", "")}).json()
    assert r["detections"]
    c = client.app_.state.platform.cluster("cluster-01")
    assert c.service_accounts[("staging", "test-sa")].suspended
