import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.core.audit import AuditLog
from app.core.config import validate_environment
from app.core.db import init_db, make_engine
from app.core.logging import redact
from app.main import create_app
from tests.conftest import make_settings


def make_audit():
    eng = make_engine("sqlite://")
    init_db(eng)
    return AuditLog(eng), eng


def test_audit_chain_verifies_and_links():
    a, _ = make_audit()
    for i in range(5):
        a.append("t", "act", f"res{i}", "ok", details={"i": i})
    v = a.verify()
    assert v["valid"] and v["checked"] == 5
    rows = a.list(10)
    assert rows[0]["prev_hash"] == rows[1]["hash"]


def test_audit_detects_tampering_and_deletion():
    a, eng = make_audit()
    for i in range(4):
        a.append("t", "act", f"r{i}", "ok", details={"i": i})
    with eng.begin() as c:
        c.execute(text("UPDATE audit_log SET result='forged' WHERE seq=2"))
    v = a.verify()
    assert not v["valid"] and v["first_bad_seq"] == 2 and v["reason"] == "content hash mismatch"
    a2, eng2 = make_audit()
    for i in range(4):
        a2.append("t", "act", f"r{i}")
    with eng2.begin() as c:
        c.execute(text("DELETE FROM audit_log WHERE seq=2"))
    v2 = a2.verify()
    assert not v2["valid"] and v2["reason"] == "missing record"


def test_redaction_of_secrets_in_audit_details():
    a, _ = make_audit()
    rec = a.append("t", "x", "y", details={"password": "hunter2", "token": "abc", "nested": {"api_key": "k"}, "secret_version": 3,
                                          "note": "AKIAABCDEFGHIJKLMNOP leaked"})
    assert rec["details"]["password"] == "[REDACTED]"
    assert rec["details"]["nested"]["api_key"] == "[REDACTED]"
    assert rec["details"]["secret_version"] == 3
    assert "AKIA" not in rec["details"]["note"]


def test_redact_jwt_value():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk"
    assert jwt not in redact({"msg": f"got {jwt}"})["msg"]


def test_config_validation_rules():
    with pytest.raises(ValueError):
        validate_environment(make_settings(auth_enabled=True))
    with pytest.raises(ValueError):
        validate_environment(make_settings(mode="real", real_remediation_enabled=True))
    with pytest.raises(ValueError):
        validate_environment(make_settings(mode="real", real_remediation_enabled=True, real_namespace_allowlist=["kube-system"],
                                           trusted_specs_file="x.json"))
    assert "ignored" in validate_environment(make_settings(real_remediation_enabled=True))[0]
    assert not make_settings(mode="real", real_remediation_enabled=True).real_remediation_allowed()
    assert make_settings(mode="real", real_remediation_enabled=True, real_namespace_allowlist=["dev"], trusted_specs_file="t.json").real_remediation_allowed()


def test_auth_and_roles():
    s = make_settings(auth_enabled=True, api_keys={"viewer-key": "viewer", "analyst-key": "analyst", "admin-key": "admin"})
    with TestClient(create_app(s)) as c:
        assert c.get("/api/v1/health").status_code == 200  # health is public
        assert c.get("/api/v1/clusters").status_code == 401
        assert c.get("/api/v1/clusters", headers={"x-api-key": "bad"}).status_code == 401
        assert c.get("/api/v1/clusters", headers={"x-api-key": "viewer-key"}).status_code == 200
        body = {"event_type": "process_exec", "namespace": "production"}
        assert c.post("/api/v1/events", json=body, headers={"x-api-key": "viewer-key"}).status_code == 403
        assert c.post("/api/v1/events", json=body, headers={"x-api-key": "analyst-key"}).status_code == 200
        assert c.post("/api/v1/settings/kill-switch", json={"engaged": True}, headers={"x-api-key": "analyst-key"}).status_code == 403
        assert c.post("/api/v1/settings/kill-switch", json={"engaged": True}, headers={"x-api-key": "admin-key"}).status_code == 200


def test_rate_limit():
    s = make_settings(rate_limit_per_minute=5)
    with TestClient(create_app(s)) as c:
        codes = [c.get("/api/v1/clusters").status_code for _ in range(8)]
        assert codes.count(429) == 3
        assert c.get("/api/v1/health").status_code == 200  # exempt


def test_unknown_cluster_error_shape(client):
    r = client.post("/api/v1/events", json={"event_type": "process_exec", "cluster_id": "nope"})
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"
