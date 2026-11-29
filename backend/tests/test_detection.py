import pytest

from app.detection import adapters
from app.detection.engine import DetectionEngine, classify_severity
from app.schemas.events import RuntimeEvent
from tests.conftest import pod_name


def eng():
    return DetectionEngine()


def ev(**kw):
    kw.setdefault("cluster_id", "c")
    kw.setdefault("namespace", "production")
    kw.setdefault("pod", "payment-api-abc12")
    return RuntimeEvent(**kw)


def rules(res):
    return {d.rule_id for d in res.new}


def test_every_rule_can_fire():
    cases = {
        "SHF-001": ev(event_type="privileged_container", attributes={"privileged": True}),
        "SHF-002": ev(event_type="process_exec", attributes={"process": "nmap"}),
        "SHF-003": ev(event_type="shell_spawned", attributes={"process": "bash"}),
        "SHF-004": ev(event_type="sensitive_file_access", attributes={"file": "/etc/shadow"}),
        "SHF-005": ev(event_type="network_connection", attributes={"dest": "203.0.113.5", "dest_port": 443}),
        "SHF-006": ev(event_type="service_account_usage", attributes={"src_ip": "203.0.113.5", "sa": "x"}),
        "SHF-007": ev(event_type="k8s_api_call", attributes={"verb": "list", "resource": "secrets", "sa": "x"}),
        "SHF-008": ev(event_type="workload_change", attributes={"actor": "mallory", "deployment": "d"}),
        "SHF-009": ev(event_type="network_connection", attributes={"dest": "10.0.0.5", "dest_namespace": "data", "dest_service": "redis", "declared": False}),
        "SHF-010": ev(event_type="process_exec", attributes={"process": "xmrig"}),
        "SHF-011": ev(event_type="privilege_change", attributes={"capability": "SYS_ADMIN"}),
        "SHF-013": ev(event_type="credential_exposure", attributes={"secret": "s"}),
    }
    for rid, e in cases.items():
        res = eng().evaluate(e)
        assert rid in rules(res), rid


def test_restart_rule_needs_threshold():
    e = eng()
    hits = [rules(e.evaluate(ev(event_type="container_restart"))) for _ in range(6)]
    assert not any(hits[:4])
    assert any("SHF-012" in h for h in hits[4:])


def _lateral(svc):
    return ev(event_type="network_connection",
              attributes={"dest": "10.0.0.5", "dest_namespace": "data", "dest_service": svc, "declared": False})


def test_lateral_movement_requires_multiple_destinations():
    e = eng()
    d1 = e.evaluate(_lateral("a")).new[0]
    assert d1.confidence < 0.6
    r2 = e.evaluate(_lateral("b"))
    assert r2.new and r2.new[0].confidence >= 0.7
    assert any("scanning" in x for x in r2.new[0].reasons)


def test_declared_dependency_is_not_lateral():
    res = eng().evaluate(ev(event_type="network_connection",
                            attributes={"dest": "10.0.0.5", "dest_namespace": "data", "dest_service": "postgres", "declared": True}))
    assert not res.new


def test_baseline_suppresses_known_behaviour():
    e = eng()
    assert e.evaluate(ev(event_type="baseline_observation", attributes={"process": "bash"})).learned
    res = e.evaluate(ev(event_type="shell_spawned", attributes={"process": "bash"}))
    assert res.new and res.new[0].confidence < 0.4 and res.new[0].severity == "low"


def test_unknown_shell_has_higher_confidence_with_baseline_samples():
    e = eng()
    e.evaluate(ev(event_type="baseline_observation", attributes={"process": "payment-api"}))
    d = e.evaluate(ev(event_type="shell_spawned", attributes={"process": "bash"})).new[0]
    assert d.confidence == pytest.approx(0.8)
    assert any("baseline" in r for r in d.reasons)


def test_dedupe_counts_occurrences_and_escalates():
    e = eng()
    first = e.evaluate(ev(event_type="process_exec", attributes={"process": "xmrig"}))
    assert len(first.new) == 1
    for _ in range(3):
        again = e.evaluate(ev(event_type="process_exec", attributes={"process": "xmrig"}))
        assert not again.new and again.updated and again.suppressed == 1
    d = first.new[0]
    assert d.occurrences == 4 and d.severity == "critical"


def test_false_positive_suppresses_future_hits():
    e = eng()
    d = e.evaluate(ev(event_type="sensitive_file_access", attributes={"file": "/etc/shadow"})).new[0]
    e.mark_false_positive(d.detection_id)
    res = e.evaluate(ev(event_type="sensitive_file_access", attributes={"file": "/etc/shadow"}))
    assert not res.new and res.suppressed == 1
    assert e.stats["false_positive_suppressed"] == 1
    e.clear_false_positive(d.detection_id)
    assert d.status == "open"


def test_rule_configuration():
    e = eng()
    e.configure("SHF-001", {"allowed_namespaces": ["kube-system", "production"]})
    assert not e.evaluate(ev(event_type="privileged_container", attributes={"privileged": True})).new
    e.configure("SHF-001", {"enabled": False})
    assert not e.evaluate(ev(namespace="data", event_type="privileged_container", attributes={"privileged": True})).new
    with pytest.raises(ValueError):
        e.configure("SHF-001", {"bogus": 1})
    with pytest.raises(KeyError):
        e.configure("SHF-999", {})


def test_severity_classification():
    assert classify_severity("high", 0.3, 1) == "medium"
    assert classify_severity("high", 0.95, 3) == "critical"
    assert classify_severity("high", 0.7, 5) == "high"
    assert classify_severity("low", 0.2, 1) == "low"


def test_every_detection_explains_itself():
    for r in eng().evaluate(ev(event_type="process_exec", attributes={"process": "nmap"})).new:
        assert r.reasons and r.mitre and r.recommended_action


def test_external_address_classification():
    from app.detection.rules import is_external

    assert is_external("203.0.113.9") and is_external("8.8.8.8")
    assert not is_external("10.1.2.3") and not is_external("192.168.1.1") and not is_external("127.0.0.1")
    assert not is_external("redis.data.svc")


def test_falco_adapter():
    payload = {"time": "2026-01-01T10:00:00Z", "rule": "Terminal shell in container", "priority": "Notice", "output": "shell spawned",
               "output_fields": {"k8s.ns.name": "production", "k8s.pod.name": "payment-api-x", "container.name": "api",
                                 "proc.name": "bash", "proc.pname": "runc:[exec]", "proc.cmdline": "bash"}}
    e1 = adapters.from_falco(payload, "cluster-01")
    assert e1.event_type == "shell_spawned" and e1.namespace == "production" and e1.source == "falco" and e1.attributes["process"] == "bash"
    e2 = adapters.from_falco({"rule": "Launch Privileged Container", "priority": "Warning", "output_fields": {}}, "c")
    assert e2.event_type == "privileged_container" and e2.attributes["privileged"]


def test_tetragon_adapter():
    exec_rec = {"process_exec": {"process": {"binary": "/usr/bin/nmap", "arguments": "-sn 10.0.0.0/24",
                                              "pod": {"namespace": "production", "name": "p-1", "container": {"name": "c"}}}}}
    e1 = adapters.from_tetragon(exec_rec, "c")
    assert e1.attributes["process"] == "nmap" and e1.event_type == "process_exec"
    kp = {"process_kprobe": {"function_name": "tcp_connect", "process": {"binary": "/bin/x", "pod": {"namespace": "n", "name": "p"}},
                             "args": [{"sock_arg": {"daddr": "203.0.113.9", "dport": 3333}}]}}
    e2 = adapters.from_tetragon(kp, "c")
    assert e2.event_type == "network_connection" and e2.attributes["dest_port"] == 3333
    with pytest.raises(ValueError):
        adapters.from_tetragon({"other": 1}, "c")


def test_k8s_audit_adapter():
    rec = {"verb": "list", "user": {"username": "system:serviceaccount:staging:test-sa"},
           "objectRef": {"resource": "secrets", "namespace": "production"}, "sourceIPs": ["10.0.0.9"]}
    e = adapters.from_k8s_audit(rec, "c")
    assert e.event_type == "k8s_api_call" and e.attributes["sa"] == "test-sa" and e.attributes["target_namespace"] == "production"
    dep = {"verb": "create", "user": {"username": "mallory"}, "objectRef": {"resource": "deployments", "namespace": "production", "name": "x"}}
    assert adapters.from_k8s_audit(dep, "c").event_type == "workload_change"


def test_end_to_end_falco_to_incident(client):
    c = client.app_.state.platform.cluster("cluster-01")
    pod = pod_name(c, "production", "payment-api")
    payload = {"time": "2026-01-01T10:00:00Z", "rule": "Terminal shell in container", "priority": "Notice", "output": "x",
               "output_fields": {"k8s.ns.name": "production", "k8s.pod.name": pod, "container.name": "payment-api", "proc.name": "bash"}}
    r = client.post("/api/v1/events/falco", json={"cluster_id": "cluster-01", "payload": payload})
    assert r.status_code == 200 and r.json()["detections"] and r.json()["incident_ids"]
    assert client.post("/api/v1/events/tetragon", json={"payload": {"zzz": 1}}).status_code == 422
