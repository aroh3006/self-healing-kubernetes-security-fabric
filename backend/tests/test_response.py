import pytest

from app.response.decision import decide
from app.response.playbooks import PLAYBOOKS
from tests.conftest import event, pod_name


def tgt(c, ns, app):
    return {"kind": "pod", "namespace": ns, "pod": pod_name(c, ns, app)}


def run(platform, name, target, incident="inc-t"):
    return platform.executor.execute(platform.cluster("cluster-01"), name, target, incident)


def test_all_seven_playbooks_registered():
    assert set(PLAYBOOKS) == {"quarantine_workload", "isolate_namespace", "suspend_service_account", "rotate_credentials",
                              "replace_workload", "enforce_network_policy", "suspend_deployment"}


def test_quarantine_playbook_changes_state_and_verifies(platform, cluster):
    t = tgt(cluster, "production", "order-service")
    r = run(platform, "quarantine_workload", t)
    assert r["state"] == "succeeded" and r["preconditions"]["ok"] and r["risk_assessment"]["remaining_replicas"] == 1
    assert all(v["ok"] for v in r["verification"]) and len(r["verification"]) == 3
    assert cluster.pods[("production", t["pod"])].quarantined
    assert r["rollback"]["available"] and r["simulated"]


def test_idempotent_replay_does_not_repeat(platform, cluster):
    t = tgt(cluster, "production", "order-service")
    a = run(platform, "quarantine_workload", t)
    n_audit = platform.audit.count()
    b = run(platform, "quarantine_workload", t)
    assert b["idempotent_replay"] and b["response_id"] == a["response_id"]
    assert platform.audit.count() == n_audit
    assert sum(1 for p in cluster.pods_of_app("production", "order-service") if p.quarantined) == 1


def test_manual_rollback_restores_state(platform, cluster):
    t = tgt(cluster, "production", "order-service")
    r = run(platform, "quarantine_workload", t)
    platform.executor.rollback_response(r["response_id"])
    assert not cluster.pods[("production", t["pod"])].quarantined
    assert platform.executor.get(r["response_id"])["state"] == "rolled_back"


def test_precondition_failure_is_recorded(platform):
    r = run(platform, "quarantine_workload", {"kind": "pod", "namespace": "production", "pod": "ghost"})
    assert r["state"] == "failed" and not r["preconditions"]["ok"]


def test_kill_switch_blocks_execution(platform, cluster):
    platform.kill_switch.set(True)
    t = tgt(cluster, "production", "order-service")
    r = run(platform, "quarantine_workload", t)
    assert r["state"] == "blocked" and "kill switch" in r["error"]
    assert not cluster.pods[("production", t["pod"])].quarantined


def test_protected_namespace_is_refused(platform, cluster):
    cluster.add_namespace("kube-system")
    r = run(platform, "isolate_namespace", {"kind": "namespace", "namespace": "kube-system"})
    assert r["state"] == "blocked"


def test_transient_failure_is_retried(platform, cluster):
    cluster.fail_next("quarantine_pod", 2)
    r = run(platform, "quarantine_workload", tgt(cluster, "production", "order-service"))
    assert r["state"] == "succeeded"
    assert sum(1 for s in r["steps"] if s["step"].startswith("retry")) == 2


def test_persistent_failure_ends_failed_without_partial_state(platform, cluster):
    cluster.fail_next("quarantine_pod", 5)
    t = tgt(cluster, "production", "order-service")
    r = run(platform, "quarantine_workload", t)
    assert r["state"] == "failed"
    assert not cluster.pods[("production", t["pod"])].quarantined


def test_namespace_isolation_playbook(platform, cluster):
    r = run(platform, "isolate_namespace", {"kind": "namespace", "namespace": "staging"})
    assert r["state"] == "succeeded" and cluster.namespaces["staging"].isolated
    platform.executor.rollback_response(r["response_id"])
    assert not cluster.namespaces["staging"].isolated


def test_suspend_service_account_playbook(platform, cluster):
    r = run(platform, "suspend_service_account", {"kind": "service_account", "namespace": "staging", "sa": "test-sa", "sa_namespace": "staging"})
    assert r["state"] == "succeeded"
    assert not cluster.secrets_readable_by("staging", "test-sa")


def test_suspend_deployment_playbook_and_rollback(platform, cluster):
    r = run(platform, "suspend_deployment", {"kind": "deployment", "namespace": "production", "name": "order-service"})
    assert r["state"] == "succeeded" and not cluster.pods_of_app("production", "order-service")
    platform.executor.rollback_response(r["response_id"])
    assert len(cluster.pods_of_app("production", "order-service")) == 2


def test_network_policy_playbook_uses_twin_and_keeps_dependencies(platform, cluster):
    t = tgt(cluster, "staging", "test-runner")
    r = run(platform, "enforce_network_policy", t)
    assert r["state"] == "succeeded", r
    assert "twin" in r["risk_assessment"] and r["risk_assessment"]["twin"]["verdict"].startswith("safe")
    assert all(d["ok"] for d in cluster.check_dependencies())
    platform.executor.rollback_response(r["response_id"])
    assert cluster.can_reach_service(cluster.pods_of_app("staging", "test-runner")[0], cluster.services[("production", "order-service")])


def test_rotate_credentials_not_reversible(platform, cluster):
    r = run(platform, "rotate_credentials", {"kind": "secret", "namespace": "production", "name": "order-db-creds"})
    assert r["state"] == "succeeded" and r["rollback"]["available"] is False
    with pytest.raises(Exception):
        platform.executor.rollback_response(r["response_id"])


def test_every_response_is_audited(platform, cluster):
    run(platform, "quarantine_workload", tgt(cluster, "production", "order-service"))
    actions = {a["action"] for a in platform.audit.list(50)}
    assert {"response.quarantine_workload.start", "response.quarantine_workload.finish"} <= actions
    assert platform.audit.verify()["valid"]


# ---- decision engine ----
def det(sev="high", conf=0.9, cat="x"):
    return {"severity": sev, "confidence": conf, "rule_name": "r", "category": cat}


def blast(score=60, crit=0.5):
    return {"risk": {"score": score, "band": "high", "components": [{"name": "criticality", "value": crit}]}}


def test_low_threat_only_observes():
    d = decide([det("low", 0.2)], blast(5, 0.1), {"quarantine_workload": 0.8}, {"quarantine_workload": 0.2}, {"quarantine_workload": None}, [], {})
    assert d["level"] in ("observe", "alert") and not d["playbooks"]


def test_low_confidence_caps_at_alert():
    d = decide([det("critical", 0.4)], blast(90, 1.0), {"quarantine_workload": 0.8}, {"quarantine_workload": 0.2}, {"quarantine_workload": None}, [], {})
    assert d["level"] == "alert" and any("confidence" in c for c in d["capped_by"])


def test_prefers_least_disruptive_effective_action():
    cands = {"enforce_network_policy": 0.65, "quarantine_workload": 0.85}
    dis = {"enforce_network_policy": 0.1, "quarantine_workload": 0.9}
    d = decide([det("high", 0.75)], blast(70, 0.3), cands, dis, {k: None for k in cands}, [], {})
    assert d["level"] == "contain" and d["playbooks"] == ["enforce_network_policy"]
    assert any(a["playbook"] == "quarantine_workload" and a["outcome"].startswith("rejected") for a in d["alternatives"])


def test_recover_requires_feasible_replacement():
    cands = {"quarantine_workload": 0.8, "replace_workload": 0.95}
    feas = {"quarantine_workload": None, "replace_workload": "no trusted specification"}
    d = decide([det("critical", 0.95)], blast(90, 1.0), cands, {"quarantine_workload": 0.2, "replace_workload": 0.3}, feas, [], {})
    assert d["level"] == "contain" and d["playbooks"] == ["quarantine_workload"]
    assert any("falling back" in n for n in d["explanation"])


def test_autonomy_block_downgrades_to_alert():
    d = decide([det("critical", 0.95)], blast(90, 1.0), {"quarantine_workload": 0.8}, {}, {"quarantine_workload": None}, ["remediation kill switch is engaged"], {})
    assert d["level"] == "alert" and not d["playbooks"] and d["capped_by"]


def test_decision_explains_alternatives_and_components():
    d = decide([det()], blast(), {"quarantine_workload": 0.8, "replace_workload": 0.9}, {}, {"quarantine_workload": None, "replace_workload": None}, [], {})
    assert d["components"] and d["alternatives"] and d["explanation"]
    assert all("outcome" in a for a in d["alternatives"])
