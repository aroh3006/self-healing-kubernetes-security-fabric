import pytest

from app.core.errors import AdmissionDenied
from app.simulator.model import ContainerSpec, PodSpec
from app.simulator.scenarios import SCENARIOS, catalog, run_scenario
from tests.conftest import pod_name


@pytest.mark.parametrize("sid", list(SCENARIOS))
def test_scenario_passes(platform, sid):
    res = run_scenario(platform, sid)
    failed = [c for c in res["checks"] if not c["ok"]]
    assert res["passed"], failed
    assert len(res["checks"]) >= 6 and res["phases"]


def test_catalog_defines_expectations_for_every_scenario():
    cat = catalog()
    assert len(cat) == 10
    for s in cat:
        assert s["expected_detection"] and s["initial_state"] and s["expected_response"] and s["expected_final_state"]


def test_scenarios_are_repeatable(platform):
    def shape(res):
        return [(c["name"], c["ok"]) for c in res["checks"]], res["after"]

    for sid in ("compromised-workload", "lateral-movement", "credential-exposure"):
        a = run_scenario(platform, sid)
        b = run_scenario(platform, sid)
        assert shape(a) == shape(b)


def test_scenarios_do_not_leak_state_between_runs(platform):
    run_scenario(platform, "privileged-workload")
    run_scenario(platform, "sa-misuse")
    c = platform.cluster("cluster-01")
    assert not any(ct.privileged for p in c.pods.values() for ct in p.spec.containers)
    assert not c.admission_policies


# ---- the four required end to end scenarios, verified by actual state ----
def test_scenario_a_compromised_workload(platform):
    res = run_scenario(platform, "compromised-workload")
    c = platform.cluster("cluster-01")
    inc = platform.incidents[res["incident_ids"][0]]
    assert inc["status"] == "resolved" and inc["mttr_s"] is not None
    assert inc["blast_radius"]["counts"]["critical_assets"] >= 1
    phases = [t["phase"] for t in inc["timeline"]]
    for p in ("detect", "analysis", "decision", "containment", "recovery", "resolved"):
        assert p in phases
    resp = [platform.executor.get(r) for r in inc["response_ids"]]
    assert [r["playbook"] for r in resp] == ["quarantine_workload", "replace_workload"]
    rec = platform.recovery.get(inc["recovery_ids"][0])
    assert rec["state"] == "succeeded" and rec["trusted_digest"]
    assert all(p.spec.spec_hash() == platform.trust.get("cluster-01", "production", "payment-api")["hash"] for p in c.pods_of_app("production", "payment-api"))
    assert all(d["ok"] for d in c.check_dependencies())
    assert platform.audit.verify()["valid"]
    acts = {a["action"] for a in platform.audit.list(500)}
    assert {"detection.create", "incident.create", "decision.make", "recovery.finish", "response.quarantine_workload.finish"} <= acts


def test_scenario_b_privileged_workload_policy_flow(platform):
    res = run_scenario(platform, "privileged-workload")
    c = platform.cluster("cluster-01")
    assert res["applied_recommendations"]
    rec = platform.recs.get(res["applied_recommendations"][0])
    assert rec["validation"]["verdict"] == "safe_and_effective" and rec["status"] == "applied"
    assert "disallow-privileged" in c.admission_policies
    assert c.deployments[("production", "debug-shell")].suspended and not c.pods_of_app("production", "debug-shell")
    with pytest.raises(AdmissionDenied):
        c.create_deployment("production", "again", PodSpec([ContainerSpec("x", "registry.internal.example/x:1", "sha256:" + "1" * 64, privileged=True)]), 1)
    assert all(d["ok"] for d in c.check_dependencies())


def test_scenario_c_credential_exposure(platform):
    res = run_scenario(platform, "credential-exposure")
    c = platform.cluster("cluster-01")
    inc = platform.incidents[res["incident_ids"][0]]
    assert inc["status"] == "resolved"
    assert c.secrets[("production", "payment-db-creds")].version == 2
    pods = c.dependents_of_secret("production", "payment-db-creds")
    assert pods and all(p.secret_versions["payment-db-creds"] == 2 for p in pods)
    assert c.secrets[("production", "order-db-creds")].version == 1  # unrelated secret untouched
    r = platform.executor.get(inc["response_ids"][0])
    assert r["simulated"] and "validated" in str(r["verification"])
    assert any(a["action"] == "response.rotate_credentials.finish" for a in platform.audit.list(500))


def test_scenario_d_lateral_movement_validated_segmentation(platform):
    res = run_scenario(platform, "lateral-movement")
    c = platform.cluster("cluster-01")
    rec = platform.recs.get(res["applied_recommendations"][0])
    assert rec["validation"]["verdict"] == "safe_and_effective" and rec["validation"]["safe"]
    assert rec["validation"]["effectiveness"]["lateral_exposure_reduction"] > 0
    runner = c.pods_of_app("staging", "test-runner")[0]
    web = c.pods_of_app("production", "web-frontend")[0]
    assert not c.can_reach_service(runner, c.services[("production", "order-service")])
    assert c.can_reach_service(web, c.services[("production", "order-service")])
    assert all(d["ok"] for d in c.check_dependencies())
    inc = platform.incidents[res["incident_ids"][0]]
    assert inc["decision"]["level"] == "alert" and "autonomous response is disabled" in inc["decision"]["capped_by"]


def test_kill_switch_stops_autonomous_response_in_a_scenario(platform):
    platform.kill_switch.set(True)
    res = run_scenario(platform, "cryptomining")
    c = platform.cluster("cluster-01")
    inc = platform.incidents[res["incident_ids"][0]]
    assert inc["decision"]["level"] == "alert" and not inc["response_ids"]
    assert not any(p.quarantined for p in c.pods.values())
    assert not res["passed"]  # expectations assumed autonomy. The runner reports that honestly


def test_duplicate_events_do_not_duplicate_remediation(platform):
    c = platform.cluster("cluster-01")
    pod = pod_name(c, "monitoring", "prometheus")
    e = {"cluster_id": "cluster-01", "namespace": "monitoring", "pod": pod, "event_type": "process_exec", "attributes": {"process": "nmap"}}
    for _ in range(5):
        platform.ingest(dict(e))
    assert len([r for r in platform.executor.list() if r["playbook"] == "quarantine_workload"]) == 1
    assert len(platform.incidents) == 1
    assert next(iter(platform.detection.detections.values())).occurrences == 5


def test_metrics_reflect_real_state(platform):
    assert platform.metrics()["incidents_total"] == 0 and platform.metrics()["response_success_rate"] is None
    run_scenario(platform, "compromised-workload", reset=False)
    m = platform.metrics()
    assert m["incidents_total"] == 1 and m["incidents_resolved"] == 1 and m["recoveries_succeeded"] == 1
    assert m["response_success_rate"] == 1.0 and m["mean_time_to_recover_s"] is not None and m["events_ingested"] == 3
