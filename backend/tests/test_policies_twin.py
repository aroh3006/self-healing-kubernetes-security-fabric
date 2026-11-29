import pytest
import yaml

from app.core.errors import Conflict, FabricError, SafetyViolation
from app.policies import adapters
from app.policies.engine import diff_specs, evaluate_rbac, validate_spec
from app.policies.network import generate_segmentation, naive_deny_all
from tests.conftest import pod_name
from app.simulator.model import ContainerSpec, PodSpec


def runner(c):
    return {"kind": "pod", "namespace": "staging", "pod": pod_name(c, "staging", "test-runner")}


# ---- digital twin ----
def test_twin_catches_dependency_conflict_before_deployment(platform, cluster):
    res = platform.twin.evaluate(cluster, [{"type": "network_policy", "policy": naive_deny_all("production", "order-service")}], runner(cluster))
    assert res["verdict"] == "conflicts" and not res["safe"]
    assert any("web-frontend" in c["detail"] and "order-service" in c["detail"] for c in res["conflicts"])
    assert res["availability"]["dependencies_before"] != res["availability"]["dependencies_after"]
    assert all(d["ok"] for d in cluster.check_dependencies())  # live cluster untouched
    assert ("production", "deny-all-order-service") not in cluster.network_policies


def test_twin_accepts_least_privilege_policy_and_shows_improvement(platform, cluster):
    pol = {"name": "order-ingress", "namespace": "production", "pod_selector": {"app": "order-service"},
           "ingress_from": [{"namespace": "production", "app": "web-frontend"}]}
    res = platform.twin.evaluate(cluster, [{"type": "network_policy", "policy": pol}], runner(cluster))
    assert res["safe"] and res["verdict"] == "safe_and_effective"
    b = res["effectiveness"]["blast"]
    assert b["risk_after"] <= b["risk_before"] and b["workloads_after"] < b["workloads_before"]
    assert res["effectiveness"]["lateral_exposure_reduction"] > 0


def test_twin_admission_conflict_for_trusted_workload(platform, cluster):
    cluster.deployments[("production", "payment-api")].template.containers[0].run_as_non_root = False
    platform.trust.register_from_cluster(cluster)
    res = platform.twin.evaluate(cluster, [{"type": "admission_policy", "id": "nr", "rule": "require_non_root"}],
                                 trusted_keys=platform.trusted_keys(cluster))
    assert res["verdict"] == "conflicts" and res["conflicts"][0]["type"] == "admission_rejects_trusted_workload"


def test_twin_rbac_change_reduces_blast(platform, cluster):
    src = {"kind": "service_account", "namespace": "staging", "sa": "test-sa", "sa_namespace": "staging"}
    res = platform.twin.evaluate(cluster, [{"type": "remove_binding", "namespace": None, "name": "ci-secrets"}], src)
    assert res["safe"]
    assert res["effectiveness"]["blast"]["risk_after"] < res["effectiveness"]["blast"]["risk_before"]


def test_twin_invalid_change_reported(platform, cluster):
    res = platform.twin.evaluate(cluster, [{"type": "isolate_namespace", "namespace": "ghost"}])
    assert res["verdict"] == "invalid" and res["errors"]


def test_twin_scenario_timeline_and_snapshots(platform, cluster):
    out = platform.twin.run_scenario(cluster, [{"type": "isolate_namespace", "namespace": "staging"}], runner(cluster))
    assert len(out["timeline"]) == 2
    assert out["timeline"][1]["metrics"]["blast"]["counts"]["workloads"] < out["timeline"][0]["metrics"]["blast"]["counts"]["workloads"]
    snap = platform.twin.snapshot(cluster, "x")
    assert snap["summary"]["pods"] == cluster.summary()["pods"]
    assert len(platform.twin.snapshots()) >= 2


# ---- policy store ----
def test_policy_validation():
    assert validate_spec("admission", {"rule": "nope"})
    assert validate_spec("admission", {"rule": "allowed_registries"})
    assert not validate_spec("admission", {"rule": "disallow_privileged"})
    assert validate_spec("network", {"name": "x"})
    assert validate_spec("network", {"name": "x", "namespace": "kube-system", "pod_selector": {}, "ingress_from": []})
    assert validate_spec("weird", {})


def test_policy_versioning_compare_rollback(platform):
    s = platform.policy_store
    s.create("p1", "Registries", "admission", "cluster-01", {"rule": "allowed_registries", "params": {"prefixes": ["a/"]}}, "me")
    s.new_version("p1", {"rule": "allowed_registries", "params": {"prefixes": ["a/", "b/"]}, "enforce": False}, "me", "widen")
    d = s.compare("p1", 1, 2)
    assert {x["path"] for x in d["diff"]} == {"params.prefixes", "enforce"}
    s.rollback("p1", 1, "me")
    view = s.view(s.get("p1"))
    assert view["current_version"] == 3 and view["spec"]["params"]["prefixes"] == ["a/"]
    with pytest.raises(FabricError):
        s.create("p2", "bad", "admission", "c", {"rule": "x"}, "me")
    with pytest.raises(Conflict):
        s.create("p1", "dup", "admission", "c", {"rule": "disallow_privileged"}, "me")
    assert diff_specs({"a": 1}, {"a": 1}) == []


def test_exports_are_valid_yaml_with_expected_shape():
    ky = yaml.safe_load(adapters.to_kyverno("block-priv", {"rule": "disallow_privileged", "enforce": True}))
    assert ky["kind"] == "ClusterPolicy" and ky["spec"]["validationFailureAction"] == "Enforce"
    gk = yaml.safe_load(adapters.to_gatekeeper("block-priv", {"rule": "disallow_privileged", "enforce": False}))
    assert gk["kind"] == "K8sPSPPrivilegedContainer" and gk["spec"]["enforcementAction"] == "dryrun"
    np_ = yaml.safe_load(adapters.to_networkpolicy({"name": "n", "namespace": "p", "pod_selector": {"app": "x"},
                                                    "ingress_from": [{"namespace": "p", "app": "web"}]}))
    assert np_["kind"] == "NetworkPolicy" and np_["spec"]["ingress"][0]["from"][0]["podSelector"]["matchLabels"] == {"app": "web"}
    reg = yaml.safe_load(adapters.to_kyverno("r", {"rule": "allowed_registries", "params": {"prefixes": ["reg/"]}}))
    assert "reg/*" in str(reg)


def test_segmentation_generator_preserves_declared_callers(cluster):
    props = {p["name"]: p for p in generate_segmentation(cluster, cluster.pods_of_app("staging", "test-runner")[0])}
    assert "shf-restrict-order-service" in props
    assert props["shf-restrict-order-service"]["ingress_from"] == [{"namespace": "production", "app": "web-frontend"}]
    assert props["shf-restrict-redis"]["ingress_from"] == [{"namespace": "production", "app": "order-service"}]
    assert "shf-restrict-web-frontend" not in props  # external entry point is left open


def test_rbac_findings(cluster):
    f = evaluate_rbac(cluster)
    crit = [x for x in f if x["severity"] == "critical"]
    assert crit and crit[0]["subject"] == "staging/test-sa" and crit[0]["change"]["name"] == "ci-secrets"
    cluster.add_role("god", [{"resources": ["*"], "verbs": ["*"]}])
    assert any(x["issue"] == "wildcard resources or verbs" for x in evaluate_rbac(cluster))


# ---- recommendations ----
def test_recommendation_lifecycle_apply_and_rollback(platform, cluster):
    bad = PodSpec([ContainerSpec("s", "registry.internal.example/s:1", "sha256:" + "d" * 64, privileged=True, run_as_non_root=False)])
    cluster.create_deployment("production", "dbg", bad, 1, {"app": "dbg"})
    platform.ingest({"cluster_id": "cluster-01", "namespace": "production", "pod": pod_name(cluster, "production", "dbg"),
                     "event_type": "privileged_container", "attributes": {"privileged": True, "deployment": "dbg"}})
    rec = next(r for r in platform.recs.list() if "privileged" in r["title"].lower())
    assert rec["status"] == "validated" and rec["validation"]["verdict"] == "safe_and_effective"
    assert rec["expected_benefit"] and rec["operational_impact"] and rec["rollback"]["changes"] and rec["explanation"]
    assert "kyverno" in rec["exports"] and "gatekeeper" in rec["exports"]
    assert "disallow-privileged" not in cluster.admission_policies  # never silently applied
    applied = platform.recs.apply(rec["id"], cluster, "tester", trusted_keys=platform.trusted_keys(cluster))
    assert applied["status"] == "applied" and "disallow-privileged" in cluster.admission_policies
    platform.recs.rollback(rec["id"], cluster, "tester")
    assert "disallow-privileged" not in cluster.admission_policies and rec["status"] == "rolled_back"


def test_recommendation_blocked_when_twin_finds_conflict(platform, cluster):
    rec = platform.recs._make(cluster, "naive", "network", "x", "y", "z",
                              [{"type": "network_policy", "policy": naive_deny_all("production", "order-service")}], [], [], set())
    assert rec["status"] == "blocked"
    with pytest.raises(Conflict):
        platform.recs.apply(rec["id"], cluster, "t")
    assert ("production", "deny-all-order-service") not in cluster.network_policies
    forced = platform.recs.apply(rec["id"], cluster, "admin", force=True)
    assert forced["status"] == "applied"


def test_recommendations_are_deduplicated(platform, cluster):
    platform.refresh_recommendations("cluster-01")
    n = len(platform.recs.list())
    platform.refresh_recommendations("cluster-01")
    assert len(platform.recs.list()) == n


def test_policies_never_applied_to_real_clusters(platform, cluster):
    rec = platform.recs._make(cluster, "t", "admission", "x", "y", "z",
                              [{"type": "admission_policy", "id": "q", "rule": "disallow_privileged"}], [], [], set())
    cluster.kind = "real"
    with pytest.raises(SafetyViolation):
        platform.recs.apply(rec["id"], cluster, "t")
    assert "q" not in cluster.admission_policies
