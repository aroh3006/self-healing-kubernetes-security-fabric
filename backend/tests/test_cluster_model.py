import pytest

from app.core.errors import AdmissionDenied, Conflict, NotFound
from app.simulator.model import ContainerSpec, NetworkPolicy, PodSpec, TransientError
from app.simulator.demo import build_secondary_cluster


def test_demo_cluster_shape(raw_cluster):
    s = raw_cluster.summary()
    assert s["namespaces"] == 5 and s["nodes"] == 3 and s["pods"] == 10 and s["privileged_pods"] == 0
    assert all(d["ok"] for d in raw_cluster.check_dependencies())


def test_deployment_creates_pods_and_service_endpoints(raw_cluster):
    c = raw_cluster
    assert len(c.pods_of_app("production", "payment-api")) == 2
    eps = c.service_endpoints(c.services[("production", "payment-api")])
    assert len(eps) == 2


def test_netpol_blocks_undeclared_and_allows_declared(raw_cluster):
    c = raw_cluster
    web = c.pods_of_app("production", "web-frontend")[0]
    runner = c.pods_of_app("staging", "test-runner")[0]
    assert c.can_reach_service(web, c.services[("production", "payment-api")])
    assert not c.can_reach_service(runner, c.services[("production", "payment-api")])
    assert c.can_reach_service(runner, c.services[("production", "order-service")])  # default allow, a deliberate weakness


def test_quarantine_removes_traffic_and_endpoints(raw_cluster):
    c = raw_cluster
    p = c.pods_of_app("production", "payment-api")[0]
    c.quarantine_pod(p.namespace, p.name)
    web = c.pods_of_app("production", "web-frontend")[0]
    assert not c.can_reach_pod(web, p)
    assert p.name not in [e.name for e in c.service_endpoints(c.services[("production", "payment-api")])]
    c.unquarantine_pod(p.namespace, p.name)
    assert c.can_reach_pod(web, p)


def test_namespace_isolation(raw_cluster):
    c = raw_cluster
    c.isolate_namespace("staging")
    runner = c.pods_of_app("staging", "test-runner")[0]
    assert not c.can_reach_service(runner, c.services[("production", "order-service")])
    c.unisolate_namespace("staging")
    assert c.can_reach_service(runner, c.services[("production", "order-service")])


def test_admission_blocks_privileged_when_policy_set(raw_cluster):
    c = raw_cluster
    bad = PodSpec([ContainerSpec("x", "registry.internal.example/x:1", "sha256:" + "1" * 64, privileged=True)])
    c.create_deployment("production", "ok-before-policy", bad, 1, {"app": "a"}, bypass_admission=False)
    c.set_admission_policy("p1", "disallow_privileged")
    with pytest.raises(AdmissionDenied):
        c.create_deployment("production", "blocked", bad, 1, {"app": "b"})
    assert ("production", "blocked") not in c.deployments


def test_allowed_registries_policy(raw_cluster):
    c = raw_cluster
    c.set_admission_policy("reg", "allowed_registries", {"prefixes": ["registry.internal.example/"]})
    evil = PodSpec([ContainerSpec("x", "docker.io/evil:1", "sha256:" + "2" * 64)])
    with pytest.raises(AdmissionDenied):
        c.create_deployment("production", "evil", evil, 1)


def test_rbac_permissions_and_suspension(raw_cluster):
    c = raw_cluster
    assert c.sa_can("staging", "test-sa", "get", "secrets", "production")
    assert not c.sa_can("production", "web-sa", "get", "secrets", "production")
    c.suspend_service_account("staging", "test-sa")
    assert not c.sa_can("staging", "test-sa", "get", "secrets", "production")
    c.resume_service_account("staging", "test-sa")
    assert c.sa_can("staging", "test-sa", "get", "secrets", "production")


def test_suspend_and_resume_deployment(raw_cluster):
    c = raw_cluster
    c.suspend_deployment("production", "order-service")
    assert not c.pods_of_app("production", "order-service")
    c.resume_deployment("production", "order-service")
    assert len(c.pods_of_app("production", "order-service")) == 2


def test_secret_versions_propagate_to_dependents(raw_cluster):
    c = raw_cluster
    updated = c.set_secret_version("production", "payment-db-creds", 2)
    assert len(updated) == 2
    assert all(p.secret_versions["payment-db-creds"] == 2 for p in c.dependents_of_secret("production", "payment-db-creds"))


def test_health_check_flags_drift(raw_cluster):
    c = raw_cluster
    p = c.pods_of_app("production", "payment-api")[0]
    good_hash = p.spec.spec_hash()
    assert c.health_check(p, expected_hash=good_hash)["healthy"]
    c.tamper_pod(p.namespace, p.name, digest="sha256:" + "f" * 64)
    assert not c.health_check(p, expected_hash=good_hash)["healthy"]


def test_errors_and_conflicts(raw_cluster):
    with pytest.raises(NotFound):
        raw_cluster.pod("production", "ghost")
    with pytest.raises(Conflict):
        raw_cluster.create_deployment("production", "payment-api", PodSpec([]), 1)
    raw_cluster.fail_next("delete_pod")
    p = raw_cluster.pods_of_app("staging", "test-runner")[0]
    with pytest.raises(TransientError):
        raw_cluster.delete_pod(p.namespace, p.name)
    raw_cluster.delete_pod(p.namespace, p.name)


def test_clone_is_independent(raw_cluster):
    twin = raw_cluster.clone()
    twin.suspend_deployment("production", "order-service")
    assert len(raw_cluster.pods_of_app("production", "order-service")) == 2


def test_clusters_are_isolated(platform):
    c1, c2 = platform.cluster("cluster-01"), platform.cluster("cluster-02")
    c1.suspend_deployment("production", "web-frontend")
    assert not c1.pods_of_app("production", "web-frontend")
    assert len(c2.pods_of_app("production", "web-frontend")) == 1
    assert build_secondary_cluster().cluster_id == "cluster-02"
