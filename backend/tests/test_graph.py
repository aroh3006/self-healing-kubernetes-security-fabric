import pytest

from app.analytics.graph import API, BlastRadiusAnalyzer, band, build_graph, lateral_exposure, to_cytoscape, WEIGHTS
from tests.conftest import pod_name


def test_graph_built_from_real_relationships(raw_cluster):
    g = build_graph(raw_cluster)
    c = raw_cluster
    pod = pod_name(c, "production", "payment-api")
    pid = f"pod:production/{pod}"
    rel = lambda a, b: g[a][b]["rel"] if g.has_edge(a, b) else None  # noqa: E731
    assert rel(pid, f"ns:production") == "belongs_to"
    assert rel(pid, f"node:{c.pods[('production', pod)].node}") == "runs_on"
    assert rel("dep:production/payment-api", pid) == "controls"
    assert rel(pid, "sa:production/payment-sa") == "uses"
    assert rel(pid, "secret:production/payment-db-creds") == "uses"
    assert rel("sa:staging/test-sa", "secret:data/postgres-admin") == "has_permission"
    assert rel("secret:production/payment-db-creds", "svc:data/postgres") == "grants_access_to"
    types = {d["type"] for _, d in g.nodes(data=True)}
    assert {"cluster", "node", "namespace", "pod", "container", "service", "serviceaccount", "role", "secret", "deployment", "api"} <= types


def test_netpol_removes_communication_edge(raw_cluster):
    g = build_graph(raw_cluster)
    runner = pod_name(raw_cluster, "staging", "test-runner")
    web = pod_name(raw_cluster, "production", "web-frontend")
    assert not g.has_edge(f"pod:staging/{runner}", "svc:production/payment-api")
    assert g.has_edge(f"pod:production/{web}", "svc:production/payment-api")
    assert g["pod:production/%s" % web]["svc:production/payment-api"]["declared"] is True
    assert g.has_edge(f"pod:staging/{runner}", "svc:production/order-service")
    assert g[f"pod:staging/{runner}"]["svc:production/order-service"]["declared"] is False


def test_blast_radius_reports_counts_and_paths(raw_cluster):
    c = raw_cluster
    br = BlastRadiusAnalyzer().analyze(c, {"kind": "pod", "namespace": "staging", "pod": pod_name(c, "staging", "test-runner")}, "high")
    assert br["counts"]["workloads"] >= 3
    assert any(s.endswith("postgres-admin") for s in br["reachable_secrets"])
    assert br["privilege_exposure"]["cluster_wide"] is True
    assert br["attack_paths"] and br["attack_paths"][0]["rels"]
    assert br["counts"]["critical_assets"] >= 1


def test_risk_score_is_explainable_and_consistent(raw_cluster):
    c = raw_cluster
    br = BlastRadiusAnalyzer().analyze(c, {"kind": "pod", "namespace": "production", "pod": pod_name(c, "production", "payment-api")}, "critical")
    comps = br["risk"]["components"]
    assert {x["name"] for x in comps} == set(WEIGHTS)
    assert all(x["reason"] for x in comps)
    assert br["risk"]["score"] == pytest.approx(sum(x["contribution"] for x in comps), abs=0.5)
    assert band(br["risk"]["score"]) == br["risk"]["band"]
    assert abs(sum(WEIGHTS.values()) - 1.0) < 1e-9


def test_severity_changes_score_monotonically(raw_cluster):
    c = raw_cluster
    t = {"kind": "pod", "namespace": "production", "pod": pod_name(c, "production", "order-service")}
    a = BlastRadiusAnalyzer()
    scores = [a.analyze(c, t, s)["risk"]["score"] for s in ("low", "medium", "high", "critical")]
    assert scores == sorted(scores) and scores[0] < scores[-1]


def test_quarantine_shrinks_graph_reachability(raw_cluster):
    c = raw_cluster
    p = pod_name(c, "production", "order-service")
    before = BlastRadiusAnalyzer().analyze(c, {"kind": "pod", "namespace": "production", "pod": p})
    c.quarantine_pod("production", p)
    after = BlastRadiusAnalyzer().analyze(c, {"kind": "pod", "namespace": "production", "pod": p})
    assert after["counts"]["workloads"] < before["counts"]["workloads"]


def test_privileged_pod_reaches_node_and_its_neighbours(raw_cluster):
    c = raw_cluster
    p = c.pods_of_app("production", "payment-api")[0]
    node = p.node
    c.tamper_pod(p.namespace, p.name, privileged=True)
    br = BlastRadiusAnalyzer().analyze(c, {"kind": "pod", "namespace": p.namespace, "pod": p.name})
    assert br["privilege_exposure"]["node_escape"] is True
    neighbours = [x.name for x in c.pods.values() if x.node == node and x is not p]
    assert all(any(n in w for w in br["affected_workloads"]) for n in neighbours)


def test_missing_source_is_reported_not_raised(raw_cluster):
    br = BlastRadiusAnalyzer().analyze(raw_cluster, {"kind": "pod", "namespace": "production", "pod": "ghost"})
    assert br["source"] is None and br["counts"]["workloads"] == 0


def test_secret_exposure_blast(raw_cluster):
    br = BlastRadiusAnalyzer().analyze(raw_cluster, {"kind": "secret", "namespace": "production", "name": "payment-db-creds"}, "high")
    assert br["counts"]["critical_assets"] >= 1
    assert any("postgres" in w for w in br["affected_workloads"])


def test_internet_exposure_factor(raw_cluster):
    c = raw_cluster
    web = BlastRadiusAnalyzer().analyze(c, {"kind": "pod", "namespace": "production", "pod": pod_name(c, "production", "web-frontend")})
    pg = BlastRadiusAnalyzer().analyze(c, {"kind": "pod", "namespace": "data", "pod": pod_name(c, "data", "postgres")})
    exp = lambda b: next(x for x in b["risk"]["components"] if x["name"] == "exposure")["value"]  # noqa: E731
    assert exp(web) == 1.0 and exp(pg) < 1.0


def test_cytoscape_format_and_highlights(platform):
    c = platform.cluster("cluster-01")
    p = pod_name(c, "staging", "test-runner")
    out = platform.graph("cluster-01", {"kind": "pod", "namespace": "staging", "pod": p})
    assert {"nodes", "edges", "stats"} <= set(out)
    n0 = out["nodes"][0]["data"]
    assert "id" in n0 and "type" in n0
    e0 = out["edges"][0]["data"]
    assert {"id", "source", "target", "rel"} <= set(e0)
    assert any(n["data"]["highlight"] for n in out["nodes"]) and any(n["data"]["affected"] for n in out["nodes"])
    slim = platform.graph("cluster-01", include_structural=False)
    assert len(slim["edges"]) < len(platform.graph("cluster-01")["edges"])


def test_lateral_exposure_drops_with_segmentation(raw_cluster):
    from app.policies.network import generate_segmentation
    from app.simulator.model import NetworkPolicy

    c = raw_cluster
    before = lateral_exposure(c)["total"]
    src = c.pods_of_app("staging", "test-runner")[0]
    for pol in generate_segmentation(c, src):
        c.add_network_policy(NetworkPolicy(pol["name"], pol["namespace"], pol["pod_selector"], pol["ingress_from"]))
    assert lateral_exposure(c)["total"] < before
