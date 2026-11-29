"""Builds the reference demo cluster used by the simulator and scenarios."""
from __future__ import annotations

from .model import ClusterModel, ContainerSpec, NetworkPolicy, PodSpec

APPROVED_REGISTRY = "registry.internal.example/"


def _digest(name: str) -> str:
    import hashlib

    return "sha256:" + hashlib.sha256(f"trusted:{name}".encode()).hexdigest()


def spec(app: str, sa: str, secrets: list[str] | None = None, image_tag: str = "1.0.0") -> PodSpec:
    return PodSpec(
        containers=[ContainerSpec(name=app, image=f"{APPROVED_REGISTRY}{app}:{image_tag}", digest=_digest(f"{app}:{image_tag}"))],
        service_account=sa,
        secret_refs=secrets or [],
    )


def build_demo_cluster(cluster_id: str = "cluster-01") -> ClusterModel:
    c = ClusterModel(cluster_id, name=f"{cluster_id} (simulated)")
    for n in ("node-a", "node-b", "node-c"):
        c.add_node(n)
    for ns, crit in (("production", 0.8), ("data", 1.0), ("monitoring", 0.4), ("staging", 0.2), ("kube-system", 1.0)):
        c.add_namespace(ns, crit)

    # Workloads
    def dep(ns, app, sa, secrets=None, replicas=1, crit=0.5, tier="backend", exposure=None):
        labels = {"app": app, "tier": tier}
        if exposure:
            labels["exposure"] = exposure
        c.create_deployment(ns, app, spec(app, sa, secrets), replicas, labels, criticality=crit)
        c.add_service(ns, app, {"app": app}, exposure=exposure or "internal")

    dep("production", "web-frontend", "web-sa", [], 2, 0.5, "frontend", "external")
    dep("production", "payment-api", "payment-sa", ["payment-db-creds", "stripe-key"], 2, 0.9)
    dep("production", "order-service", "order-sa", ["order-db-creds"], 2, 0.7)
    dep("data", "postgres", "postgres-sa", ["postgres-admin"], 1, 1.0, "db")
    dep("data", "redis", "redis-sa", [], 1, 0.6, "cache")
    dep("monitoring", "prometheus", "prometheus-sa", [], 1, 0.4, "ops")
    dep("staging", "test-runner", "test-sa", [], 1, 0.2, "ci")

    # Secrets (metadata only, values never exist in this model)
    for ns, name, crit, grants in (("production", "payment-db-creds", 0.9, ["data/postgres"]), ("production", "stripe-key", 0.95, []),
                                   ("production", "order-db-creds", 0.8, ["data/postgres"]), ("data", "postgres-admin", 1.0, ["data/postgres"])):
        c.add_secret(ns, name, crit, grants)
    for ns, name in (("production", "payment-db-creds"), ("production", "order-db-creds"), ("data", "postgres-admin"), ("production", "stripe-key")):
        for p in c.pods.values():
            if p.namespace == ns and name in p.spec.secret_refs:
                p.secret_versions[name] = 1

    # RBAC. staging test-sa has a broad cluster-wide secret reader (deliberate weakness).
    c.add_role("pod-reader", [{"resources": ["pods"], "verbs": ["get", "list"]}], namespace=None)
    c.add_role("secret-reader", [{"resources": ["secrets"], "verbs": ["get", "list"]}], namespace=None)
    c.add_role("app-minimal", [{"resources": ["configmaps"], "verbs": ["get"]}], namespace=None)
    c.bind_role("prometheus-pods", "pod-reader", [("monitoring", "prometheus-sa")])
    c.bind_role("ci-secrets", "secret-reader", [("staging", "test-sa")])
    for ns, sa in (("production", "web-sa"), ("production", "payment-sa"), ("production", "order-sa")):
        c.bind_role(f"{sa}-min", "app-minimal", [(ns, sa)], namespace=ns, role_namespace=None)

    # Declared dependencies (the intended communication graph)
    for d in (("production", "web-frontend", "production", "payment-api"),
              ("production", "web-frontend", "production", "order-service"),
              ("production", "payment-api", "data", "postgres"),
              ("production", "order-service", "data", "postgres"),
              ("production", "order-service", "data", "redis")):
        c.add_dependency(*d)

    # Baseline network policies
    c.add_network_policy(NetworkPolicy("postgres-ingress", "data", {"app": "postgres"},
                                       [{"namespace": "production", "app": "payment-api"}, {"namespace": "production", "app": "order-service"}]))
    c.add_network_policy(NetworkPolicy("payment-ingress", "production", {"app": "payment-api"},
                                       [{"app": "web-frontend"}]))
    return c


def build_secondary_cluster(cluster_id: str = "cluster-02") -> ClusterModel:
    """A small second cluster. Used to show per-cluster state isolation."""
    c = ClusterModel(cluster_id, name=f"{cluster_id} (simulated)")
    c.add_node("node-x")
    c.add_namespace("production", 0.8)
    c.create_deployment("production", "web-frontend", spec("web-frontend", "web-sa"), 1, {"app": "web-frontend", "tier": "frontend"}, 0.5)
    c.add_service("production", "web-frontend", {"app": "web-frontend"}, exposure="external")
    return c
