import pytest

from app.core.errors import PreconditionFailed
from app.identity.secrets import PROVIDERS, ExternalSecretsProvider, KubernetesSecretProvider, VaultProvider
from app.simulator.model import ContainerSpec, PodSpec
from tests.conftest import pod_name

EVIL = "sha256:" + "e" * 64


def recover(platform, ns="production", app="payment-api", pod=None, incident="inc-r"):
    c = platform.cluster("cluster-01")
    return platform.recovery.recover(c, ns, pod or pod_name(c, ns, app), incident)


def test_full_recovery_lifecycle(platform, cluster):
    old = pod_name(cluster, "production", "payment-api")
    cluster.tamper_pod("production", old, digest=EVIL)
    rec = recover(platform, pod=old)
    assert rec["state"] == "succeeded", rec["failure"]
    names = [s["name"] for s in rec["steps"]]
    assert names == ["assess", "containment", "credential_remediation", "trusted_config_verification", "fresh_workload_creation",
                     "health_validation", "network_policy_restoration", "traffic_restoration", "recovery_verification"]
    assert all(s["status"] == "ok" for s in rec["steps"])
    assert ("production", old) not in cluster.pods
    new = cluster.pods[("production", rec["new_pod"])]
    assert not new.compromised and new.spec.containers[0].digest != EVIL
    assert new.spec.spec_hash() == platform.trust.get("cluster-01", "production", "payment-api")["hash"]
    assert len(cluster.pods_of_app("production", "payment-api")) == 2
    assert rec["duration_ms"] > 0 and rec["trusted_digest"].startswith("sha256:")
    assert rec["checkpoints"][-1] == "verified"
    assert all(c["ok"] for c in rec["verification"]["checks"])
    assert all(d["ok"] for d in cluster.check_dependencies())


def test_recovery_rotates_credentials_of_the_compromised_workload(platform, cluster):
    recover(platform)
    assert cluster.secrets[("production", "payment-db-creds")].version == 2
    assert cluster.secrets[("production", "stripe-key")].version == 2
    assert cluster.secrets[("production", "order-db-creds")].version == 1


def test_recovery_is_idempotent_per_incident(platform, cluster):
    old = pod_name(cluster, "production", "payment-api")
    a = recover(platform, pod=old)
    b = recover(platform, pod=old)
    assert b["idempotent_replay"] and b["recovery_id"] == a["recovery_id"]
    assert len(cluster.pods_of_app("production", "payment-api")) == 2


def test_recovery_refuses_without_trusted_spec(platform, cluster):
    bad = PodSpec([ContainerSpec("x", "registry.internal.example/x:1", "sha256:" + "1" * 64)])
    cluster.create_deployment("production", "rogue", bad, 1, {"app": "rogue"})
    pod = pod_name(cluster, "production", "rogue")
    rec = recover(platform, pod=pod, incident="inc-rogue")
    assert rec["state"] == "failed" and rec["failure"]["step"] == "assess" and not rec["rolled_back"]
    assert ("production", pod) in cluster.pods and not cluster.pods[("production", pod)].quarantined  # nothing was touched


def test_recovery_never_rebuilds_from_compromised_live_template(platform, cluster):
    dep = cluster.deployments[("production", "payment-api")]
    dep.template = PodSpec([ContainerSpec("payment-api", "evil/x:1", EVIL)], dep.template.service_account, list(dep.template.secret_refs))
    cluster.pods[("production", pod_name(cluster, "production", "payment-api"))].compromised = True
    rec = recover(platform)
    assert rec["state"] == "succeeded"
    assert cluster.deployments[("production", "payment-api")].template.containers[0].digest != EVIL
    assert any("drifted" in s["detail"] for s in rec["steps"])
    assert cluster.pods[("production", rec["new_pod"])].spec.containers[0].image.startswith("registry.internal.example/")


def test_recovery_replaces_drifted_siblings(platform, cluster):
    pods = cluster.pods_of_app("production", "payment-api")
    for p in pods:
        cluster.tamper_pod(p.namespace, p.name, digest=EVIL)
    rec = recover(platform, pod=pods[0].name)
    assert rec["state"] == "succeeded"
    assert all(p.spec.containers[0].digest != EVIL for p in cluster.pods_of_app("production", "payment-api"))


def test_unapproved_digest_in_trusted_store_is_rejected(platform, cluster):
    key = ("cluster-01", "production", "payment-api")
    platform.trust._specs[key]["template"].containers[0].digest = "not-a-digest"
    rec = recover(platform)
    assert rec["state"] in ("failed", "rolled_back") and rec["failure"]["step"] == "trusted_config_verification"
    assert not any(not p.quarantined for p in cluster.pods.values() if p.name == rec["target"].split("/")[1])


def test_failed_recovery_rolls_back_to_contained_state(platform, cluster):
    old = pod_name(cluster, "production", "payment-api")
    cluster.fail_next("create_pod", 5)
    before = len(cluster.pods)
    rec = recover(platform, pod=old)
    assert rec["state"] == "rolled_back" and rec["rolled_back"] and rec["failure"]["step"] == "unexpected"
    assert cluster.pods[("production", old)].quarantined
    assert len(cluster.pods) == before
    assert rec["steps"][-1]["name"] == "rollback"


def test_transient_create_failure_is_retried(platform, cluster):
    cluster.fail_next("create_pod", 2)
    assert recover(platform)["state"] == "succeeded"


def test_recovery_audited_with_timing(platform):
    recover(platform)
    acts = [a["action"] for a in platform.audit.list(100)]
    assert "recovery.start" in acts and "recovery.finish" in acts
    assert platform.audit.verify()["valid"]


def test_real_mode_recovery_gate_blocks_without_opt_in(platform, cluster):
    cluster.kind = "real"
    pod = pod_name(cluster, "production", "payment-api")
    rec = platform.recovery.recover(cluster, "production", pod, "inc-real")
    assert rec["state"] == "blocked" and rec["failure"]["step"] == "safety_gate"
    assert ("production", pod) in cluster.pods and not cluster.pods[("production", pod)].quarantined


# ---- secrets ----
def test_rotation_workflow_and_history(platform, cluster):
    out = platform.secrets.rotate(cluster, "production", "order-db-creds", "test")
    assert out["validated"] and out["from_version"] == 1 and out["to_version"] == 2 and out["mode"] == "simulation"
    assert "SIMULATED" in out["note"]
    assert [s["step"] for s in out["steps"]] == ["identify_dependents", "issue_credential", "update_dependents", "revoke_old_version", "validate"]
    inv = next(i for i in platform.secrets.inventory(cluster) if i["name"] == "order-db-creds")
    assert [v["status"] for v in inv["versions"]] == ["revoked", "active"]
    assert inv["history"][-1]["event"] == "rotated" and inv["stale_dependents"] == []
    assert all(p.secret_versions["order-db-creds"] == 2 for p in cluster.dependents_of_secret("production", "order-db-creds"))


def test_exposure_tracking_then_cleared_by_rotation(platform, cluster):
    platform.secrets.mark_exposed(cluster, "production", "stripe-key", "found in log")
    inv = next(i for i in platform.secrets.inventory(cluster) if i["name"] == "stripe-key")
    assert inv["exposed"] and inv["exposure_reason"] == "found in log"
    platform.secrets.rotate(cluster, "production", "stripe-key")
    inv = next(i for i in platform.secrets.inventory(cluster) if i["name"] == "stripe-key")
    assert not inv["exposed"] and inv["version"] == 2


def test_inventory_never_contains_values(platform, cluster):
    platform.secrets.rotate(cluster, "production", "stripe-key")
    dump = str(platform.secrets.inventory(cluster))
    assert "value" not in {k for i in platform.secrets.inventory(cluster) for k in i} - {"value_exposed_via_api"}
    assert all(len(v["fingerprint"]) == 16 for i in platform.secrets.inventory(cluster) for v in i["versions"])
    assert "token_hex" not in dump


def test_real_providers_are_honest(platform, cluster):
    assert {p.name: p.status for p in PROVIDERS} == {"simulated": "simulated", "kubernetes-secrets": "implemented_untested",
                                                     "external-secrets-operator": "planned", "hashicorp-vault": "planned"}
    for prov in (KubernetesSecretProvider(), ExternalSecretsProvider(), VaultProvider()):
        platform.secrets.provider = prov
        with pytest.raises(PreconditionFailed):
            platform.secrets.rotate(cluster, "production", "stripe-key")
    assert cluster.secrets[("production", "stripe-key")].version == 1
