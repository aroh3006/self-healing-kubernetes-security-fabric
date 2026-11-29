"""The real adapter is tested with fake API objects only. No cluster is contacted."""
import json
from types import SimpleNamespace as NS

import pytest

from app.core.errors import SafetyViolation
from app.integrations.kubernetes_real import RealCluster


def meta(name, ns=None, labels=None, owners=None):
    return NS(name=name, namespace=ns, labels=labels or {}, owner_references=owners or [])


class FakeCore:
    def __init__(self):
        self.patched, self.deleted = [], []
        self.secret_calls = []

    def list_node(self):
        return NS(items=[NS(metadata=meta("n1"))])

    def list_namespace(self):
        return NS(items=[NS(metadata=meta("shop"))])

    def list_pod_for_all_namespaces(self):
        c = NS(name="api", image="img:1", security_context=NS(privileged=True, run_as_non_root=False, allow_privilege_escalation=False))
        spec = NS(containers=[c], service_account_name="api-sa", node_name="n1", volumes=[NS(secret=NS(secret_name="db"))])
        st = NS(phase="Running", conditions=[NS(type="Ready", status="True")])
        return NS(items=[NS(metadata=meta("api-abc-xyz", "shop", {"app": "api"}, [NS(kind="ReplicaSet", name="api-abc")]), spec=spec, status=st)])

    def list_service_for_all_namespaces(self):
        return NS(items=[NS(metadata=meta("api", "shop"), spec=NS(type="LoadBalancer", selector={"app": "api"}, ports=[NS(port=80)]))])

    def list_service_account_for_all_namespaces(self):
        return NS(items=[NS(metadata=meta("api-sa", "shop"))])

    def list_secret_for_all_namespaces(self, **kw):
        self.secret_calls.append(kw)
        return NS(data=json.dumps({"items": [{"metadata": {"name": "db", "namespace": "shop"}, "data": {"password": "SHOULD-NOT-MATTER"}}]}))

    def patch_namespaced_pod(self, name, ns, body):
        self.patched.append((name, ns, body))

    def delete_namespaced_pod(self, name, ns):
        self.deleted.append((name, ns))


class FakeApps:
    def list_deployment_for_all_namespaces(self):
        c = NS(name="api", image="img:1", security_context=None)
        tmpl = NS(spec=NS(containers=[c], service_account_name="api-sa", volumes=[]), metadata=meta("t", labels={"app": "api"}))
        return NS(items=[NS(metadata=meta("api", "shop"), spec=NS(replicas=2, template=tmpl))])

    def patch_namespaced_deployment_scale(self, *a):
        pass


class FakeRbac:
    def list_role_for_all_namespaces(self):
        return NS(items=[])

    def list_cluster_role(self):
        return NS(items=[NS(metadata=meta("reader"), rules=[NS(resources=["secrets"], verbs=["get"])])])

    def list_role_binding_for_all_namespaces(self):
        return NS(items=[])

    def list_cluster_role_binding(self):
        return NS(items=[NS(metadata=meta("rb"), role_ref=NS(kind="ClusterRole", name="reader"), subjects=[NS(kind="ServiceAccount", namespace="shop", name="api-sa")])])


class FakeNet:
    def __init__(self, quarantine_policy=True):
        self.quarantine_policy = quarantine_policy

    def list_network_policy_for_all_namespaces(self):
        return NS(items=[])

    def list_namespaced_network_policy(self, ns):
        if not self.quarantine_policy:
            return NS(items=[])
        spec = NS(pod_selector=NS(match_labels={"shf/quarantined": "true"}), policy_types=["Ingress", "Egress"], ingress=None, egress=None)
        return NS(items=[NS(metadata=meta("shf-quarantine-deny", ns), spec=spec)])


def make(guard=None, quarantine_policy=True):
    core = FakeCore()
    rc = RealCluster("real-1", core, FakeApps(), FakeRbac(), FakeNet(quarantine_policy), guard)
    rc.refresh()
    return rc, core


def test_discovery_maps_objects_into_model():
    rc, _ = make()
    s = rc.summary()
    assert rc.kind == "real" and s["pods"] == 1 and s["deployments"] == 1 and s["secrets"] == 1 and s["nodes"] == 1
    pod = rc.pods[("shop", "api-abc-xyz")]
    assert pod.owner == "api" and pod.ready and pod.spec.containers[0].privileged and pod.spec.secret_refs == ["db"]
    assert rc.services[("shop", "api")].exposure == "external"
    assert rc.sa_can("shop", "api-sa", "get", "secrets", "shop")


def test_secret_values_are_never_requested_or_stored():
    rc, core = make()
    assert core.secret_calls[0]["_headers"]["Accept"].startswith("application/json;as=PartialObjectMetadataList")
    assert "SHOULD-NOT-MATTER" not in str(rc.resources()) and "SHOULD-NOT-MATTER" not in str(vars(rc.secrets[("shop", "db")]))


def test_mutations_refused_without_opt_in():
    rc, core = make()
    with pytest.raises(SafetyViolation):
        rc.quarantine_pod("shop", "api-abc-xyz")
    with pytest.raises(SafetyViolation):
        rc.delete_pod("shop", "api-abc-xyz")
    assert not core.patched and not core.deleted


def test_mutations_run_through_guard_when_allowed():
    calls = []
    rc, core = make(guard=lambda ns, action: calls.append((ns, action)))
    rc.quarantine_pod("shop", "api-abc-xyz")
    assert calls == [("shop", "quarantine_pod")] and core.patched[0][2]["metadata"]["labels"]["shf/quarantined"] == "true"
    assert rc.pods[("shop", "api-abc-xyz")].quarantined


def test_unsupported_real_actions_are_refused_even_when_guard_allows():
    rc, _ = make(guard=lambda ns, a: None)
    for call in (lambda: rc.isolate_namespace("shop"), lambda: rc.suspend_service_account("shop", "api-sa"), lambda: rc.set_admission_policy("x", "r")):
        with pytest.raises(SafetyViolation):
            call()


def test_gate_requires_every_opt_in_setting(platform):
    from app.response.safety import KillSwitch, RemediationGate
    from tests.conftest import make_settings

    rc, _ = make()
    ks = KillSwitch()
    assert not RemediationGate(make_settings(mode="real"), ks).allowed(rc, "shop", "x")[0]
    s = make_settings(mode="real", real_remediation_enabled=True, real_namespace_allowlist=["shop"], trusted_specs_file="t.json")
    gate = RemediationGate(s, ks)
    assert gate.allowed(rc, "shop", "x")[0]
    assert not gate.allowed(rc, "other", "x")[0]
    ks.set(True)
    assert not gate.allowed(rc, "shop", "x")[0]


def test_quarantine_refused_without_deny_policy():
    rc, core = make(guard=lambda ns, a: None, quarantine_policy=False)
    assert not rc.has_quarantine_policy("shop")
    with pytest.raises(SafetyViolation, match="no quarantine deny policy"):
        rc.quarantine_pod("shop", "api-abc-xyz")
    assert not core.patched
    assert not rc.pods[("shop", "api-abc-xyz")].quarantined


def test_shipped_quarantine_manifest_satisfies_the_adapter_check():
    import yaml
    from pathlib import Path

    doc = yaml.safe_load((Path(__file__).resolve().parents[2] / "policies" / "network" / "quarantine-deny.yaml").read_text(encoding="utf-8"))
    assert doc["spec"]["podSelector"]["matchLabels"] == {"shf/quarantined": "true"}
    assert set(doc["spec"]["policyTypes"]) == {"Ingress", "Egress"} and "ingress" not in doc["spec"] and "egress" not in doc["spec"]
