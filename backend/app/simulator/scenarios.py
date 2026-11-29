"""Safe, synthetic attack scenarios.

Nothing here touches a real system. Scenarios mutate the in-memory cluster and
feed structured events through the same pipeline used for sensor events.
Each scenario states what it expects. The runner compares expectations with the
actual state of the platform, not with HTTP status codes.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from ..core.errors import AdmissionDenied
from ..core.util import now_iso
from ..policies.network import generate_segmentation  # noqa: F401
from .model import ClusterModel, ContainerSpec, PodSpec

EVIL_DIGEST = "sha256:" + "e" * 64


def pod_of(c: ClusterModel, ns: str, app: str) -> str:
    pods = [p for p in c.pods_of_app(ns, app) if not p.quarantined]
    return sorted(pods, key=lambda p: p.name)[0].name


def ev(c: ClusterModel, ns: str, pod: str, etype: str, severity: str = "low", container: str = "", description: str = "", **attrs) -> dict:
    return {"cluster_id": c.cluster_id, "namespace": ns, "pod": pod, "container": container, "event_type": etype,
            "severity": severity, "source": "simulator", "description": description, "attributes": attrs}


@dataclass
class Scenario:
    id: str
    title: str
    description: str
    category: str
    setup: Callable
    events: Callable
    expect: dict
    post: Callable | None = None
    autonomy: bool = True
    initial_state: str = ""
    expected_blast: str = ""
    expected_response: str = ""
    expected_recovery: str = ""
    expected_final: str = ""
    steps: list = field(default_factory=list)


# ------------------------------------------------------------------ setups
def _tamper(ns, app, digest=EVIL_DIGEST):
    def f(c, p):
        c.tamper_pod(ns, pod_of(c, ns, app), digest=digest)
    return f


def _setup_malicious_config(c, p):
    dep = c.deployments[("production", "payment-api")]
    bad = PodSpec([ContainerSpec("payment-api", "registry.untrusted.example/payment-api:latest", EVIL_DIGEST)], dep.template.service_account,
                  list(dep.template.secret_refs))
    c.update_deployment_template("production", "payment-api", bad, bypass_admission=True)
    for pod in list(c.pods_of_app("production", "payment-api")):
        c.delete_pod("production", pod.name)
    c.reconcile("production", "payment-api")
    for pod in c.pods_of_app("production", "payment-api"):
        pod.compromised = True


def _setup_privileged(c, p):
    bad = PodSpec([ContainerSpec("shell", "registry.internal.example/debug-shell:dev", "sha256:" + "d" * 64, privileged=True, run_as_non_root=False)],
                  "default")
    c.create_deployment("production", "debug-shell", bad, 2, {"app": "debug-shell", "tier": "debug"}, 0.3, bypass_admission=True)
    c.add_service("production", "debug-shell", {"app": "debug-shell"})
    for pod in c.pods_of_app("production", "debug-shell"):
        pod.compromised = True


def _setup_binding(c, p):
    c.bind_role("temp-escalation", "secret-reader", [("production", "web-sa")])


def _ev_compromised(c):
    pod = pod_of(c, "production", "payment-api")
    return [
        ev(c, "production", pod, "shell_spawned", container="payment-api", process="bash", parent="kubectl-exec", description="interactive shell"),
        ev(c, "production", pod, "sensitive_file_access", container="payment-api", process="bash",
           file="/var/run/secrets/kubernetes.io/serviceaccount/token", description="service account token read"),
        ev(c, "production", pod, "network_connection", container="payment-api", dest="203.0.113.50", dest_port=4444, description="outbound connection"),
    ]


def _ev_priv(c):
    pod = pod_of(c, "production", "debug-shell")
    return [
        ev(c, "production", pod, "privileged_container", "high", container="shell", privileged=True, deployment="debug-shell", actor="dev-user",
           description="privileged workload created"),
        ev(c, "production", pod, "workload_change", container="shell", deployment="debug-shell", actor="dev-user", digest_approved=False,
           resource_kind="deployments", description="unreviewed deployment created"),
    ]


def _ev_lateral(c):
    pod = pod_of(c, "staging", "test-runner")
    mk = lambda ns, svc, ip: ev(c, "staging", pod, "network_connection", container="test-runner", dest=ip, dest_port=8080,  # noqa: E731
                                dest_namespace=ns, dest_service=svc, description=f"connection to {ns}/{svc}")
    return [mk("production", "order-service", "10.0.1.21"), mk("data", "redis", "10.0.2.30"), mk("production", "payment-api", "10.0.1.20")]


# ------------------------------------------------------------------ post actions
def _apply_recs(kinds_titles: list[str]):
    def post(platform, c, result):
        checks = []
        platform.refresh_recommendations(c.cluster_id)
        for rec in platform.recs.list():
            if rec["cluster_id"] != c.cluster_id or rec["status"] not in ("validated", "blocked"):
                continue
            if not any(k in rec["title"] for k in kinds_titles):
                continue
            checks.append({"name": f"recommendation_validated:{rec['title'][:50]}", "expected": "validated by digital twin",
                           "actual": rec["validation"]["verdict"], "ok": rec["status"] == "validated"})
            if rec["status"] == "validated":
                applied = platform.recs.apply(rec["id"], c, "scenario-runner", trusted_keys=platform.trusted_keys(c))
                checks.append({"name": f"recommendation_applied:{rec['title'][:50]}", "expected": "applied", "actual": applied["status"],
                               "ok": applied["status"] == "applied"})
                result.setdefault("applied_recommendations", []).append(rec["id"])
        if not checks:
            checks.append({"name": "recommendation_found", "expected": kinds_titles, "actual": "none", "ok": False})
        return checks
    return post


def _deps_ok(c, p):
    return all(d["ok"] for d in c.check_dependencies())


def _no_compromised(ns, app):
    return lambda c, p: not any(x.compromised for x in c.pods_of_app(ns, app)) and len(c.pods_of_app(ns, app)) >= 1


def _privileged_blocked(c, p):
    try:
        c.create_deployment("production", "probe-priv", PodSpec([ContainerSpec("x", "registry.internal.example/x:1", "sha256:" + "1" * 64, privileged=True)]),
                            1, {"app": "probe-priv"})
    except AdmissionDenied:
        return True
    return False


SCENARIOS: dict[str, Scenario] = {s.id: s for s in [
    Scenario(
        "compromised-workload", "Compromised workload", "Shell, token read and outbound connection on payment-api. Contain then rebuild from trusted spec.",
        "compromised_container", _tamper("production", "payment-api"), _ev_compromised,
        {"rules": ["SHF-003", "SHF-004", "SHF-005"], "min_blast": {"workloads": 1, "critical_assets": 1}, "level": "recover",
         "playbooks": ["replace_workload"], "recovery": True, "incident_status": "resolved",
         "final": [("no compromised pod remains for payment-api", _no_compromised("production", "payment-api")),
                   ("payment-api still has 2 healthy replicas", lambda c, p: len([x for x in c.pods_of_app("production", "payment-api") if x.ready and not x.quarantined]) == 2),
                   ("payment-db-creds rotated to version 2", lambda c, p: c.secrets[("production", "payment-db-creds")].version == 2),
                   ("declared dependencies reachable", _deps_ok)]},
        initial_state="payment-api pod drifted to an unapproved image digest and runs a shell",
        expected_blast="payment-api reaches postgres secrets and the database", expected_response="contain, then recover via replace_workload",
        expected_recovery="fresh pod from trusted spec, health validated, traffic restored",
        expected_final="no compromised payment-api pod, secrets rotated, dependencies intact",
        steps=["Detection", "Analysis", "Containment", "Recovery", "Validation"]),
    Scenario(
        "suspicious-process", "Suspicious process execution", "nmap started inside the prometheus pod.", "suspicious_process", lambda c, p: None,
        lambda c: [ev(c, "monitoring", pod_of(c, "monitoring", "prometheus"), "process_exec", container="prometheus", process="nmap", args="nmap -sn 10.0.0.0/24")],
        {"rules": ["SHF-002"], "level": "contain", "playbooks": ["quarantine_workload"], "recovery": False, "incident_status": "contained",
         "final": [("prometheus pod quarantined", lambda c, p: all(x.quarantined for x in c.pods_of_app("monitoring", "prometheus"))),
                   ("quarantined pod unreachable from every other pod", lambda c, p: not any(c.can_reach_pod(o, x) for x in c.pods_of_app("monitoring", "prometheus") for o in c.pods.values() if o is not x))]},
        initial_state="healthy cluster", expected_blast="prometheus reaches workloads it can scrape", expected_response="quarantine_workload",
        expected_recovery="not required", expected_final="prometheus pod quarantined for forensics"),
    Scenario(
        "privileged-workload", "Privileged workload deployment", "An unreviewed privileged deployment appears. Contain it, then validate and apply an admission policy.",
        "privileged_workload", _setup_privileged, _ev_priv,
        {"rules": ["SHF-001", "SHF-008"], "level": "contain", "playbooks": ["suspend_deployment"], "recovery": False, "incident_status": "contained",
         "final": [("no privileged pods running", lambda c, p: not any(ct.privileged for x in c.pods.values() for ct in x.spec.containers)),
                   ("admission policy blocks privileged workloads", _privileged_blocked),
                   ("declared dependencies reachable", _deps_ok)]},
        post=_apply_recs(["Block privileged"]),
        initial_state="debug-shell deployment with privileged=true in production", expected_blast="privileged pod can reach its node",
        expected_response="suspend_deployment, then policy recommendation", expected_recovery="not required",
        expected_final="deployment suspended and admission policy active"),
    Scenario(
        "sa-misuse", "Service account misuse", "test-runner service account lists secrets in production.", "service_account_misuse", lambda c, p: None,
        lambda c: [ev(c, "staging", pod_of(c, "staging", "test-runner"), "k8s_api_call", container="test-runner", verb="list", resource="secrets",
                      actor_type="serviceaccount", sa="test-sa", sa_namespace="staging", target_namespace="production")],
        {"rules": ["SHF-007"], "min_blast": {"critical_assets": 1}, "level": "contain", "playbooks": ["suspend_service_account"], "recovery": False,
         "incident_status": "contained",
         "final": [("test-sa suspended", lambda c, p: c.service_accounts[("staging", "test-sa")].suspended),
                   ("test-sa can no longer read secrets", lambda c, p: not c.secrets_readable_by("staging", "test-sa"))]},
        initial_state="test-sa is bound to a cluster wide secret reader", expected_blast="secrets in all namespaces", expected_response="suspend_service_account",
        expected_recovery="not required", expected_final="identity disabled"),
    Scenario(
        "unexpected-egress", "Unexpected network communication", "payment-api connects to an address outside the cluster.", "unexpected_network", lambda c, p: None,
        lambda c: [ev(c, "production", pod_of(c, "production", "payment-api"), "network_connection", container="payment-api", dest="198.51.100.7", dest_port=443)],
        {"rules": ["SHF-005"], "level": "contain", "playbooks": ["quarantine_workload"], "recovery": False, "incident_status": "contained",
         "final": [("one payment-api replica quarantined", lambda c, p: any(x.quarantined for x in c.pods_of_app("production", "payment-api"))),
                   ("declared dependencies reachable", _deps_ok)]},
        initial_state="healthy cluster", expected_blast="payment-api reaches postgres", expected_response="quarantine_workload",
        expected_recovery="not required", expected_final="suspect replica isolated"),
    Scenario(
        "cryptomining", "Crypto-mining behavior", "xmrig process and mining pool traffic in web-frontend.", "cryptomining", _tamper("production", "web-frontend"),
        lambda c: (lambda pod: [
            ev(c, "production", pod, "process_exec", container="web-frontend", process="xmrig", args="xmrig -o pool:3333"),
            ev(c, "production", pod, "network_connection", container="web-frontend", dest="203.0.113.9", dest_port=3333, protocol="stratum"),
            ev(c, "production", pod, "cryptomining_indicator", container="web-frontend", cpu_percent=97, duration_s=900, process="xmrig"),
        ])(pod_of(c, "production", "web-frontend")),
        {"rules": ["SHF-010"], "level": "recover", "playbooks": ["replace_workload"], "recovery": True, "incident_status": "resolved",
         "final": [("no compromised web-frontend pod remains", _no_compromised("production", "web-frontend")),
                   ("declared dependencies reachable", _deps_ok)]},
        initial_state="web-frontend pod drifted", expected_blast="web-frontend reaches payment and order services",
        expected_response="replace_workload", expected_recovery="rebuilt from trusted spec", expected_final="clean web-frontend replicas"),
    Scenario(
        "malicious-config", "Malicious workload configuration", "payment-api deployment template switched to an unapproved image.", "malicious_config",
        _setup_malicious_config,
        lambda c: [ev(c, "production", pod_of(c, "production", "payment-api"), "workload_change", container="payment-api", deployment="payment-api",
                      actor="unknown-user", digest_approved=False, resource_kind="deployments")],
        {"rules": ["SHF-008"], "level": "recover", "playbooks": ["replace_workload"], "recovery": True, "incident_status": "resolved",
         "final": [("deployment template matches trusted spec", lambda c, p: c.deployments[("production", "payment-api")].template.spec_hash()
                    == p.trust.get(c.cluster_id, "production", "payment-api")["hash"]),
                   ("every payment-api replica uses the trusted digest", lambda c, p: all(
                       x.spec.spec_hash() == p.trust.get(c.cluster_id, "production", "payment-api")["hash"] for x in c.pods_of_app("production", "payment-api"))),
                   ("declared dependencies reachable", _deps_ok)]},
        initial_state="payment-api deployment points to registry.untrusted.example", expected_blast="payment-api reaches postgres",
        expected_response="replace_workload", expected_recovery="deployment reset and every replica rebuilt", expected_final="trusted image everywhere"),
    Scenario(
        "unauthorized-change", "Unauthorized resource modification", "An unapproved user grants web-sa cluster wide secret access.", "unauthorized_change",
        _setup_binding,
        lambda c: [ev(c, "production", "", "workload_change", resource_kind="rolebinding", actor="intern", binding="temp-escalation",
                      sa="web-sa", sa_namespace="production")],
        {"rules": ["SHF-008"], "min_blast": {"critical_assets": 1}, "level": "contain", "playbooks": ["suspend_service_account"], "recovery": False,
         "incident_status": "contained",
         "final": [("web-sa suspended", lambda c, p: c.service_accounts[("production", "web-sa")].suspended)]},
        post=_apply_recs(["Remove cluster wide secret access for production/web-sa"]),
        initial_state="temp-escalation binding exists", expected_blast="secrets in all namespaces", expected_response="suspend_service_account",
        expected_recovery="not required", expected_final="identity suspended and binding removed by recommendation"),
    Scenario(
        "credential-exposure", "Credential exposure", "payment-db-creds appears in an application log. Rotate and update dependents.", "credential_exposure",
        lambda c, p: None,
        lambda c: [ev(c, "production", "", "credential_exposure", description="secret found in log output", secret="payment-db-creds",
                      exposure_channel="application log line")],
        {"rules": ["SHF-013"], "level": "contain", "playbooks": ["rotate_credentials"], "recovery": False, "incident_status": "resolved",
         "final": [("secret at version 2", lambda c, p: c.secrets[("production", "payment-db-creds")].version == 2),
                   ("dependents use version 2", lambda c, p: all(x.secret_versions.get("payment-db-creds") == 2 for x in c.dependents_of_secret("production", "payment-db-creds"))),
                   ("exposure flag cleared", lambda c, p: not c.secrets[("production", "payment-db-creds")].exposed),
                   ("old version revoked, new active", lambda c, p: [x["status"] for x in next(i for i in p.secrets.inventory(c) if i["name"] == "payment-db-creds")["versions"]]
                    == ["revoked", "active"])]},
        initial_state="payment-db-creds version 1 in use by payment-api", expected_blast="postgres reachable with the credential",
        expected_response="rotate_credentials (simulated)", expected_recovery="dependents switched", expected_final="version 2 active, version 1 revoked"),
    Scenario(
        "lateral-movement", "Network lateral movement", "test-runner probes order-service, redis and payment-api. Recommend segmentation and validate in the twin.",
        "lateral_movement", lambda c, p: None, _ev_lateral,
        {"rules": ["SHF-009"], "min_blast": {"workloads": 1, "critical_assets": 1}, "level": "alert", "playbooks": [], "recovery": False, "incident_status": "alerted",
         "final": [("test-runner can no longer reach order-service", lambda c, p: not c.can_reach_service(c.pods_of_app("staging", "test-runner")[0], c.services[("production", "order-service")])),
                   ("test-runner can no longer reach redis", lambda c, p: not c.can_reach_service(c.pods_of_app("staging", "test-runner")[0], c.services[("data", "redis")])),
                   ("web-frontend still reaches order-service", lambda c, p: c.can_reach_service(c.pods_of_app("production", "web-frontend")[0], c.services[("production", "order-service")])),
                   ("order-service still reaches redis", lambda c, p: c.can_reach_service(c.pods_of_app("production", "order-service")[0], c.services[("data", "redis")])),
                   ("declared dependencies reachable", _deps_ok)]},
        post=_apply_recs(["Restrict ingress to declared callers"]), autonomy=False,
        initial_state="staging workload can reach production services", expected_blast="order-service, redis, payment-api and secrets",
        expected_response="alert only (autonomy off), human approves twin validated segmentation", expected_recovery="not required",
        expected_final="undeclared paths closed, declared paths intact"),
]}


def catalog() -> list[dict]:
    return [{"id": s.id, "title": s.title, "description": s.description, "category": s.category, "initial_state": s.initial_state,
             "expected_detection": s.expect["rules"], "expected_blast_radius": s.expected_blast, "expected_response": s.expected_response,
             "expected_recovery": s.expected_recovery, "expected_final_state": s.expected_final, "autonomous": s.autonomy,
             "phases": s.steps or ["Detection", "Analysis", "Containment", "Validation"]} for s in SCENARIOS.values()]


def run_scenario(platform, scenario_id: str, reset: bool = True, on_phase: Callable | None = None) -> dict:
    sc = SCENARIOS.get(scenario_id)
    if sc is None:
        from ..core.errors import NotFound

        raise NotFound(f"scenario {scenario_id} not found")
    t0 = time.perf_counter()
    with platform.lock:
        if reset:
            platform.reset()
        cid = platform.settings.default_cluster_id
        c = platform.cluster(cid)
        prev_auto = platform.autonomous
        platform.autonomous = sc.autonomy and platform.settings.autonomous_response
        result: dict = {"scenario": sc.id, "title": sc.title, "started_at": now_iso(), "cluster_id": cid, "checks": [], "phases": []}
        platform.audit.append("scenario-runner", "scenario.start", sc.id, "started")
        try:
            sc.setup(c, platform)
            before = c.summary()
            incident_ids: list[str] = []
            events = sc.events(c)
            for e in events:
                r = platform.ingest(e, actor="simulator")
                incident_ids += r.incident_ids
                if on_phase:
                    on_phase({"event": e["event_type"], "detections": r.detections})
            incident_ids = list(dict.fromkeys(incident_ids))
            incs = [platform.incidents[i] for i in incident_ids]
            result["incident_ids"] = incident_ids
            rules = sorted({d.rule_id for d in platform.detection.detections.values()})
            exp = sc.expect

            def chk(name, expected, actual, ok):
                result["checks"].append({"name": name, "expected": expected, "actual": actual, "ok": bool(ok)})

            chk("detection rules fired", exp["rules"], rules, set(exp["rules"]) <= set(rules))
            inc = incs[0] if incs else None
            chk("incident created", True, bool(inc), bool(inc))
            if inc:
                counts = (inc.get("blast_radius") or {}).get("counts", {})
                for k, v in exp.get("min_blast", {}).items():
                    chk(f"blast radius {k} >= {v}", v, counts.get(k), counts.get(k, 0) >= v)
                last_level = inc["decision"]["level"] if inc["decision"] else None
                chk("response level", exp["level"], last_level, last_level == exp["level"])
                played = [platform.executor.get(r)["playbook"] for r in inc["response_ids"]]
                for pb in exp["playbooks"]:
                    chk(f"playbook {pb} executed and succeeded", True, played,
                        any(platform.executor.get(r)["playbook"] == pb and platform.executor.get(r)["state"] == "succeeded" for r in inc["response_ids"]))
                if not exp["playbooks"]:
                    chk("no autonomous playbook executed", [], played, not played)
                rec_ok = any(platform.recovery.get(r)["state"] == "succeeded" for r in inc["recovery_ids"])
                chk("recovery", exp["recovery"], rec_ok, rec_ok == exp["recovery"])
                chk("incident status", exp["incident_status"], inc["status"], inc["status"] == exp["incident_status"])
            if sc.post:
                for chx in sc.post(platform, c, result):
                    result["checks"].append(chx)
            for name, fn in exp.get("final", []):
                chk(f"final state: {name}", True, bool(fn(c, platform)), fn(c, platform))
            audit_ok = platform.audit.verify()
            chk("audit chain verifies", True, audit_ok["valid"], audit_ok["valid"])
            result["before"], result["after"] = before, c.summary()
            result["timeline"] = sorted([t for i in incs for t in i["timeline"]], key=lambda t: t["ts"])
            ph = {"Detection": [x for x in result["checks"] if x["name"].startswith(("detection", "incident created"))],
                  "Analysis": [x for x in result["checks"] if x["name"].startswith("blast")],
                  "Containment": [x for x in result["checks"] if x["name"].startswith(("response level", "playbook", "no autonomous"))],
                  "Recovery": [x for x in result["checks"] if x["name"] in ("recovery",) or x["name"].startswith("recommendation")],
                  "Validation": [x for x in result["checks"] if x["name"].startswith(("final state", "audit", "incident status"))]}
            result["phases"] = [{"phase": k, "ok": all(x["ok"] for x in v), "checks": len(v)} for k, v in ph.items() if v]
            result["passed"] = all(x["ok"] for x in result["checks"])
        finally:
            platform.autonomous = prev_auto
        result["duration_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        platform.audit.append("scenario-runner", "scenario.finish", sc.id, "passed" if result["passed"] else "failed",
                              details={"duration_ms": result["duration_ms"], "checks": len(result["checks"])})
        return result
