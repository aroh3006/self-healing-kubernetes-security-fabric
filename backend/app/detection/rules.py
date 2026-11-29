"""Deterministic detection rules.

Each rule explains itself: it returns the list of reasons that led to the hit.
Confidence values are heuristic. They are not probabilities from a trained model.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Callable

from ..schemas.events import RuntimeEvent
from .baseline import WorkloadBaseline

SHELLS = {"sh", "bash", "ash", "zsh", "dash", "ksh"}
SUSPICIOUS_PROCS = {"nc", "ncat", "netcat", "nmap", "masscan", "socat", "tcpdump", "chisel", "ngrok"}
MINER_PROCS = {"xmrig", "minerd", "cpuminer", "ethminer", "cgminer"}
MINER_PORTS = {3333, 5555, 7777, 14444, 45700}
SENSITIVE_FILE_PATTERNS = [
    r"^/etc/shadow$", r"^/etc/sudoers", r"^/var/run/secrets/kubernetes\.io/serviceaccount/token$",
    r"^/proc/\d+/mem$", r"^/var/run/docker\.sock$", r"^/root/\.ssh/", r"^/etc/kubernetes/pki/", r"^/host/",
]
DANGEROUS_CAPS = {"SYS_ADMIN", "SYS_PTRACE", "NET_ADMIN", "SYS_MODULE", "DAC_READ_SEARCH"}
SENSITIVE_API = [
    ("secrets", {"get", "list", "watch"}), ("clusterrolebindings", {"create", "update", "patch"}),
    ("rolebindings", {"create", "update", "patch"}), ("pods/exec", {"create"}), ("pods", {"delete", "create"}),
    ("nodes/proxy", {"get", "create"}),
]


@dataclass
class RuleContext:
    event: RuntimeEvent
    baseline: WorkloadBaseline
    cfg: dict
    window: dict  # sliding window helpers supplied by the engine


@dataclass
class RuleHit:
    reasons: list[str]
    confidence: float
    target: dict = field(default_factory=dict)
    key: str = ""  # extra component for the dedupe fingerprint


@dataclass
class Rule:
    id: str
    name: str
    category: str
    severity: str
    mitre: str
    description: str
    event_types: list[str]
    candidates: list[tuple[str, float]]  # (playbook, assumed effectiveness prior)
    fn: Callable[[RuleContext], RuleHit | None]
    default_cfg: dict = field(default_factory=dict)


RULES: list[Rule] = []


def rule(id, name, category, severity, mitre, description, event_types, candidates, default_cfg=None):
    def deco(fn):
        RULES.append(Rule(id, name, category, severity, mitre, description, event_types, candidates, fn, default_cfg or {}))
        return fn

    return deco


_INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7")]


def is_external(ip: str) -> bool:
    """True for any address outside cluster/private ranges. Documentation ranges (TEST-NET) count as external on purpose."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False  # hostnames are not classified here
    return not any(a in n for n in _INTERNAL_NETS if n.version == a.version)


def _pod_target(e: RuntimeEvent) -> dict:
    return {"kind": "pod", "namespace": e.namespace, "pod": e.pod}


@rule("SHF-001", "Privileged container", "privileged_container", "high", "T1611",
      "A container runs privileged outside an allowed namespace.", ["privileged_container"],
      [("suspend_deployment", 0.7), ("quarantine_workload", 0.8), ("replace_workload", 0.9)],
      {"allowed_namespaces": ["kube-system"]})
def privileged(ctx: RuleContext):
    e = ctx.event
    if not (e.event_type == "privileged_container" or e.attributes.get("privileged")):
        return None
    if e.namespace in ctx.cfg["allowed_namespaces"]:
        return None
    reasons = [f"container {e.container or '?'} in {e.namespace}/{e.pod} has privileged=true",
               f"namespace {e.namespace} is not in the privileged allow list {ctx.cfg['allowed_namespaces']}"]
    conf = 0.9
    if e.attributes.get("actor"):
        reasons.append(f"configuration submitted by {e.attributes['actor']}")
    t = _pod_target(e)
    if e.attributes.get("deployment"):
        t = {"kind": "deployment", "namespace": e.namespace, "name": e.attributes["deployment"], "pod": e.pod}
    return RuleHit(reasons, conf, t)


@rule("SHF-002", "Suspicious process execution", "suspicious_process", "high", "T1059",
      "A process commonly used for reconnaissance or tunnelling started inside a workload.", ["process_exec"],
      [("quarantine_workload", 0.75), ("replace_workload", 0.9)])
def suspicious_proc(ctx: RuleContext):
    e = ctx.event
    proc = e.attributes.get("process", "")
    args = e.attributes.get("args", "")
    reasons, conf = [], 0.0
    if proc in SUSPICIOUS_PROCS:
        reasons.append(f"process '{proc}' is on the suspicious tooling list")
        conf = 0.65
    if re.search(r"(curl|wget)[^|]*\|\s*(sh|bash)", args):
        reasons.append("download piped into a shell")
        conf = max(conf, 0.8)
    if not reasons:
        return None
    if proc not in ctx.baseline.processes:
        reasons.append("process was never observed during baseline learning")
        conf += 0.2
    return RuleHit(reasons, min(conf, 0.98), _pod_target(e), key=proc)


@rule("SHF-003", "Unexpected shell activity", "shell", "medium", "T1059.004",
      "An interactive shell started in a workload that normally does not use one.", ["shell_spawned", "process_exec"],
      [("quarantine_workload", 0.6), ("replace_workload", 0.85)])
def shell(ctx: RuleContext):
    e = ctx.event
    proc = e.attributes.get("process", "")
    if e.event_type != "shell_spawned" and proc not in SHELLS:
        return None
    if ctx.baseline.shells_seen:
        return RuleHit(["shell started but the workload used shells during baseline learning"], 0.25, _pod_target(e), key="shell")
    reasons = [f"shell '{proc or 'sh'}' started in {e.namespace}/{e.pod}", "no shell activity in the learned baseline"]
    conf = 0.7
    if ctx.baseline.samples > 0:
        conf += 0.1
    if e.attributes.get("parent") in ("kubectl-exec", "runc:[exec]"):
        reasons.append("parent process indicates an exec session")
        conf += 0.05
    return RuleHit(reasons, min(conf, 0.95), _pod_target(e), key="shell")


@rule("SHF-004", "Sensitive filesystem access", "sensitive_file", "high", "T1552.001",
      "A workload read a credential or host-level file.", ["sensitive_file_access"],
      [("quarantine_workload", 0.7), ("replace_workload", 0.85), ("rotate_credentials", 0.6)])
def sensitive_file(ctx: RuleContext):
    e = ctx.event
    path = e.attributes.get("file", "")
    if not any(re.search(p, path) for p in SENSITIVE_FILE_PATTERNS):
        return None
    if path in ctx.baseline.files:
        return RuleHit([f"{path} was read during baseline learning"], 0.2, _pod_target(e), key=path)
    reasons = [f"read of sensitive path {path}", "path not part of the learned baseline"]
    conf = 0.8
    if e.attributes.get("process") in SHELLS | SUSPICIOUS_PROCS:
        reasons.append(f"read performed by '{e.attributes['process']}'")
        conf = 0.9
    return RuleHit(reasons, conf, _pod_target(e), key=path)


@rule("SHF-005", "Unexpected external network connection", "unexpected_network", "medium", "T1071",
      "A workload connected to an external address it has never used before.", ["network_connection"],
      [("enforce_network_policy", 0.5), ("quarantine_workload", 0.75), ("replace_workload", 0.85)])
def external_net(ctx: RuleContext):
    e = ctx.event
    dest = e.attributes.get("dest", "")
    if not is_external(dest):
        return None
    port = e.attributes.get("dest_port")
    if port in MINER_PORTS:
        return None  # handled by the crypto-mining rule
    if dest in ctx.baseline.destinations:
        return None
    reasons = [f"connection to external address {dest}:{port}", "destination never seen in baseline"]
    conf = 0.55
    if ctx.baseline.samples > 0:
        conf += 0.15
    if port in (22, 23, 4444, 6667, 31337):
        reasons.append(f"port {port} is associated with remote access tooling")
        conf += 0.15
    return RuleHit(reasons, min(conf, 0.9), _pod_target(e), key=dest)


@rule("SHF-006", "Suspicious service account usage", "sa_misuse", "high", "T1078.004",
      "A service account token was used from an unexpected place or beyond its normal behaviour.", ["service_account_usage"],
      [("suspend_service_account", 0.7), ("quarantine_workload", 0.7)])
def sa_usage(ctx: RuleContext):
    e = ctx.event
    a = e.attributes
    reasons, conf = [], 0.0
    if a.get("src_ip") and is_external(a["src_ip"]):
        reasons.append(f"token used from external address {a['src_ip']}")
        conf = 0.9
    if a.get("source_namespace") and a.get("sa_namespace") and a["source_namespace"] != a["sa_namespace"]:
        reasons.append(f"token of {a['sa_namespace']}/{a.get('sa')} used from namespace {a['source_namespace']}")
        conf = max(conf, 0.8)
    if a.get("unusual_hour"):
        reasons.append("usage outside the normal activity window")
        conf = max(conf, 0.5)
    if not reasons:
        return None
    t = {**_pod_target(e), "sa": a.get("sa", ""), "sa_namespace": a.get("sa_namespace", e.namespace)}
    return RuleHit(reasons, conf, t, key=str(a.get("sa")))


@rule("SHF-007", "Kubernetes API abuse indicator", "api_abuse", "high", "T1613",
      "A workload identity performed a sensitive Kubernetes API operation it has not performed before.", ["k8s_api_call"],
      [("suspend_service_account", 0.8), ("quarantine_workload", 0.7)])
def api_abuse(ctx: RuleContext):
    e = ctx.event
    a = e.attributes
    verb, res = a.get("verb", ""), a.get("resource", "")
    if a.get("actor_type", "serviceaccount") != "serviceaccount":
        return None
    hit = [(r, vs) for r, vs in SENSITIVE_API if r == res and verb in vs]
    if not hit:
        return None
    call = f"{verb} {res}"
    if call in ctx.baseline.api_calls:
        return None
    reasons = [f"service account performed '{call}'", "call not present in the workload's baseline"]
    conf = 0.7
    if a.get("target_namespace") and a["target_namespace"] != e.namespace:
        reasons.append(f"target namespace {a['target_namespace']} differs from workload namespace {e.namespace}")
        conf = 0.88
    sa = a.get("sa", "")
    t = {**_pod_target(e), "sa": sa, "sa_namespace": a.get("sa_namespace", e.namespace)}
    return RuleHit(reasons, conf, t, key=call)


@rule("SHF-008", "Unexpected workload change", "workload_change", "high", "T1610",
      "A workload was created or changed by an unapproved actor or with an unapproved image.", ["workload_change"],
      [("suspend_deployment", 0.8), ("replace_workload", 0.9), ("suspend_service_account", 0.6)],
      {"allowed_actors": ["ci-bot", "argocd", "deployer"]})
def workload_change(ctx: RuleContext):
    e = ctx.event
    a = e.attributes
    reasons, conf = [], 0.0
    actor = a.get("actor", "unknown")
    if actor not in ctx.cfg["allowed_actors"]:
        reasons.append(f"change made by '{actor}' who is not an approved deployer")
        conf = 0.7
    if a.get("digest_approved") is False:
        reasons.append("image digest is not in the approved image list")
        conf = max(conf, 0.92)
    if a.get("resource_kind") in ("rolebinding", "clusterrolebinding", "networkpolicy") and actor not in ctx.cfg["allowed_actors"]:
        reasons.append(f"security resource {a['resource_kind']} modified")
        conf = max(conf, 0.85)
    if not reasons:
        return None
    dep = a.get("deployment", "")
    t = {"kind": "deployment" if dep else "pod", "namespace": e.namespace, "name": dep, "pod": e.pod}
    if not dep and a.get("resource_kind") in ("rolebinding", "clusterrolebinding"):
        t = {"kind": "binding", "namespace": e.namespace, "name": a.get("binding", ""), "sa": a.get("sa", ""),
             "sa_namespace": a.get("sa_namespace", e.namespace), "pod": ""}
    return RuleHit(reasons, conf, t, key=f"{actor}:{dep}:{a.get('resource_kind', '')}")


@rule("SHF-009", "Lateral movement indicator", "lateral_movement", "high", "T1046",
      "A workload contacted several internal destinations outside its declared dependencies.", ["network_connection"],
      [("enforce_network_policy", 0.65), ("quarantine_workload", 0.85), ("replace_workload", 0.9)],
      {"distinct_threshold": 2, "window_seconds": 300})
def lateral(ctx: RuleContext):
    e = ctx.event
    a = e.attributes
    dest = a.get("dest", "")
    if is_external(dest) or not a.get("dest_namespace") or a.get("declared", True):
        return None
    key = f"{e.namespace}/{e.pod}"
    seen = ctx.window["distinct_dest"](key, f"{a['dest_namespace']}/{a.get('dest_service', dest)}", ctx.cfg["window_seconds"])
    reasons = [f"{key} contacted {a['dest_namespace']}/{a.get('dest_service', dest)} which is not a declared dependency"]
    conf = 0.45
    if seen >= ctx.cfg["distinct_threshold"]:
        reasons.append(f"{seen} distinct undeclared internal destinations within {ctx.cfg['window_seconds']}s (scanning pattern)")
        conf = min(0.5 + 0.1 * seen, 0.92)
    if a["dest_namespace"] != e.namespace:
        reasons.append("traffic crosses a namespace boundary")
        conf += 0.05
    return RuleHit(reasons, min(conf, 0.95), _pod_target(e), key=f"{seen >= ctx.cfg['distinct_threshold']}")


@rule("SHF-010", "Crypto-mining behavior", "cryptomining", "high", "T1496",
      "Process names, mining pool ports or sustained CPU saturation match crypto-mining behaviour.",
      ["cryptomining_indicator", "process_exec", "network_connection"],
      [("quarantine_workload", 0.8), ("replace_workload", 0.95)])
def miner(ctx: RuleContext):
    e = ctx.event
    a = e.attributes
    reasons, conf = [], 0.0
    if a.get("process") in MINER_PROCS:
        reasons.append(f"process '{a['process']}' is a known miner binary name")
        conf = 0.95
    if a.get("dest_port") in MINER_PORTS or a.get("protocol") == "stratum":
        reasons.append(f"connection to mining pool style port/protocol ({a.get('dest_port')}/{a.get('protocol', '?')})")
        conf = max(conf, 0.75) if conf == 0 else min(conf + 0.03, 0.99)
    if a.get("cpu_percent", 0) >= 90 and a.get("duration_s", 0) >= 300:
        reasons.append(f"CPU at {a['cpu_percent']}% for {a['duration_s']}s")
        conf = max(conf, 0.5) if conf == 0 else min(conf + 0.02, 0.99)
    if e.event_type == "cryptomining_indicator" and not reasons:
        reasons.append("sensor reported a crypto-mining indicator")
        conf = 0.7
    if not reasons:
        return None
    return RuleHit(reasons, conf, _pod_target(e), key="miner")


@rule("SHF-011", "Unexpected privilege change", "privilege_change", "high", "T1068",
      "A container gained capabilities or escalated privileges at runtime.", ["privilege_change"],
      [("quarantine_workload", 0.75), ("replace_workload", 0.9)])
def privchg(ctx: RuleContext):
    e = ctx.event
    a = e.attributes
    reasons, conf = [], 0.0
    if a.get("capability") in DANGEROUS_CAPS:
        reasons.append(f"capability {a['capability']} acquired")
        conf = 0.85
    if a.get("setuid_root"):
        reasons.append("setuid transition to root")
        conf = max(conf, 0.8)
    if a.get("allow_privilege_escalation"):
        reasons.append("allowPrivilegeEscalation is enabled")
        conf = max(conf, 0.6)
    if not reasons:
        return None
    return RuleHit(reasons, conf, _pod_target(e), key="|".join(reasons))


@rule("SHF-012", "Unusual container restarts", "restarts", "medium", "T1499",
      "A container restarted repeatedly in a short window.", ["container_restart"],
      [("quarantine_workload", 0.4)],
      {"threshold": 5, "window_seconds": 600})
def restarts(ctx: RuleContext):
    e = ctx.event
    key = f"{e.namespace}/{e.pod}"
    n = ctx.window["count"](key, ctx.cfg["window_seconds"])
    if n < ctx.cfg["threshold"]:
        return None
    return RuleHit([f"{n} restarts of {key} within {ctx.cfg['window_seconds']}s (threshold {ctx.cfg['threshold']})"],
                   min(0.5 + 0.05 * (n - ctx.cfg["threshold"]), 0.85), _pod_target(e))


@rule("SHF-013", "Credential exposure", "credential_exposure", "high", "T1552",
      "A secret was observed outside its intended boundary.", ["credential_exposure"],
      [("rotate_credentials", 0.95)])
def cred_exposure(ctx: RuleContext):
    e = ctx.event
    a = e.attributes
    if not a.get("secret"):
        return None
    reasons = [f"secret {e.namespace}/{a['secret']} exposed: {a.get('exposure_channel', 'unspecified channel')}"]
    return RuleHit(reasons, 0.9, {"kind": "secret", "namespace": e.namespace, "name": a["secret"], "pod": e.pod}, key=a["secret"])
