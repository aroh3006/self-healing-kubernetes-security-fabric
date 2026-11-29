"""Normalizers for external sensor formats.

Status: parsers are implemented and tested against fixture payloads that follow
the documented Falco, Tetragon and Kubernetes audit JSON shapes. They have not
been tested against live sensors.
"""
from __future__ import annotations

import re

from ..schemas.events import RuntimeEvent

_PRIORITY = {"emergency": "critical", "alert": "critical", "critical": "critical", "error": "high",
             "warning": "medium", "notice": "medium", "informational": "low", "info": "low", "debug": "low"}


def _falco_type(rule: str, fields: dict) -> str:
    r = rule.lower()
    if "privileged" in r:
        return "privileged_container"
    if "shell" in r or "terminal" in r:
        return "shell_spawned"
    if "sensitive file" in r or "read sensitive" in r or "service account token" in r:
        return "sensitive_file_access"
    if "miner" in r or "crypto" in r:
        return "cryptomining_indicator"
    if "outbound" in r or "network" in r or "connection" in r:
        return "network_connection"
    if "capab" in r or "setuid" in r or "privilege escalation" in r:
        return "privilege_change"
    return "process_exec"


def from_falco(payload: dict, cluster_id: str) -> RuntimeEvent:
    f = payload.get("output_fields", {}) or {}
    rule = payload.get("rule", "")
    attrs = {
        "process": f.get("proc.name", ""), "args": f.get("proc.cmdline", ""), "file": f.get("fd.name", ""),
        "parent": f.get("proc.pname", ""), "falco_rule": rule,
    }
    if f.get("fd.sip"):
        attrs["dest"] = f["fd.sip"]
    if f.get("fd.sport"):
        try:
            attrs["dest_port"] = int(f["fd.sport"])
        except (TypeError, ValueError):
            pass
    if "privileged" in rule.lower():
        attrs["privileged"] = True
    return RuntimeEvent(
        timestamp=payload.get("time", ""), cluster_id=cluster_id, namespace=f.get("k8s.ns.name", ""),
        pod=f.get("k8s.pod.name", ""), container=f.get("container.name", ""), event_type=_falco_type(rule, f),
        severity=_PRIORITY.get(str(payload.get("priority", "")).lower(), "medium"), source="falco",
        description=payload.get("output", rule), attributes=attrs,
    ) if payload.get("time") else RuntimeEvent(
        cluster_id=cluster_id, namespace=f.get("k8s.ns.name", ""), pod=f.get("k8s.pod.name", ""),
        container=f.get("container.name", ""), event_type=_falco_type(rule, f),
        severity=_PRIORITY.get(str(payload.get("priority", "")).lower(), "medium"), source="falco",
        description=payload.get("output", rule), attributes=attrs)


def from_tetragon(payload: dict, cluster_id: str) -> RuntimeEvent:
    """Handles process_exec and process_kprobe records from Tetragon's JSON export."""
    if "process_exec" in payload:
        body = payload["process_exec"]
        proc = body.get("process", {})
        pod = proc.get("pod", {}) or {}
        binary = proc.get("binary", "")
        name = binary.rsplit("/", 1)[-1]
        args = proc.get("arguments", "")
        et = "shell_spawned" if name in ("sh", "bash", "ash", "zsh") else "process_exec"
        return RuntimeEvent(cluster_id=cluster_id, namespace=pod.get("namespace", ""), pod=pod.get("name", ""),
                            container=(pod.get("container") or {}).get("name", ""), event_type=et, severity="low",
                            source="tetragon", description=f"exec {binary} {args}".strip(),
                            attributes={"process": name, "args": args, "parent": (body.get("parent") or {}).get("binary", "")},
                            timestamp=payload.get("time", "") or RuntimeEvent(event_type="x").timestamp)
    if "process_kprobe" in payload:
        body = payload["process_kprobe"]
        proc = body.get("process", {})
        pod = proc.get("pod", {}) or {}
        fn = body.get("function_name", "")
        args = body.get("args", [])
        attrs: dict = {"process": proc.get("binary", "").rsplit("/", 1)[-1], "kprobe": fn}
        et = "process_exec"
        if "tcp_connect" in fn:
            et = "network_connection"
            for a in args:
                sock = a.get("sock_arg")
                if sock:
                    attrs["dest"] = sock.get("daddr", "")
                    attrs["dest_port"] = sock.get("dport", 0)
        elif "security_file" in fn or "fd_install" in fn:
            et = "sensitive_file_access"
            for a in args:
                if a.get("file_arg"):
                    attrs["file"] = a["file_arg"].get("path", "")
        return RuntimeEvent(cluster_id=cluster_id, namespace=pod.get("namespace", ""), pod=pod.get("name", ""),
                            container=(pod.get("container") or {}).get("name", ""), event_type=et, severity="low",
                            source="tetragon", description=f"kprobe {fn}", attributes=attrs)
    raise ValueError("unsupported tetragon record")


def from_k8s_audit(payload: dict, cluster_id: str) -> RuntimeEvent:
    user = payload.get("user", {}).get("username", "")
    ref = payload.get("objectRef", {}) or {}
    verb = payload.get("verb", "")
    resource = ref.get("resource", "")
    sub = ref.get("subresource")
    if sub:
        resource = f"{resource}/{sub}"
    m = re.match(r"system:serviceaccount:([^:]+):(.+)", user)
    attrs = {"verb": verb, "resource": resource, "actor": user, "actor_type": "serviceaccount" if m else "user",
             "target_namespace": ref.get("namespace", ""), "src_ip": (payload.get("sourceIPs") or [""])[0]}
    ns = ref.get("namespace", "")
    et = "k8s_api_call"
    if m:
        attrs.update({"sa": m.group(2), "sa_namespace": m.group(1)})
        ns = m.group(1)
    if verb in ("create", "update", "patch") and resource in ("deployments", "pods", "daemonsets", "statefulsets"):
        et = "workload_change"
        attrs.update({"deployment": ref.get("name", ""), "resource_kind": resource})
    elif verb in ("create", "update", "patch") and resource in ("rolebindings", "clusterrolebindings", "networkpolicies"):
        et = "workload_change"
        attrs.update({"resource_kind": resource[:-1]})
    return RuntimeEvent(cluster_id=cluster_id, namespace=ns, pod="", event_type=et, severity="low", source="k8s-audit",
                        description=f"{user} {verb} {resource}", attributes=attrs)
