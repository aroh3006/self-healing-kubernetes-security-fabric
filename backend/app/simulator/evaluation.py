"""Detection evaluation: scenario trials, evasive variants and benign traffic.

Read the caveats before quoting any number from here.

- The rules and the scenarios were written together. A high detection rate on
  the scenarios is not independent evidence.
- The evasive variants were written by the same author who knows the rules.
  They show known gaps. They are not a measure of real attacker skill.
- The benign generator is ours. Zero false positives on it means the rules do
  not fire on the traffic we thought to generate.
"""
from __future__ import annotations

import random
import statistics
from datetime import datetime, timedelta, timezone
from typing import Callable

from ..detection.engine import DetectionEngine
from ..schemas.events import RuntimeEvent
from .demo import build_demo_cluster
from .model import ClusterModel
from .scenarios import SCENARIOS, ev, pod_of

CAVEATS = [
    "Rules and scenarios were written together. The detection rates are not independent evidence.",
    "Evasive variants were written by the author of the rules. They show known gaps only.",
    "The benign generator is ours. A low false positive rate only covers the traffic we generated.",
    "Latencies are in-process engine times, not sensor to detection times.",
]


def build_engine(c: ClusterModel) -> DetectionEngine:
    def resolve(e: RuntimeEvent) -> str:
        p = c.pods.get((e.namespace, e.pod))
        return p.app if p else (e.pod.rsplit("-", 1)[0] if e.pod else "")

    eng = DetectionEngine(resolve_app=resolve)
    for (ns, name), d in c.deployments.items():
        app = d.labels.get("app", name)
        for _ in range(3):
            eng.baselines.learn(c.cluster_id, ns, app, {"process": app})
        for dep in c.dependencies:
            if dep.src_namespace == ns and dep.src_app == app:
                eng.baselines.learn(c.cluster_id, ns, app, {"dest": f"{dep.dst_service}.{dep.dst_namespace}.svc"})
    return eng


def enrich(c: ClusterModel, e: RuntimeEvent) -> None:
    a = e.attributes
    if e.event_type == "network_connection" and a.get("dest_service") and "declared" not in a:
        p = c.pods.get((e.namespace, e.pod))
        app = p.app if p else ""
        a["declared"] = any(d.src_namespace == e.namespace and d.src_app == app and d.dst_namespace == a.get("dest_namespace")
                            and d.dst_service == a["dest_service"] for d in c.dependencies)


def _run(c: ClusterModel, eng: DetectionEngine, events: list[dict]) -> tuple[set[str], list[float]]:
    fired, lat = set(), []
    for raw in events:
        e = RuntimeEvent(**raw)
        enrich(c, e)
        res = eng.evaluate(e)
        for d in res.new:
            fired.add(d.rule_id)
            lat.append(d.detect_latency_ms)
    return fired, lat


# ---------------------------------------------------------------- benign traffic
def benign_events(c: ClusterModel, n: int, seed: int) -> list[dict]:
    """Deterministic ordinary activity: own processes, declared calls, occasional restarts, baseline API calls.

    Events carry simulated timestamps, one every two seconds. Without them every event would share one
    instant and the windowed rules (restarts, scanning) would saturate. That would be a flaw in the generator.
    """
    rng = random.Random(seed)
    t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    pods = sorted(c.pods.values(), key=lambda p: p.name)
    deps = c.dependencies
    out = []
    for i in range(n):
        p = rng.choice(pods)
        kind = rng.random()
        if kind < 0.45:
            out.append(ev(c, p.namespace, p.name, "process_exec", process=p.app, args=f"{p.app} --serve"))
        elif kind < 0.80:
            mine = [d for d in deps if d.src_app == p.app and d.src_namespace == p.namespace]
            if mine:
                d = rng.choice(mine)
                out.append(ev(c, p.namespace, p.name, "network_connection", dest="10.0.0.5", dest_port=8080,
                              dest_namespace=d.dst_namespace, dest_service=d.dst_service))
            else:
                out.append(ev(c, p.namespace, p.name, "process_exec", process=p.app))
        elif kind < 0.90:
            out.append(ev(c, p.namespace, p.name, "network_connection", dest=f"10.1.{rng.randint(0, 3)}.{rng.randint(1, 250)}", dest_port=53, declared=True))
        elif kind < 0.97:
            out.append(ev(c, p.namespace, p.name, "k8s_api_call", verb="get", resource="configmaps", actor_type="serviceaccount",
                          sa=p.spec.service_account, sa_namespace=p.namespace))
        else:
            if rng.random() < 0.15:  # a restart now and then, never a burst
                out.append(ev(c, p.namespace, p.name, "container_restart"))
        if out and "timestamp" not in out[-1]:
            out[-1]["timestamp"] = (t0 + timedelta(seconds=2 * i)).isoformat().replace("+00:00", "Z")
    return out


def hard_negatives(c: ClusterModel) -> list[dict]:
    """Legitimate but unusual actions. The rules are expected to flag these. They are real false positives."""
    pod = pod_of(c, "production", "order-service")
    return [
        ev(c, "production", pod, "shell_spawned", process="bash", parent="kubectl-exec", description="on-call engineer debugging"),
        ev(c, "production", pod, "process_exec", process="tcpdump", args="tcpdump -i eth0 port 8080", description="approved packet capture"),
        ev(c, "production", pod, "network_connection", dest="198.51.100.20", dest_port=443, description="first call to a new SaaS vendor"),
        ev(c, "monitoring", pod_of(c, "monitoring", "prometheus"), "k8s_api_call", verb="list", resource="secrets", actor_type="serviceaccount",
           sa="prometheus-sa", sa_namespace="monitoring", description="new exporter reads secrets"),
    ]


def interleave(noise: list[dict], events: list[dict], rng: random.Random) -> list[dict]:
    """Insert the attack events at random positions inside the noise. Attack event order is kept."""
    out = list(noise)
    positions = sorted(rng.randint(0, len(noise)) for _ in events)
    for k, (pos, e) in enumerate(zip(positions, events)):
        out.insert(pos + k, e)
    return out


# ---------------------------------------------------------------- evasive variants
def evasive_variants(c: ClusterModel) -> list[dict]:
    pay = pod_of(c, "production", "payment-api")
    web = pod_of(c, "production", "web-frontend")
    return [
        {"name": "renamed_miner_on_443", "category": "cryptomining", "intended_rules": ["SHF-010"],
         "why": "Binary renamed and the pool reached on port 443. The mining rule sees no name, port or CPU signal. A different rule may still notice the new external address.",
         "events": [ev(c, "production", web, "process_exec", process="kworker-helper", args="kworker-helper --threads 2"),
                    ev(c, "production", web, "network_connection", dest="203.0.113.77", dest_port=443, protocol="https")]},
        {"name": "python_exfil_over_allowed_path", "category": "reverse_shell", "intended_rules": ["SHF-002", "SHF-003"],
         "why": "A python process, not a shell. It talks only to a declared dependency. No external destination or shell name appears.",
         "events": [ev(c, "production", pay, "process_exec", process="python3", args="python3 -c 'import socket'"),
                    ev(c, "production", pay, "network_connection", dest="10.0.2.30", dest_port=5432, dest_namespace="data", dest_service="postgres")]},
        {"name": "token_via_proc_environ", "category": "token_theft", "intended_rules": ["SHF-004"],
         "why": "The credential is read from /proc/self/environ. The sensitive path list only knows the mounted token path.",
         "events": [ev(c, "production", pay, "sensitive_file_access", process="cat", file="/proc/self/environ")]},
        {"name": "pivot_over_declared_dependency", "category": "lateral_movement", "intended_rules": ["SHF-009"],
         "why": "The attacker moves through a legitimate declared edge (payment-api to postgres). Lateral rules only flag undeclared paths.",
         "events": [ev(c, "production", pay, "network_connection", dest="10.0.2.31", dest_port=5432, dest_namespace="data", dest_service="postgres")]},
    ]


# ---------------------------------------------------------------- public API
def run_detection_trials(trials: int = 50, seed: int = 11, make_cluster: Callable[[], ClusterModel] = lambda: build_demo_cluster("cluster-01")) -> list[dict]:
    rows = []
    for sid, sc in SCENARIOS.items():
        detected, lat = 0, []
        rng = random.Random(f"{seed}:{sid}")
        for _ in range(trials):
            c = make_cluster()
            sc.setup(c, None)
            eng = build_engine(c)
            events = sc.events(c)
            noise = benign_events(c, rng.randint(5, 25), rng.randint(0, 10**6))
            fired, ls = _run(c, eng, interleave(noise, events, rng))
            if set(sc.expect["rules"]) <= fired:
                detected += 1
            lat += ls
        rows.append({"scenario": sid, "trials": trials, "detected": detected, "rate": round(detected / trials, 3),
                     "latency_ms_p50": round(statistics.median(lat), 4) if lat else None,
                     "latency_ms_p95": round(sorted(lat)[int(len(lat) * 0.95) - 1], 4) if lat else None})
    return rows


def run_evasion() -> list[dict]:
    out = []
    for v in evasive_variants(build_demo_cluster("cluster-01")):
        c = build_demo_cluster("cluster-01")
        eng = build_engine(c)
        fired, _ = _run(c, eng, v["events"])
        out.append({"name": v["name"], "category": v["category"], "intended_rules": v["intended_rules"],
                    "evaded_intended_rule": not (set(v["intended_rules"]) & fired), "detected_by_any_rule": bool(fired),
                    "rules_that_fired": sorted(fired), "why_it_evades": v["why"]})
    return out


def run_benign(n: int = 5000, seed: int = 3) -> dict:
    c = build_demo_cluster("cluster-01")
    eng = build_engine(c)
    events = benign_events(c, n, seed)
    fired = {}
    count = 0
    for raw in events:
        e = RuntimeEvent(**raw)
        enrich(c, e)
        for d in eng.evaluate(e).new:
            count += 1
            fired[d.rule_id] = fired.get(d.rule_id, 0) + 1
    return {"events": len(events), "false_positives": count, "rate": round(count / max(1, len(events)), 5), "by_rule": fired}


def run_hard_negatives() -> dict:
    c = build_demo_cluster("cluster-01")
    eng = build_engine(c)
    events = hard_negatives(c)
    flagged = [bool(_run(c, build_engine(c), [e])[0]) for e in events]
    return {"events": len(events), "flagged": sum(flagged), "rate": round(sum(flagged) / len(events), 2),
            "note": "These are legitimate actions. Every flag is a real false positive."}


def evaluate(trials: int = 50, benign: int = 5000, seed: int = 11) -> dict:
    return {"detection": run_detection_trials(trials, seed), "evasion": run_evasion(), "benign": run_benign(benign, seed),
            "hard_negatives": run_hard_negatives(), "caveats": CAVEATS, "seed": seed}
