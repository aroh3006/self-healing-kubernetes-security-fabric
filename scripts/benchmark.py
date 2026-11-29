"""Reproducible benchmark. Run from the repository root:

    .venv\\Scripts\\python.exe scripts\\benchmark.py

Writes data/benchmark_results.json. Every number is measured on the machine that
runs it. Nothing is estimated.
"""
from __future__ import annotations

import json
import logging
import os
import platform as plat
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
logging.disable(logging.CRITICAL)

from app.analytics.graph import BlastRadiusAnalyzer, build_graph  # noqa: E402
from app.core.config import Settings  # noqa: E402
from app.detection.engine import DetectionEngine  # noqa: E402
from app.schemas.events import RuntimeEvent  # noqa: E402
from app.services.platform import Platform  # noqa: E402
from app.simulator.demo import build_demo_cluster, spec  # noqa: E402


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * p))]


def timeit(fn, n):
    ts = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        ts.append((time.perf_counter() - t) * 1000)
    return {"runs": n, "median_ms": round(statistics.median(ts), 3), "p95_ms": round(pct(ts, 0.95), 3), "max_ms": round(max(ts), 3)}


def big_cluster(namespaces: int, per_ns: int):
    c = build_demo_cluster("bench")
    for i in range(namespaces):
        ns = f"team-{i}"
        c.add_namespace(ns, 0.4)
        for j in range(per_ns):
            app = f"svc-{i}-{j}"
            c.create_deployment(ns, app, spec(app, f"{app}-sa"), 2, {"app": app, "tier": "backend"})
            c.add_service(ns, app, {"app": app})
            if j:
                c.add_dependency(ns, app, ns, f"svc-{i}-{j - 1}")
    return c


def main():
    out = {"machine": {"python": plat.python_version(), "os": plat.platform(), "cpus": os.cpu_count()}, "notes": "wall clock, single process, SQLite"}

    # detection latency (engine only)
    eng = DetectionEngine()
    benign = RuntimeEvent(cluster_id="c", namespace="production", pod="api-1", event_type="network_connection", attributes={"dest": "10.0.0.5", "declared": True})
    hit = lambda i: RuntimeEvent(cluster_id="c", namespace="production", pod=f"api-{i}", event_type="process_exec", attributes={"process": "nmap"})  # noqa: E731
    out["detection_latency_benign"] = timeit(lambda: eng.evaluate(benign), 2000)
    i = iter(range(10**9))
    out["detection_latency_hit"] = timeit(lambda: eng.evaluate(hit(next(i))), 2000)

    # ingestion throughput through the whole platform (persist + detect + audit on hits)
    for label, url in (("memory", "sqlite://"), ("file", f"sqlite:///{(Path(tempfile.mkdtemp(dir=ROOT / 'data')) / 'b.db').as_posix()}")):
        p = Platform(Settings(database_url=url, log_json=False))
        c = p.cluster("cluster-01")
        pod = sorted(x.name for x in c.pods_of_app("production", "web-frontend"))[0]
        n = 1000
        evs = [{"cluster_id": "cluster-01", "namespace": "production", "pod": pod, "event_type": "network_connection",
                "attributes": {"dest": "10.0.0.5", "dest_namespace": "production", "dest_service": "payment-api", "declared": True}} for _ in range(n)]
        t = time.perf_counter()
        for e in evs:
            p.ingest(dict(e))
        dt = time.perf_counter() - t
        out[f"ingest_throughput_{label}"] = {"events": n, "seconds": round(dt, 3), "events_per_second": round(n / dt, 1), "note": "benign events, no detections"}

    # blast radius and graph build
    demo = build_demo_cluster("demo")
    pod = sorted(x.name for x in demo.pods_of_app("staging", "test-runner"))[0]
    tgt = {"kind": "pod", "namespace": "staging", "pod": pod}
    a = BlastRadiusAnalyzer()
    out["graph_build_demo"] = {**timeit(lambda: build_graph(demo), 50), "nodes": build_graph(demo).number_of_nodes(), "pods": len(demo.pods)}
    out["blast_radius_demo"] = timeit(lambda: a.analyze(demo, tgt, "high"), 50)
    for ns, per in ((10, 10), (30, 10)):
        big = big_cluster(ns, per)
        g = build_graph(big)
        src = {"kind": "pod", "namespace": "team-0", "pod": sorted(x.name for x in big.pods_of_app("team-0", "svc-0-1"))[0]}
        out[f"blast_radius_{len(big.pods)}_pods"] = {**timeit(lambda: a.analyze(big, src, "high", g), 5), "graph_nodes": g.number_of_nodes(), "graph_edges": g.number_of_edges(),
                                                     "graph_build_ms": timeit(lambda: build_graph(big), 2)["median_ms"]}

    # response and recovery
    qt, rt, dur = [], [], []
    for _ in range(30):
        p = Platform(Settings(database_url="sqlite://", log_json=False))
        c = p.cluster("cluster-01")
        pod = sorted(x.name for x in c.pods_of_app("production", "order-service"))[0]
        r = p.executor.execute(c, "quarantine_workload", {"kind": "pod", "namespace": "production", "pod": pod}, "bench")
        qt.append(r["duration_ms"])
        pod2 = sorted(x.name for x in c.pods_of_app("production", "payment-api"))[0]
        rec = p.recovery.recover(c, "production", pod2, "bench")
        assert rec["state"] == "succeeded"
        dur.append(rec["duration_ms"])
    out["response_quarantine_ms"] = {"runs": 30, "median_ms": round(statistics.median(qt), 3), "p95_ms": round(pct(qt, 0.95), 3)}
    out["recovery_full_lifecycle_ms"] = {"runs": 30, "median_ms": round(statistics.median(dur), 3), "p95_ms": round(pct(dur, 0.95), 3),
                                         "note": "simulation: pods start instantly. Real clusters add image pull and readiness time."}

    # end to end: event to resolved incident
    e2e = []
    from app.simulator.scenarios import run_scenario

    p = Platform(Settings(database_url="sqlite://", log_json=False))
    for _ in range(10):
        e2e.append(run_scenario(p, "compromised-workload")["duration_ms"])
    out["scenario_compromised_workload_ms"] = {"runs": 10, "median_ms": round(statistics.median(e2e), 1), "p95_ms": round(pct(e2e, 0.95), 1)}

    path = ROOT / "data" / "benchmark_results.json"
    path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
