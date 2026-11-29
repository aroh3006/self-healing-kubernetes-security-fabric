# Benchmarks

Reproduce with:

```powershell
.\.venv\Scripts\python.exe scripts\benchmark.py
```

The script writes `data/benchmark_results.json`. The numbers below come from one run on the development machine (Windows 11, Python 3.12.6, 12 logical cores, SQLite). They are wall clock measurements from a single process. Expect variation.

## Results

| Measurement | Runs | Median | p95 | Notes |
|---|---|---|---|---|
| Detection latency, event with no hit | 2000 | 0.012 ms | 0.012 ms | Engine only |
| Detection latency, event with a hit | 2000 | 0.038 ms | 0.056 ms | Engine only |
| Ingest throughput, in-memory SQLite | 1000 events | 1537 events/s | | Whole pipeline, benign events, persists every event |
| Ingest throughput, file SQLite | 1000 events | 219 events/s | | One commit per event |
| Graph build, demo cluster (10 pods, 59 nodes) | 50 | 0.87 ms | 0.92 ms | |
| Blast radius, demo cluster | 50 | 1.97 ms | 2.59 ms | Graph built separately. Includes the probabilistic view |
| Blast radius, 210 pods (769 graph nodes, 23573 edges) | 5 | 123 ms | 124 ms | Graph build takes 565 ms |
| Blast radius, 610 pods (2189 graph nodes, 190373 edges) | 5 | 1043 ms | 1172 ms | Graph build takes 7648 ms |
| Response, quarantine playbook | 30 | 0.64 ms | 0.93 ms | Simulation |
| Recovery, full 9 step lifecycle | 30 | 1.09 ms | 1.46 ms | Simulation. Pods start instantly |
| Scenario, compromised workload, end to end | 10 | 69 ms | 82 ms | Includes reset, 3 events, scoring of candidate playbooks, quarantine, recovery, checks |

## What the research features cost

The probabilistic view adds a second graph search to every blast radius call. That took the 610 pod analysis from 367 ms to 1043 ms and the end to end scenario from 43 ms to 69 ms (it also scores candidate playbooks on cloned clusters). Scoring can be switched off with `SHF_SIMULATE_PLAYBOOKS=false`. The spread experiment (1000 runs) takes well under a second on the demo cluster. The full `scripts\experiments.py` run takes about 20 seconds.

## How to read these numbers

- Detection and response times are tiny because everything is in memory. Real clusters add network calls, image pulls and readiness waits. These numbers say nothing about real recovery time.
- Ingest throughput is bound by the database commit per event. Batching writes would raise it.
- Graph size grows with pods times services because default-allow traffic creates an edge per reachable pair. The 610 pod build time (7.6 s) shows a real scaling limit. Fixing it (incremental updates or service level edges) is on the roadmap.
- Mean time to detect and mean time to recover on the dashboard are measured the same way. They are wall clock values of the simulation.
