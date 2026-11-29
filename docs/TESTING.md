# Testing

## Commands

```powershell
.\scripts\test-all.ps1                       # everything
cd backend; ..\.venv\Scripts\python.exe -m pytest -q
cd frontend; npx tsc --noEmit; npx vitest run
.\.venv\Scripts\python.exe scripts\benchmark.py
```

## Results at the time of writing

| Suite | Total | Passed | Failed | Skipped |
|---|---|---|---|---|
| Backend (pytest) | 181 | 181 | 0 | 0 |
| Frontend (Vitest) | 36 | 36 | 0 | 0 |
| TypeScript typecheck | n/a | clean | | |
| Production build | n/a | succeeds | | |
| Scenarios (10) | 10 | 10 | 0 | 0 |

Re-run the commands to confirm. These numbers describe one run on the development machine.

## Backend coverage by area

| File | Covers |
|---|---|
| `test_core.py` | Audit chain and tamper detection, redaction, config validation, auth roles, rate limit, error shape |
| `test_cluster_model.py` | Lifecycle, traffic and network policy semantics, quarantine, isolation, admission, RBAC, health, clone isolation, cluster isolation |
| `test_detection.py` | Every rule, baselines, dedupe, false positives, config, severity, adapters, Falco to incident flow |
| `test_graph.py` | Graph relationships, blast radius, risk explainability, monotonic severity, quarantine effect, Cytoscape format |
| `test_response.py` | All playbooks, idempotency, rollback, retries, kill switch, protected namespaces, decision engine |
| `test_recovery_secrets.py` | Recovery lifecycle, failures and rollback, trusted spec handling, secret rotation, honest providers |
| `test_policies_twin.py` | Twin conflicts, policy store, exports, segmentation, RBAC findings, recommendation lifecycle |
| `test_real_adapter.py` | Real adapter with fake API objects, metadata-only secrets, gating |
| `test_scenarios.py` | All 10 scenarios, repeatability, no state leaks, scenarios A to D verified by state, kill switch, duplicate events, metrics |
| `test_api.py` | Endpoints, error handling, no secret material in responses, live SSE over a real socket |
| `test_fixtures.py` | Sensor fixture files through the HTTP API |
| `test_research.py` | Probabilistic reach, playbook scoring (live cluster untouched), decision blending, every scenario with scoring on and off, learner determinism and advisory behavior, spread reproducibility, evasive variants pinned, benign traffic, Falco rules against the parser, new endpoints |

## End to end scenarios

Each scenario runs through the same pipeline as sensor events. The runner compares declared expectations with the real platform state (cluster model, response records, recovery records, audit chain). It does not check HTTP codes.

| Scenario | Required flow | Verified by |
|---|---|---|
| A. Compromised workload | Detect, blast radius, quarantine, recover, validate, restore connectivity, record | Pod hashes equal the trusted hash, compromised pod gone, secrets at version 2, dependencies reachable, timeline phases, audit actions |
| B. Privileged workload | Detect, permissions, recommend, twin validate, apply, verify | Deployment suspended, recommendation `safe_and_effective` then `applied`, admission denies a new privileged workload |
| C. Credential exposure | Detect, dependents, rotate, update dependents, validate, audit | Version 2 active, version 1 revoked, dependents on version 2, unrelated secret untouched |
| D. Lateral movement | Detect, graph, blast radius, recommend, twin validate, apply, verify dependencies | Undeclared paths closed, declared paths open, lateral exposure reduced |

Scenario D runs with autonomy off on purpose. It shows the human approval path. The scenarios in A to C use autonomous response.

## Frontend tests

36 tests in four files cover shell and navigation (13 sections, mode indicator, kill switch badge), the overview (metrics, empty state, error and retry, unreachable backend), the simulator (run, failed run, API error), incidents, the recovery center (success and failed recovery), the graph (Cytoscape built from API data), policies and twin (conflict display, apply), audit chain verification, integrations labels, settings and the API client.

The research tests also check the opposite direction. Scenarios must pass with simulation scoring disabled. Training the learner must not change which playbook runs.

## Manual verification

The dashboard was opened against the running backend. The simulator page ran the compromised workload scenario and showed 13 of 13 expectations met. The attack graph page rendered the real graph.

## Not done

- Playwright browser tests. Browsers were not installed because of disk and RAM limits.
- Any test against a live cluster, Falco, Tetragon, Kyverno or Gatekeeper.
- Load testing beyond [BENCHMARKS.md](BENCHMARKS.md).
