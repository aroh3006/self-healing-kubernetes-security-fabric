# Self-Healing Kubernetes Security Fabric

An autonomous Kubernetes security platform. It detects runtime threats, works out the blast radius, contains the affected workload, rebuilds it from a trusted specification, validates the result and proposes policy changes that are tested in a digital twin first.

```
DETECT > ANALYZE > CONTAIN > REBUILD > VALIDATE > ADAPT
```

**Status: working in simulation mode.** Everything in the default mode runs against an in-memory Kubernetes model. A read-only real cluster adapter exists but was never run against a live cluster. See [Implementation status](docs/IMPLEMENTATION_STATUS.md) and [Limitations](docs/LIMITATIONS.md) before relying on any claim here.

## Problem statement

Most runtime security tools stop at an alert. A person then has to decide what is affected, what to isolate, which credentials to rotate and how to rebuild the workload. That takes minutes to hours while an attacker keeps moving. The platform automates that loop and keeps every decision explainable and reversible.

## Vision

An immune system for a cluster. It senses (runtime events), reasons (rules, baselines and an attack graph), acts (playbooks with rollback), heals (immutable recovery) and learns (validated policy recommendations).

## Architecture

```mermaid
flowchart LR
  subgraph Sources
    SIM[Scenario simulator]
    FAL[Falco JSON]
    TET[Tetragon JSON]
    AUD[K8s audit]
  end
  Sources --> ING[Ingest and normalize]
  ING --> DET[Detection engine<br/>rules, baselines, dedupe]
  DET --> COR[Incident correlation]
  COR --> BR[Attack graph and<br/>blast radius]
  BR --> DEC[Decision engine<br/>risk aware]
  DEC -->|alert| UI
  DEC -->|contain| PB[Playbooks]
  DEC -->|recover| REC[Recovery engine]
  PB --> CL[(Cluster backend)]
  REC --> CL
  REC --> SEC[Credential service]
  DEC --> POL[Policy recommendations]
  POL --> TWIN[Digital twin]
  TWIN --> POL
  ING & DET & PB & REC & POL --> AUDIT[(Hash chained audit log)]
  CL -.-> SIMC[In-memory simulator]
  CL -.-> REAL[Real adapter<br/>read-only plus gated actions]
  ING --> BUS[SSE event bus] --> UI[React dashboard]
```

More detail in [ARCHITECTURE.md](docs/ARCHITECTURE.md) and [SYSTEM_DESIGN.md](docs/SYSTEM_DESIGN.md).

## Core features

| Area | What exists |
|---|---|
| Detection | 13 explainable rules, behavioral baselines, confidence, severity classification, dedupe, false-positive handling, per-rule config |
| Sensors | Parsers for Falco, Tetragon and Kubernetes audit JSON (fixture tested only) |
| Analysis | Attack graph from real relationships, blast radius, attack paths, explainable risk score, probabilistic view with expected loss, Monte Carlo attacker spread |
| Response | 7 playbooks with preconditions, risk assessment, verification, rollback, idempotency, retries and a kill switch. Candidates are scored on a cloned cluster. An advisory learner suggests playbooks |
| Recovery | 9 step immutable recovery from approved specs and pinned digests, with rollback on failure |
| Identity | Secret inventory, exposure tracking, versioned rotation workflow (simulated), provider abstraction |
| Policy | Versioning, comparison, rollback, Kyverno and Gatekeeper export, recommendations validated by the twin |
| Digital twin | Copy of the cluster model. Before and after comparison of attack paths, blast radius and dependency availability |
| Scenarios | 10 safe synthetic scenarios with declared expectations and repeatable runs |
| Evaluation | Detection trials, 4 evasive variants, 48682 benign events and legitimate-but-unusual actions, with the caveats printed first ([EXPERIMENTS.md](docs/EXPERIMENTS.md)) |
| Dashboard | 13 pages on real API data with live updates over server-sent events |
| Audit | Append-only log with hash chaining and a verify endpoint |

## Technology stack

Backend: Python 3.12, FastAPI, Pydantic, SQLAlchemy (SQLite, PostgreSQL compatible), NetworkX, pytest.
Frontend: React 18, TypeScript, Vite, Tailwind CSS, Recharts, Cytoscape.js, Vitest.
Infrastructure files: Dockerfiles, Compose, Helm chart and RBAC manifests (written but not built or installed).

Pinned versions are in [backend/requirements.txt](backend/requirements.txt) and [frontend/package.json](frontend/package.json).

## Installation (Windows PowerShell)

Requirements: Python 3.12, Node.js 22, Git. No Docker or Kubernetes is needed.

```powershell
cd D:\self-healing-kubernetes-security-fabric
.\scripts\setup.ps1
```

## Local execution

Backend (terminal 1):

```powershell
.\scripts\run-backend.ps1
```

Frontend (terminal 2):

```powershell
.\scripts\run-frontend.ps1
```

Open http://127.0.0.1:5173. The API docs are at http://127.0.0.1:8000/docs.

## Configuration

All settings are environment variables with the `SHF_` prefix. See [.env.example](.env.example).

| Variable | Default | Meaning |
|---|---|---|
| `SHF_MODE` | `simulation` | `simulation` or `real` |
| `SHF_AUTH_ENABLED` | `false` | Require `x-api-key`. Keys come from `SHF_API_KEYS` |
| `SHF_AUTONOMOUS_RESPONSE` | `true` | Allow the platform to act without a person |
| `SHF_KILL_SWITCH` | `false` | Block all remediation at start |
| `SHF_REAL_REMEDIATION_ENABLED` | `false` | One of four opt-ins for real changes |
| `SHF_DATABASE_URL` | SQLite in `data/` | Any SQLAlchemy URL |

## Demo instructions

1. Start both servers.
2. Open **Attack Simulator** and run **Compromised workload**.
3. Watch the phases Detection, Analysis, Containment, Recovery and Validation turn green. Each check compares an expectation with real platform state.
4. Open **Incidents** to see the timeline, root cause, blast radius, the decision and the alternatives that were rejected.
5. Open **Recovery Center** to see the nine recovery steps and the trusted image digest.
6. Open **Attack Graph** and pick the incident to overlay the attack paths.
7. Open **Digital Twin** and evaluate the blunt deny-all proposal. The twin reports the dependency it would break.
8. Open **Audit Logs** and press **Verify hash chain**.

Command line version:

```powershell
.\.venv\Scripts\python.exe scripts\demo.py
```

## Screenshots

Captured from the deployed demo in simulation mode after running the compromised-workload scenario and a lateral movement probe. All figures come from the backend. Timings are wall clock values of the in-process simulation.

**Overview.** Live counts, recovery results, severity chart, risk score and recent incidents.

![Overview](docs/screenshots/overview.png)

**Attack graph.** The incident overlay highlights the blast radius and attack paths from the compromised workload (here `test-runner` reaching `postgres-admin` through its service account).

![Attack graph](docs/screenshots/attack-graph.png)

**Recovery center.** The nine step recovery from an approved specification, with its verification checks and the trusted image digest.

![Recovery center](docs/screenshots/recovery-center.png)

**Digital twin.** A blunt deny-all proposal is flagged before it is applied. The twin reports that `web-frontend` would lose access to `order-service`.

![Digital twin](docs/screenshots/digital-twin.png)

## Testing

```powershell
.\scripts\test-all.ps1
```

Current result: 181 backend tests and 36 frontend tests pass. All 10 scenarios pass. Details and the gaps (no Playwright run, no live cluster) are in [TESTING.md](docs/TESTING.md). The experiments (`scripts\experiments.py`) are described in [EXPERIMENTS.md](docs/EXPERIMENTS.md).

## Limitations

The short version. The default mode is a simulation. Credential rotation is synthetic. Falco and Tetragon parsers have never seen a live sensor. No eBPF sensor ships with the project. The real cluster adapter is untested. Confidence scores are heuristics and not model probabilities. The learner and the spread model run on this project's own assumptions. Four evasive variants are documented gaps. Full list in [LIMITATIONS.md](docs/LIMITATIONS.md).

## Deploy on Render

The root `Dockerfile` builds the dashboard and serves it from the API process. One web service gives one URL. `render.yaml` describes it (free plan, simulation mode).

1. Create a Web Service from this repository. Choose the Docker runtime.
2. Set the health check path to `/api/v1/health`.
3. Keep a single instance. Cluster state and the event stream live in the process.

Notes: authentication is off by default. Anyone with the URL can run scenarios and reset the simulation. Set `SHF_AUTH_ENABLED=true` and `SHF_API_KEYS` before sharing it. The free plan sleeps when idle and loses incident history on restart. The simulation re-seeds itself at start.

## Roadmap

1. Run the real adapter against a kind cluster and write live tests.
2. Connect a live Falco and Tetragon stream.
3. Real rotation through External Secrets Operator or Vault.
4. Neo4j adapter and a graph build that scales past a few hundred pods.
5. Persist engine state so a restart keeps baselines and incidents.
6. Playwright end-to-end tests.
7. Grafana dashboards on the Prometheus endpoint.

## License

MIT. See [LICENSE](LICENSE).
