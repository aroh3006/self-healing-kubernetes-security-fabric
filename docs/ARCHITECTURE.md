# Architecture

## Layers

```mermaid
flowchart TB
  UI[React dashboard] -->|REST and SSE| API[FastAPI app<br/>api/v1]
  API --> P[Platform orchestrator<br/>services/platform.py]
  P --> D[detection]
  P --> A[analytics]
  P --> R[response]
  P --> RC[recovery]
  P --> ID[identity]
  P --> PO[policies]
  P --> T[twin]
  P --> S[simulator]
  P --> INT[integrations]
  P --> CORE[core: config, db, audit, bus, security]
  R & RC & T & A --> M[(ClusterModel)]
  S --> M
  INT --> M
  CORE --> DB[(SQLite or PostgreSQL)]
```

| Package | Responsibility |
|---|---|
| `core` | Settings, logging with redaction, errors, database, hash chained audit log, event bus, auth, rate limit, retry helpers |
| `simulator` | The `ClusterModel`, the demo cluster, the scenario library and runner |
| `detection` | Rules, baselines, the engine, sensor adapters |
| `analytics` | Attack graph, blast radius, risk score, Cytoscape export |
| `response` | Playbooks, executor, decision engine, kill switch and gate |
| `recovery` | Trusted specs, the 9 step recovery engine |
| `identity` | Secret inventory, rotation, providers |
| `policies` | Policy store, exporters, segmentation generator, RBAC evaluation, recommendations |
| `twin` | Change application, metrics and before/after comparison |
| `integrations` | Real cluster adapter and the integration status list |
| `api` | HTTP routes |

## One model for every backend

Everything reads and writes a single `ClusterModel`. The simulator fills it in memory. The real adapter fills it from API discovery and wraps three mutations. The graph, the twin and the recovery engine do not know which backend they use. This keeps the simulation honest because the same code paths run in both modes.

## Event flow

```mermaid
sequenceDiagram
  participant S as Sensor or simulator
  participant P as Platform
  participant D as Detection
  participant A as Analytics
  participant X as Decision
  participant E as Executor
  participant C as ClusterModel
  S->>P: event
  P->>P: validate, enrich, store
  P->>D: evaluate
  D-->>P: detections (deduped)
  P->>P: correlate into incident
  P->>A: blast radius from target
  A-->>P: counts, paths, risk
  P->>X: decide(level, playbook)
  X-->>P: decision with alternatives
  P->>E: execute playbook
  E->>C: gate check, mutate, verify
  E-->>P: response record
  P-->>S: SSE: event, detection, incident, response
```

## Concurrency

The platform holds one re-entrant lock around ingest and every mutating API call. The cluster model is not thread safe and the lock keeps its state consistent. The cost is that ingest is serialized. SSE delivery uses a thread safe bus and asyncio queues.

## Persistence

SQLAlchemy writes two kinds of tables: a JSON document table (events, detections, incidents, responses, recoveries) and the audit table. List endpoints read from the database. Engine state lives in memory and is rebuilt at start.

## Multi-cluster

Each cluster is its own `ClusterModel` keyed by `cluster_id`. Events, detections and incidents carry the cluster id. The trusted spec store, secret records and twin snapshots are keyed by it too. Two simulated clusters exist for demonstration. A real multi-cluster deployment was not tested.

## Modes

| | Simulation | Real |
|---|---|---|
| Cluster | In-memory demo | Discovered through the Kubernetes client |
| Scenarios | Available | Refused |
| Remediation | Always allowed (kill switch applies) | Needs opt-in, allowlist, trusted specs file and kill switch released |
| Policies | Applied to the model | Exported only |
