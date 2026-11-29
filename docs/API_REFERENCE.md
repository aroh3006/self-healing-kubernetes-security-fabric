# API Reference

Base path `/api/v1`. Interactive docs are served at `/docs` (Swagger) and `/openapi.json`.

## Authentication and roles

Auth is off by default (every caller acts as admin). Turn it on with `SHF_AUTH_ENABLED=true` and `SHF_API_KEYS`. Send the key in the `x-api-key` header. The SSE stream also accepts `?api_key=` because browsers cannot set headers on `EventSource`.

| Role | Can |
|---|---|
| viewer | Read |
| analyst | Ingest events, run scenarios, execute playbooks, apply recommendations |
| admin | Kill switch, autonomy, reset, rule config, forced policy apply |

## Errors

```json
{"error": {"code": "conflict", "message": "digital twin found conflicts, refusing to apply", "details": {}}}
```

Codes: `not_found` 404, `conflict` 409, `safety_violation` 403, `admission_denied` 422, `precondition_failed` 412, `rate_limited` 429. Validation errors use FastAPI's 422 body.

## Endpoints

### Health and settings

| Method and path | Role | Purpose |
|---|---|---|
| GET `/health` | none | Status, mode, clusters, kill switch |
| GET `/capabilities` | viewer | Integration status list |
| GET `/settings` | viewer | Non-sensitive settings |
| POST `/settings/kill-switch` | admin | `{"engaged": true}` |
| POST `/settings/autonomy` | admin | `{"enabled": false}` |

### Inventory

| GET | Purpose |
|---|---|
| `/clusters`, `/clusters/{id}` | Summaries and dependency status |
| `/namespaces`, `/workloads`, `/resources` | Query by `cluster_id` and `namespace` |

### Events and detections

| Method and path | Purpose |
|---|---|
| POST `/events` | Ingest one normalized event |
| POST `/events/batch` | Up to 1000 events |
| POST `/events/falco`, `/events/tetragon`, `/events/k8s-audit` | Body `{"cluster_id": "...", "payload": {...}}` |
| GET `/events`, `/detections` | History from the database |
| GET `/threats` | Open detections with incident status |
| POST `/detections/{id}/false-positive` | Suppress future identical hits |
| GET `/detection-rules`, PATCH `/detection-rules/{id}` | Catalogue and per-rule config |
| GET `/baselines` | Learned baseline summary |

Normalized event:

```json
{"event_id": "evt-001", "timestamp": "2026-01-01T10:00:00Z", "cluster_id": "cluster-01", "namespace": "production",
 "pod": "payment-api-abc12", "container": "api", "event_type": "shell_spawned", "severity": "low",
 "source": "simulator", "description": "...", "attributes": {"process": "bash"}}
```

### Analysis

| Method and path | Purpose |
|---|---|
| GET `/attack-graph?cluster_id&incident_id&namespace&pod&structural` | Cytoscape elements with highlights and blast radius |
| GET `/blast-radius?namespace&pod` | Counts, paths and the risk breakdown. Also `kind=secret&name=` and `kind=service_account&sa=` |

Blast radius results also include a `probabilistic` section (expected loss, loss fraction, best chance at a critical asset, top assets).

| Method and path | Purpose |
|---|---|
| POST `/spread/simulate` | `{"cluster_id","target","trials","response_times":[...],"horizon","seed"}`. Monte Carlo attacker spread |
| POST `/playbooks/score` | `{"cluster_id","target","playbooks":[...]}`. Simulates on a cloned cluster. Executes nothing |
| GET `/learner`, POST `/learner/train` | Advisory learner state and training (`episodes`, `seed`, `eval_per_rule`) |
| POST `/simulations/evaluation`, GET `/simulations/evaluation` | Detection trials, evasive variants, benign traffic. GET returns the last result |

### Incidents, responses, recovery

| Method and path | Purpose |
|---|---|
| GET `/incidents`, `/incidents/{id}` | Detail includes detections, responses, recoveries, decision |
| GET `/responses`, `/responses/{id}` | |
| POST `/responses/{id}/rollback` | Roll back a reversible response |
| GET `/playbooks` | Catalogue |
| POST `/playbooks/{name}/execute` | `{"cluster_id": "...", "target": {...}}` |
| GET `/recovery`, `/recovery/{id}`, `/recovery/trusted-specs` | |
| POST `/recovery` | `{"cluster_id","namespace","pod"}` |

### Secrets

| Method and path | Purpose |
|---|---|
| GET `/secrets` | Inventory with versions and dependents. Never values |
| GET `/secrets/providers` | Provider status |
| POST `/secrets/exposure` | Record an exposure |
| POST `/secrets/rotate` | Run the (simulated) rotation workflow |

### Policies and twin

| Method and path | Purpose |
|---|---|
| GET `/policies` | Stored and live policies |
| POST `/policies`, POST `/policies/{id}/versions`, GET `/policies/{id}/compare?v1&v2`, POST `/policies/{id}/rollback` | Versioning |
| GET `/policies/rbac-findings` | RBAC evaluation |
| GET `/policy-recommendations` | List with twin validation |
| POST `/policy-recommendations/refresh` | Generate |
| POST `/policy-recommendations/{id}/apply` | `{"force": false}`. Refused on conflicts or real clusters |
| POST `/policy-recommendations/{id}/rollback` | |
| POST `/digital-twin/evaluate` | `{"cluster_id","changes":[...],"source":{...}}` |
| POST `/digital-twin/scenario` | Step by step metrics |
| GET/POST `/digital-twin/snapshots`, GET `/digital-twin/samples` | |

Change types: `network_policy`, `remove_network_policy`, `remove_binding`, `restore_binding`, `admission_policy`, `remove_admission_policy`, `quarantine_pod`, `isolate_namespace`, `suspend_service_account`, `suspend_deployment`.

### Simulations, audit, metrics, stream

| Method and path | Purpose |
|---|---|
| GET `/simulations/scenarios`, GET `/simulations/runs` | |
| POST `/simulations/run` | `{"scenario_id": "...", "reset": true}` |
| POST `/simulations/reset` | admin |
| GET `/audit`, GET `/audit/verify` | |
| GET `/metrics`, GET `/metrics/prometheus` | |
| GET `/stream` | Server-sent events: `event`, `detection`, `decision`, `response`, `incident`, `audit`, `settings`, `reset` |

## No secret material

No endpoint returns a credential value. Secret inventory entries carry `value_exposed_via_api: false` and fingerprints only. Audit details pass through a redactor.
