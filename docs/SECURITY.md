# Security

## Reporting

Report vulnerabilities privately to the maintainers. Do not open a public issue with exploit details. Replace this paragraph with a real contact before publishing.

## Safety rules the code enforces

| Rule | Where |
|---|---|
| Default to simulation | `core/config.py` |
| No external targets. Scenarios only change the in-memory model | `simulator/scenarios.py`, refused in real mode in `api/v1/ops_routes.py` |
| Real remediation needs four opt-ins plus an allowlist | `Settings.real_remediation_allowed`, `response/safety.py` |
| Kill switch | `response/safety.py`, `POST /settings/kill-switch` |
| Protected namespaces | `Settings.protected_namespaces`, gate |
| No secret values anywhere | Metadata-only discovery, synthetic credentials hashed and dropped, redaction in logs and audit |
| Policies never applied to real clusters | `RecommendationEngine.apply` raises `SafetyViolation` |
| Recovery only from trusted specs | `recovery/engine.py` |
| No cluster-wide destructive action | None exists. Real adapter allows quarantine, pod delete, scale |
| Audit of every state change | `core/audit.py` |
| Real quarantine needs a deny policy in the namespace | `RealCluster.quarantine_pod`, manifest in `policies/network/quarantine-deny.yaml` |

## Secrets handling

- The real adapter requests `PartialObjectMetadata` for secrets and keeps only names and namespaces.
- The simulated provider creates a random value, stores its first 16 hex characters of SHA-256 and discards the value.
- Logging passes through `core/logging.redact`. Keys such as `password`, `token`, `secret`, `api_key` and values that look like JWTs, AWS keys or private key headers are replaced.
- `GET /secrets` returns versions, fingerprints and dependents only.

## Authentication

API keys with three roles. Compared in constant time. Off by default for local work. Turn on `SHF_AUTH_ENABLED` and set `SHF_API_KEYS` for anything shared. Put TLS in front of the API. Keys in `?api_key=` (SSE only) can appear in access logs of a proxy. Prefer a proxy that injects the header.

## Dependencies

Versions are pinned. No dependency audit tool was run. The frontend uses recharts 2.x which is flagged deprecated upstream.

## Hardening checklist before real use

1. Review and approve trusted specs. Pin digests. Install `policies/network/quarantine-deny.yaml` in every namespace where quarantine may run.
2. Create the read-only discovery role. Create the remediation role only in sandbox namespaces.
3. Enable auth with strong keys.
4. Run behind TLS.
5. Start with `SHF_AUTONOMOUS_RESPONSE=false` and watch the alerts.
6. Test on a throwaway cluster first.
