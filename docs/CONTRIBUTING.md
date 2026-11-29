# Contributing

## Setup

```powershell
.\scripts\setup.ps1
.\scripts\test-all.ps1
```

## Layout

See [ARCHITECTURE.md](ARCHITECTURE.md). Backend code is in `backend/app`. Tests are in `backend/tests`. The dashboard is in `frontend/src`.

## Rules

1. Write tests with the change. Do not skip failing tests.
2. Keep honest status labels. If an integration was not tested live then say so in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).
3. Never log or return secret values. Add a test if you touch secret handling.
4. Every state-changing action goes through `RemediationGate` and writes an audit record.
5. Do not add a hardcoded metric to the dashboard. Every number must come from the API.
6. New detection rules need a reason list, a MITRE reference, candidate playbooks and a test that the rule fires.
7. New playbooks need preconditions, verification and rollback (or a clear note that rollback is impossible).

## Adding a detection rule

1. Add a function with the `@rule(...)` decorator in `detection/rules.py`.
2. Add a case to `test_every_rule_can_fire`.
3. Add it to the table in [DETECTION_ENGINE.md](DETECTION_ENGINE.md).

## Adding a scenario

Add a `Scenario` entry in `simulator/scenarios.py` with setup, events, expectations and final-state checks. `test_scenarios.py` picks it up automatically.

## Style

Short plain sentences in docs and comments. Pin dependency versions. Keep the frontend free of unused state.

## Commits

Keep messages short and plain.
