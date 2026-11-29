# System Design

## Goals and non-goals

Goals: explainable autonomous response, safe by default, reversible actions, a full audit trail, honest status reporting.
Non-goals: replacing a sensor, acting as a general SIEM, offensive testing.

## Key decisions

| Decision | Reason | Cost |
|---|---|---|
| One `ClusterModel` for simulation and real mode | Same logic everywhere. Easy to test | Real mode only sees what the model captures |
| Rules plus baselines instead of an ML model | Every detection is explainable. No training data exists | Lower coverage. Heuristic confidence |
| Decision score balances threat against disruption | Prefer the least disruptive effective action | Priors for effectiveness are guesses |
| Idempotency key per (cluster, incident, playbook, target) | Replayed events must not repeat remediation | Manual re-run needs a new incident id |
| Keep the pre-containment blast radius on the incident | After quarantine the live graph shrinks and hides the original exposure | Two numbers to show |
| Recovery uses only stored trusted specs | A compromised workload must not define its own replacement | Needs a registered spec per deployment |
| Digital twin gates policy changes | Catch broken dependencies before applying | Only declared dependencies are checked |
| Audit hash chain | Detect edits and deletions cheaply | Not true immutability |
| JSON document table | Fast to build and PostgreSQL compatible | Weak querying |

## Incident lifecycle

```mermaid
stateDiagram-v2
  [*] --> open: first detection
  open --> observing: level observe
  open --> alerted: level alert or autonomy blocked
  open --> contained: containment succeeded
  open --> resolved: recovery or rotation succeeded
  open --> response_failed: action failed
  contained --> resolved: recovery succeeded
  alerted --> contained: operator action
```

Detections on the same workload within the correlation window join one incident. A new detection re-runs analysis and decision. Playbook idempotency stops duplicate actions.

## Decision logic

```
threat = 0.35*severity + 0.25*confidence + 0.25*blast_radius + 0.15*criticality
level  = observe (<0.35) | alert (<0.55) | contain (<0.75) | recover (>=0.75)
```

Rules that cap the level at alert: confidence below 0.5, kill switch engaged, autonomy disabled, gate refusal. For contain and recover the engine ranks candidate playbooks by `effectiveness - w * disruption` where `w = 0.6 - 0.3 * threat`. A higher threat tolerates more disruption. The chosen action must reach the required effectiveness (0.55 for contain and 0.85 for recover). Every rejected alternative is stored with its reason.

## Reliability

- Idempotent playbooks and recovery (replay returns the existing record).
- Retry on transient errors (three attempts) with a time budget.
- Verification after every playbook. Failure triggers rollback when the playbook is reversible.
- Recovery checkpoints and a rollback step that returns to the contained state.
- Structured audit record at the start and end of each operation.

## Failure behavior

| Failure | Result |
|---|---|
| Precondition fails | Response record `failed`. No change |
| Transient error | Retried up to three times |
| Verification fails | Rollback, state `rolled_back` |
| Recovery step fails | Replacement removed, original stays quarantined, state `rolled_back` |
| Gate refuses | State `blocked` with the reason |
| Kill switch engaged | Detection continues. Decision level capped at alert |
