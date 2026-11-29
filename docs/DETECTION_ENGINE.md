# Detection Engine

## What it is

A deterministic rule engine with simple behavioral baselines. It is not a trained model. Confidence values are hand-set heuristics. They rank evidence. They are not probabilities.

## Pipeline

1. The event is validated against the normalized schema.
2. The platform enriches network events (is this a declared dependency?).
3. Baseline events (`event_type=baseline_observation`) update the baseline and stop.
4. Each enabled rule whose `event_types` match is evaluated.
5. A hit gets a fingerprint (rule, cluster, namespace, pod, key). A fingerprint marked false positive is suppressed.
6. A hit inside the dedupe window of an earlier detection increments `occurrences` on that detection. Confidence takes the maximum. Severity is reclassified.
7. Otherwise a new detection is created. It stores the reasons, MITRE technique, recommended action and the target.

## Rules

| ID | Name | Signals | Base severity |
|---|---|---|---|
| SHF-001 | Privileged container | `privileged=true` outside allowed namespaces | high |
| SHF-002 | Suspicious process | recon or tunnelling tools, download piped to a shell | high |
| SHF-003 | Unexpected shell | shell start with no shell in the baseline | medium |
| SHF-004 | Sensitive file access | shadow, token, docker socket, host paths | high |
| SHF-005 | Unexpected external connection | external address not in the baseline | medium |
| SHF-006 | Suspicious service account usage | token used from outside or another namespace | high |
| SHF-007 | Kubernetes API abuse | secrets read, binding writes, exec, delete by a workload identity | high |
| SHF-008 | Unexpected workload change | unapproved actor or unapproved image digest | high |
| SHF-009 | Lateral movement | several undeclared internal destinations in a window | high |
| SHF-010 | Crypto-mining | miner binaries, pool ports, sustained CPU | high |
| SHF-011 | Privilege change | dangerous capability, setuid root | high |
| SHF-012 | Container restarts | restarts above a threshold in a window | medium |
| SHF-013 | Credential exposure | a secret seen outside its boundary | high |

All rules appear in `GET /detection-rules` with their thresholds and candidate responses. Admins can enable or disable them and change thresholds at runtime.

## Explainability

Every detection has a `reasons` list. Examples: "no shell activity in the learned baseline", "3 distinct undeclared internal destinations within 300s (scanning pattern)". The decision engine adds the reasons of all correlated detections to the incident.

## Severity classification

```
base severity from the rule (or an admin override)
confidence < 0.4                    -> one level lower
confidence >= 0.9 and repeats >= 3  -> one level higher
```

## Baselines

A baseline holds sets of processes, destinations, files and API calls per (cluster, namespace, workload). The demo cluster learns processes and declared destinations from its topology at start. A deviation only means "not seen during learning". The baseline is empty after a restart.

## External sensors

`detection/adapters.py` maps Falco, Tetragon and Kubernetes audit JSON to normalized events. Status: tested on fixture payloads in `simulator/fixtures` and inline tests. Not tested against live sensors. Mapping is by rule name and field name. Different Falco rule sets may need extra mappings.

## False positives

`POST /detections/{id}/false-positive` marks the detection and stores its fingerprint. Identical hits are counted as suppressed and do not create detections or incidents. Clearing is available in the engine API (`clear_false_positive`). There is no HTTP endpoint for it yet.

## Evaluation

`simulator/evaluation.py` measures the rules in three ways. Scenario trials mix each scenario's events into random benign noise and count how often the expected rules fire. Four evasive variants try to slip past specific rules. A benign generator produces ordinary activity (own processes, declared calls, baseline API calls, rare restarts) with simulated timestamps. Four legitimate but unusual actions are checked as well.

| Result | Value |
|---|---|
| Scenario detection | 100 percent in every trial |
| Evasive variants | All four evade their intended rule. One is caught by a different rule. Three are not detected at all |
| Benign false positives | 0 in 48682 events |
| Legitimate but unusual actions flagged | 4 of 4 |

The rules and the scenarios were written together and so were the variants. Treat these as regression checks and a list of known gaps. See [EXPERIMENTS.md](EXPERIMENTS.md). The Falco rules file in `policies/falco/` produces events the parser accepts (checked in tests). It was not run on Falco.

## Known gaps

- No evaluation on real traffic.
- No time-of-day or statistical baselines.
- Dedupe and correlation windows are fixed per process, not per rule.
