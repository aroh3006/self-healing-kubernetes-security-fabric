# Experiments

Reproduce everything here with:

```powershell
.\.venv\Scripts\python.exe scripts\experiments.py
```

It takes about 20 seconds and writes `data/experiments_results.json`. Seeds are fixed (11). The numbers below come from one run. Read the caveats first.

## Caveats

1. The rules and the scenarios were written together. A 100 percent detection rate on the scenarios is not independent evidence.
2. The evasive variants were written by the author of the rules. They show known gaps. They do not measure real attacker skill.
3. The benign traffic generator is ours. Zero false positives means the rules stayed quiet on the traffic we thought to generate.
4. Edge probabilities, hop times and scoring weights are modelling assumptions. They were not measured on a cluster.
5. Everything runs on the in-memory model. Simulated pods start instantly. Recovery therefore looks free.

## 1. Detection evaluation

| Check | Result |
|---|---|
| Scenario detection, 100 trials each with 5 to 25 benign events mixed in | 10 of 10 scenarios detected in 100 of 100 trials |
| Benign traffic | 0 false positives in 48682 events (simulated two seconds apart) |
| Legitimate but unusual actions (admin shell, approved packet capture, first call to a new SaaS vendor, new exporter reading secrets) | 4 of 4 flagged. These are real false positives |

### Evasive variants

| Variant | Intended rule | Result |
|---|---|---|
| Renamed miner reaching a pool on port 443 | SHF-010 | Evaded the mining rule. Caught by SHF-005 (new external address) |
| Python process exfiltrating over a declared dependency | SHF-002, SHF-003 | Not detected |
| Token read from `/proc/self/environ` | SHF-004 | Not detected |
| Pivot over a declared dependency (payment-api to postgres) | SHF-009 | Not detected |

The tests pin these outcomes. If a rule starts catching one, the test fails and the docs need an update.

### A flaw found in my own generator

The first 50000 event run reported 10 false positives from the restart rule. The cause was the generator. Every event had the same timestamp. The rule's ten minute window filled up. Real traffic is spread over time. The generator now stamps events two seconds apart. The false positive count is zero after that fix. The earlier number was a measurement error and not a rule behavior.

## 2. Attacker spread (Monte Carlo)

1000 random attacker runs per entry point. Mean loss is the sum of criticality of lost assets. It is 9.6 with no response for `staging/test-runner`. The table shows the share of that loss avoided when the response finishes after N seconds.

| Response completes at | test-runner | web-frontend | payment-api |
|---|---|---|---|
| 5 s | 95% | 96% | 84% |
| 15 s | 74% | 78% | 61% |
| 30 s | 46% | 49% | 38% |
| 60 s | 19% | 17% | 15% |
| 120 s | 4% | 3% | 3% |
| 300 s | 0% | 0% | 0% |

Without a response the attacker reaches a critical asset in about 99 to 100 percent of runs. The median time to the first critical asset is 8.8 s for test-runner and 1.8 s for payment-api. These times follow from the assumed hop times. The shape of the curve is the point. Speed matters most in the first seconds. The absolute seconds are not a measurement.

## 3. Probabilistic blast radius

| Entry point | Additive risk score | Expected loss | Share of maximum | Best chance at a critical asset |
|---|---|---|---|---|
| staging/test-runner | 65.5 | 6.16 | 48% | 90% |
| production/web-frontend | 72.6 | 5.77 | 46% | 90% |
| production/payment-api | 84.6 | 5.74 | 47% | 100% |

The two views disagree on ranking. The additive score weighs the source's own criticality and exposure. Expected loss only counts what the attacker can take. Both are modelling choices. Neither is validated.

## 4. Simulation scored playbooks

Each candidate is applied to a cloned cluster. Examples from the demo cluster:

| Entry | Playbook | Containment gain | Foothold removal | Downtime cost |
|---|---|---|---|---|
| test-runner | quarantine_workload | 1.0 | 0.5 | 0.04 |
| test-runner | replace_workload | 1.0 | 1.0 | 0.0 |
| test-runner | enforce_network_policy | 0.07 | 0.0 | 0.0 |
| web-frontend | isolate_namespace | 0.04 | 0.5 | 0.36 |
| web-frontend | suspend_deployment | 1.0 | 1.0 | 0.32 |

Replace shows zero downtime because simulated pods start instantly. A real rebuild takes time and the model does not price it. This makes replace look better than it would be. The decision engine blends the simulated values with the hand-set priors at weight 0.5 to limit that effect.

## 5. Playbook learner

An epsilon-greedy bandit with the rule category as context. Trained for 1500 episodes. On 40 unseen targets per rule the mean reward is 1.412 for the learned policy and 1.391 for the static prior. The learned choice differs from the static one in two contexts (`sa_misuse` and `api_abuse`: quarantine instead of suspending the service account).

This is a small difference and it is circular. The reward comes from this repository's own scoring model. The reward does not price recovery time. Replace wins almost everywhere. The learner is advisory. It never triggers an action.
