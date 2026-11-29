# Limitations

These are known and intentional. Read them before judging any result.

## Scope of what is real

1. **Simulation by default.** All containment, recovery and policy actions change an in-memory model. They do not prove behavior on a real cluster.
2. **No live sensors.** Detection quality on real Falco, Tetragon or audit streams is unknown. The parsers were tested on fixtures that follow the documented JSON shapes.
3. **No eBPF.** The project ships no sensor.
4. **Credential rotation is synthetic.** A random value is generated, hashed and dropped. Only the fingerprint and version are kept. No real credential changes. External Secrets Operator and Vault are planned.
5. **Real cluster adapter untested.** It was only exercised with fake API objects. Real mode cannot rebuild a pod or change a secret yet.
6. **Multi-cluster is architectural.** State is isolated per cluster id. Two simulated clusters exist. Nothing real was tested.

## Detection

- Confidence values are hand-set heuristics. They are not probabilities and were not calibrated on data.
- Baselines are frequency sets built from the topology and from events marked as baseline. They are not a trained model.
- The rules cover common signals only. An attacker who avoids them is not detected.
- No evaluation of false positive rates on real traffic exists.

## Analysis and decisions

- Attack edge costs and risk weights are modelling assumptions documented in [BLAST_RADIUS_ANALYSIS.md](BLAST_RADIUS_ANALYSIS.md).
- Playbook effectiveness values are priors. They were not measured.
- The demo cluster is deliberately flat (most services accept traffic from anywhere). Blast radius numbers are high for that reason.
- Graph construction grows with pods times services. A 610 pod synthetic cluster took 7.6 s to build. See [BENCHMARKS.md](BENCHMARKS.md).

## Research features

- The probabilistic edge values, hop times and scoring weights are assumptions. Nothing was measured on a cluster.
- Simulation scoring treats replacing a pod as free because simulated pods start instantly. That favors replace.
- The playbook learner is trained on a reward defined by this repository. It beat the static prior by a small margin (1.412 against 1.391) and differs in two contexts. It is advisory and proves nothing about real clusters.
- The evasive variants were written by the author of the rules. Four known gaps are documented. Real attackers will find others.
- The benign generator is ours. Its zero false positives only cover that traffic. Four legitimate but unusual actions were all flagged.
- Real quarantine needs a deny NetworkPolicy in the namespace. The label alone isolates nothing. The adapter refuses without the policy. This was not tested on a cluster.

## Recovery

- Simulated pods start instantly. Real image pulls and readiness delays are not modelled.
- Recovery rebuilds replicas of one deployment. It does not repair stateful data.
- Health checks are structural (phase, readiness, digest, spec hash). There are no application level probes.

## Digital twin

- It models the project's own cluster model. It does not predict CNI behavior, DNS, service mesh or application logic.
- A dependency is "broken" only if it is declared. Undeclared legitimate traffic is invisible to the twin.

## Persistence

- Events, detections, incidents, responses, recoveries and audit records are written to the database.
- Engine state (baselines, dedupe windows, cluster model) is rebuilt at start. A restart resets the simulated cluster.
- The audit hash chain detects edits. A database owner can still rewrite the whole chain.

## Platform

- Rate limiting is per process and in memory.
- API key authentication is basic. There is no user management, key rotation or TLS in the app. Terminate TLS in front of it.
- The recharts 2.x library is flagged as deprecated upstream. The production bundle is about 985 kB (298 kB gzipped) and is not code split.
- Playwright tests were not run.
