"""Tests for the probabilistic analysis, scored playbooks, learner, spread model and evaluation."""
from pathlib import Path

import pytest
import yaml

from app.analytics import probabilistic, spread
from app.analytics.graph import BlastRadiusAnalyzer, build_graph
from app.detection import adapters
from app.response import scoring
from app.response.decision import MEASURED_WEIGHT, decide
from app.response.learner import CANDIDATES, PlaybookLearner, reward
from app.services.platform import Platform
from app.simulator import evaluation
from app.simulator.demo import build_demo_cluster
from app.simulator.scenarios import SCENARIOS, run_scenario
from tests.conftest import make_settings, pod_name

ROOT = Path(__file__).resolve().parents[2]


def pod_target(c, ns, app):
    return {"kind": "pod", "namespace": ns, "pod": pod_name(c, ns, app)}


# ---------------------------------------------------------------- probabilistic blast radius
def test_reach_probabilities_are_valid_and_decay_with_distance(raw_cluster):
    c = raw_cluster
    g = build_graph(c)
    src = f"pod:staging/{pod_name(c, 'staging', 'test-runner')}"
    reach = probabilistic.reach_probabilities(g, src)
    assert reach and all(0 < p <= 1 for p in reach.values())
    assert reach["secret:data/postgres-admin"] == pytest.approx(0.9)  # cluster wide secret reader
    assert all(p >= probabilistic.MIN_PROB for p in reach.values())
    # a node two hops away is never more likely than the hop before it
    assert reach["svc:data/postgres"] <= reach["secret:data/postgres-admin"]


def test_undeclared_calls_are_less_likely_than_declared(raw_cluster):
    assert probabilistic.EDGE_P["call_undeclared"] < probabilistic.EDGE_P["call_declared"]
    c = raw_cluster
    g = build_graph(c)
    web = f"pod:production/{pod_name(c, 'production', 'web-frontend')}"
    runner = f"pod:staging/{pod_name(c, 'staging', 'test-runner')}"
    declared = probabilistic.reach_probabilities(g, web)["svc:production/order-service"]
    undeclared = probabilistic.reach_probabilities(g, runner)["svc:production/order-service"]
    assert declared > undeclared


def test_expected_loss_in_blast_radius_and_falls_after_quarantine(raw_cluster):
    c = raw_cluster
    t = pod_target(c, "staging", "test-runner")
    before = BlastRadiusAnalyzer().analyze(c, t)["probabilistic"]
    assert before["expected_loss"] > 0 and 0 < before["loss_fraction"] <= 1 and before["top_assets"]
    assert before["max_critical_probability"] >= 0.9 and "assumption" in before
    c.quarantine_pod("staging", t["pod"])
    after = probabilistic.analyze(build_graph(c), f"pod:staging/{t['pod']}")
    assert after["expected_loss"] < before["expected_loss"]


def test_blast_api_exposes_probabilistic_view(client):
    c = client.app_.state.platform.cluster("cluster-01")
    b = client.get("/api/v1/blast-radius", params={"namespace": "staging", "pod": pod_name(c, "staging", "test-runner")}).json()
    assert b["probabilistic"]["expected_loss"] > 0


# ---------------------------------------------------------------- playbook scoring
def test_scoring_never_touches_the_live_cluster(raw_cluster):
    c = raw_cluster
    snap = c.summary()
    t = pod_target(c, "production", "order-service")
    for name in ("quarantine_workload", "replace_workload", "suspend_deployment", "isolate_namespace", "enforce_network_policy"):
        scoring.simulate(c, name, t)
    assert c.summary() == snap and not any(p.quarantined for p in c.pods.values())


def test_replace_removes_foothold_and_quarantine_only_contains_it(raw_cluster):
    c = raw_cluster
    t = pod_target(c, "production", "payment-api")
    rep = scoring.simulate(c, "replace_workload", t)
    qua = scoring.simulate(c, "quarantine_workload", t)
    assert rep["persistence_removal"] == 1.0 and qua["persistence_removal"] == 0.5
    assert rep["containment_gain"] == 1.0 and qua["containment_gain"] > 0.9
    assert rep["effectiveness"] > qua["effectiveness"]


def test_downtime_cost_counts_broken_dependencies(raw_cluster):
    c = raw_cluster
    s = scoring.simulate(c, "suspend_deployment", {"kind": "deployment", "namespace": "production", "name": "order-service"})
    assert s["downtime_cost"] > 0 and any("order-service" in d for d in s["broken_dependencies"])
    safe = scoring.simulate(c, "quarantine_workload", pod_target(c, "production", "order-service"))
    assert safe["downtime_cost"] < s["downtime_cost"] and not safe["broken_dependencies"]


def test_already_quarantined_pod_still_scores_against_an_uncontained_baseline(raw_cluster):
    c = raw_cluster
    t = pod_target(c, "production", "payment-api")
    c.quarantine_pod(t["namespace"], t["pod"])
    s = scoring.simulate(c, "replace_workload", t)
    assert s["loss_before"] > 0 and s["containment_gain"] == 1.0


def test_identity_actions_are_measured_on_the_identity(raw_cluster):
    c = raw_cluster
    t = {**pod_target(c, "staging", "test-runner"), "sa": "test-sa", "sa_namespace": "staging"}
    s = scoring.simulate(c, "suspend_service_account", t)
    assert s["containment_gain"] > 0.9 and s["downtime_cost"] == 0


def test_rotation_cuts_what_the_credential_unlocks(raw_cluster):
    s = scoring.simulate(raw_cluster, "rotate_credentials", {"kind": "secret", "namespace": "production", "name": "payment-db-creds"})
    assert s["loss_after"] < s["loss_before"] and s["persistence_removal"] == 1.0


def test_unknown_target_is_none(raw_cluster):
    assert scoring.simulate(raw_cluster, "quarantine_workload", {"kind": "pod", "namespace": "production", "pod": "ghost"}) is None


def _det():
    return [{"severity": "high", "confidence": 0.9, "rule_name": "r", "category": "x"}]


def test_decision_blends_measured_values_with_priors():
    blast = {"risk": {"score": 70, "band": "high", "components": [{"name": "criticality", "value": 0.5}]}}
    cands = {"quarantine_workload": 0.7, "replace_workload": 0.9}
    feas = {k: None for k in cands}
    measured = {"quarantine_workload": {"effectiveness": 0.3, "downtime_cost": 0.5}, "replace_workload": {"effectiveness": 0.9, "downtime_cost": 0.0}}
    d = decide(_det(), blast, cands, {"quarantine_workload": 0.1, "replace_workload": 0.3}, feas, [], {}, measured)
    q = next(a for a in d["alternatives"] if a["playbook"] == "quarantine_workload")
    assert q["effectiveness"] == pytest.approx((1 - MEASURED_WEIGHT) * 0.7 + MEASURED_WEIGHT * 0.3, abs=1e-3)
    assert q["prior_effectiveness"] == 0.7 and q["measured"]["effectiveness"] == 0.3
    assert any("simulated on a cloned cluster" in e for e in d["explanation"])
    plain = decide(_det(), blast, cands, {}, feas, [], {})
    assert all(a["measured"] is None for a in plain["alternatives"])


def test_incident_decision_records_measured_scores(platform):
    res = run_scenario(platform, "compromised-workload", reset=False)
    d = platform.incidents[res["incident_ids"][0]]["decision"]
    assert any(a["measured"] for a in d["alternatives"])
    assert d["playbooks"] == ["replace_workload"]


@pytest.mark.parametrize("sid", list(SCENARIOS))
def test_scenarios_also_pass_with_scoring_disabled(sid):
    p = Platform(make_settings(simulate_playbooks=False))
    res = run_scenario(p, sid)
    assert res["passed"], [c for c in res["checks"] if not c["ok"]]
    assert all(not a["measured"] for i in p.incidents.values() for a in i["decision"]["alternatives"])


def test_score_endpoint_does_not_execute(client):
    c = client.app_.state.platform.cluster("cluster-01")
    t = pod_target(c, "production", "order-service")
    r = client.post("/api/v1/playbooks/score", json={"target": t, "playbooks": ["quarantine_workload", "replace_workload"]}).json()
    assert [x["playbook"] for x in r] == ["quarantine_workload", "replace_workload"] and all("effectiveness" in x for x in r)
    assert not any(p.quarantined for p in c.pods.values())
    assert client.post("/api/v1/playbooks/score", json={"target": t, "playbooks": ["nope"]}).status_code == 404


# ---------------------------------------------------------------- learner
def test_reward_prefers_gain_and_penalises_downtime():
    good = {"containment_gain": 1.0, "persistence_removal": 1.0, "downtime_cost": 0.0}
    costly = {"containment_gain": 1.0, "persistence_removal": 1.0, "downtime_cost": 0.5}
    assert reward(good) > reward(costly) > reward(None) == -1.0


def test_learner_is_deterministic_and_never_picks_outside_candidates():
    make = lambda: build_demo_cluster("l")  # noqa: E731
    a = PlaybookLearner().train(make, 120, 3, eval_per_rule=4)
    b = PlaybookLearner().train(make, 120, 3, eval_per_rule=4)
    assert a == b
    lr = PlaybookLearner()
    lr.train(make, 120, 3, eval_per_rule=3)
    for ctx, acts in CANDIDATES.items():
        assert lr.choose(ctx, explore=False) in acts
    assert set(a) >= {"rules", "mean_learned", "mean_static", "caveat"} and a["episodes"] == 120


def test_untrained_learner_gives_no_advice_and_trained_advice_is_advisory(platform):
    assert platform.learner.suggest("shell") is None
    before = run_scenario(platform, "cryptomining")
    base_playbooks = [platform.executor.get(r)["playbook"] for r in platform.incidents[before["incident_ids"][0]]["response_ids"]]
    platform.learner.train(lambda: build_demo_cluster("l"), 150, 1, eval_per_rule=3)
    after = run_scenario(platform, "cryptomining")
    inc = platform.incidents[after["incident_ids"][0]]
    assert inc["decision"].get("learner_advice", {}).get("note", "").startswith("Advisory")
    assert [platform.executor.get(r)["playbook"] for r in inc["response_ids"]] == base_playbooks
    assert after["passed"]


def test_learner_api(client):
    assert client.get("/api/v1/learner").json()["episodes"] == 0
    rep = client.post("/api/v1/learner/train", json={"episodes": 60, "seed": 2, "eval_per_rule": 3}).json()
    assert rep["episodes"] == 60 and rep["rules"]
    assert client.get("/api/v1/learner").json()["episodes"] == 60
    assert client.post("/api/v1/learner/train", json={"episodes": 1}).status_code == 422


# ---------------------------------------------------------------- spread model
def test_spread_is_reproducible_and_a_faster_response_saves_more(raw_cluster):
    c = raw_cluster
    t = pod_target(c, "staging", "test-runner")
    a = spread.simulate(c, t, trials=200, seed=5)
    b = spread.simulate(c, t, trials=200, seed=5)
    assert a == b
    losses = [s["mean_loss"] for s in a["with_response"]] + [a["no_defence"]["mean_loss"]]
    assert losses == sorted(losses) and losses[0] < losses[-1]
    avoided = [s["loss_avoided_fraction"] for s in a["with_response"]]
    assert avoided == sorted(avoided, reverse=True) and avoided[0] > 0.5
    probs = [pt["probability_critical_asset"] for pt in a["critical_curve"]]
    assert probs == sorted(probs) and probs[-1] >= probs[0]
    assert a["assumptions"]["note"]


def test_spread_different_seed_changes_samples_but_not_the_story(raw_cluster):
    c = raw_cluster
    t = pod_target(c, "staging", "test-runner")
    a = spread.simulate(c, t, trials=300, seed=1)["no_defence"]["mean_loss"]
    b = spread.simulate(c, t, trials=300, seed=2)["no_defence"]["mean_loss"]
    assert a != b and abs(a - b) / max(a, b) < 0.15


def test_spread_unknown_source_and_api(client, raw_cluster):
    assert spread.simulate(raw_cluster, {"kind": "pod", "namespace": "x", "pod": "ghost"})["source"] is None
    c = client.app_.state.platform.cluster("cluster-01")
    r = client.post("/api/v1/spread/simulate", json={"target": pod_target(c, "staging", "test-runner"), "trials": 100, "response_times": [10]}).json()
    assert len(r["with_response"]) == 1 and r["no_defence"]["probability_critical_asset"] > 0
    assert client.post("/api/v1/spread/simulate", json={"target": {}, "trials": 5}).status_code == 422


# ---------------------------------------------------------------- evaluation
def test_scenario_detection_trials_are_stable():
    rows = evaluation.run_detection_trials(trials=15, seed=4)
    assert len(rows) == len(SCENARIOS) and all(r["rate"] == 1.0 for r in rows)
    strip = lambda rs: [{k: v for k, v in r.items() if not k.startswith("latency")} for r in rs]  # noqa: E731
    assert strip(evaluation.run_detection_trials(trials=5, seed=4)) == strip(evaluation.run_detection_trials(trials=5, seed=4))


def test_evasive_variants_are_pinned_as_known_gaps():
    """If a rule starts catching one of these, update the docs and this test on purpose."""
    res = {r["name"]: r for r in evaluation.run_evasion()}
    assert len(res) == 4 and all(r["evaded_intended_rule"] for r in res.values())
    assert res["renamed_miner_on_443"]["rules_that_fired"] == ["SHF-005"]
    for name in ("python_exfil_over_allowed_path", "token_via_proc_environ", "pivot_over_declared_dependency"):
        assert not res[name]["detected_by_any_rule"], name
    assert all(r["why_it_evades"] for r in res.values())


def test_benign_traffic_and_hard_negatives_are_reported_honestly():
    b = evaluation.run_benign(2000, seed=9)
    assert b["events"] > 1500 and b["false_positives"] == 0
    assert evaluation.run_benign(2000, seed=9) == b
    h = evaluation.run_hard_negatives()
    assert h["flagged"] == h["events"] == 4  # legitimate actions that the rules do flag


def test_evaluation_api_and_audit(client):
    assert client.get("/api/v1/simulations/evaluation").json() is None
    r = client.post("/api/v1/simulations/evaluation", json={"trials": 5, "benign": 200}).json()
    assert set(r) >= {"detection", "evasion", "benign", "hard_negatives", "caveats"} and len(r["caveats"]) >= 3
    assert client.get("/api/v1/simulations/evaluation").json()["seed"] == 11
    assert any(a["action"] == "evaluation.run" for a in client.get("/api/v1/audit").json()["records"])


# ---------------------------------------------------------------- Falco rules file
def test_falco_rules_match_the_parser():
    rules = yaml.safe_load((ROOT / "policies" / "falco" / "shf-rules.yaml").read_text(encoding="utf-8"))
    assert len(rules) == 5 and all(r["rule"] and r["condition"] and r["priority"] and r["output"] for r in rules)
    expected = {"Terminal shell in container": "shell_spawned", "Launch Privileged Container": "privileged_container",
                "Read sensitive file in container": "sensitive_file_access", "Crypto miner pool connection": "cryptomining_indicator",
                "Unexpected outbound connection from container": "network_connection"}
    for r in rules:
        ev = adapters.from_falco({"rule": r["rule"], "priority": r["priority"].title(), "output": "x", "output_fields": {"k8s.ns.name": "n", "k8s.pod.name": "p"}}, "c")
        assert ev.event_type == expected[r["rule"]], r["rule"]
