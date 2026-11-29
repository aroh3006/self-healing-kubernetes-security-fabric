"""Reproducible experiments. Run from the repository root:

    .venv\\Scripts\\python.exe scripts\\experiments.py

Writes data/experiments_results.json and prints a summary. Every number comes
from this run. Read the caveats in the output and in docs/EXPERIMENTS.md first.
"""
from __future__ import annotations

import json
import logging
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
logging.disable(logging.CRITICAL)

from app.analytics import spread  # noqa: E402
from app.analytics.graph import BlastRadiusAnalyzer  # noqa: E402
from app.response import scoring  # noqa: E402
from app.response.learner import PlaybookLearner  # noqa: E402
from app.simulator import evaluation  # noqa: E402
from app.simulator.demo import build_demo_cluster  # noqa: E402

SEED = 11


def pod(c, ns, app):
    return {"kind": "pod", "namespace": ns, "pod": sorted(p.name for p in c.pods_of_app(ns, app))[0]}


def main():
    out: dict = {"seed": SEED, "caveats": evaluation.CAVEATS}
    t0 = time.time()

    out["detection_evaluation"] = evaluation.evaluate(trials=100, benign=50000, seed=SEED)

    c = build_demo_cluster("exp")
    entries = {"staging/test-runner": pod(c, "staging", "test-runner"), "production/web-frontend": pod(c, "production", "web-frontend"),
               "production/payment-api": pod(c, "production", "payment-api")}
    out["spread"] = {}
    for name, t in entries.items():
        out["spread"][name] = spread.simulate(c, t, trials=1000, seed=SEED, response_times=[5, 15, 30, 60, 120, 300])

    out["blast_radius"] = {}
    for name, t in entries.items():
        b = BlastRadiusAnalyzer().analyze(c, t)
        out["blast_radius"][name] = {"additive_risk_score": b["risk"]["score"], "expected_loss": b["probabilistic"]["expected_loss"],
                                     "loss_fraction": b["probabilistic"]["loss_fraction"],
                                     "max_critical_probability": b["probabilistic"]["max_critical_probability"]}

    out["playbook_scoring"] = {}
    for name, t in entries.items():
        out["playbook_scoring"][name] = [scoring.simulate(c, pb, t) for pb in
                                         ("quarantine_workload", "replace_workload", "enforce_network_policy", "isolate_namespace", "suspend_deployment")]

    learner = PlaybookLearner()
    out["learner"] = learner.train(lambda: build_demo_cluster("exp"), episodes=1500, seed=SEED, eval_per_rule=40)
    out["runtime_seconds"] = round(time.time() - t0, 1)

    path = ROOT / "data" / "experiments_results.json"
    path.write_text(json.dumps(out, indent=2), encoding="utf-8")

    d = out["detection_evaluation"]
    print("scenario detection (100 trials each):", {r["scenario"]: r["rate"] for r in d["detection"]})
    print("evasion:", {r["name"]: ("evaded" if not r["detected_by_any_rule"] else "caught by " + ",".join(r["rules_that_fired"])) for r in d["evasion"]})
    print("benign:", d["benign"])
    print("hard negatives:", d["hard_negatives"])
    for name, s in out["spread"].items():
        print(name, "no defence loss", s["no_defence"]["mean_loss"], "| avoided by response time:",
              {str(w["limit_seconds"]): w["loss_avoided_fraction"] for w in s["with_response"]})
    print("learner learned/static:", out["learner"]["mean_learned"], out["learner"]["mean_static"])
    print("wrote", path, "in", out["runtime_seconds"], "s")


if __name__ == "__main__":
    main()
