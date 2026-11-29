"""Playbook selection learned from simulated incidents.

An epsilon-greedy contextual bandit. The context is the rule category and the
actions are that rule's candidate playbooks. One decision is made per incident.
The reward comes from scoring the playbook on a cloned cluster (response/scoring).

This is the simplest learning formulation that fits the problem. Be careful what
it proves. The reward is defined in this repository by our own scoring model, so
a learned policy that beats the static prior only shows that it fits that model.
The learner is advisory. It never triggers an action.
"""
from __future__ import annotations

import random
import statistics
from collections import defaultdict
from typing import Callable

from ..detection.rules import RULES
from ..simulator.model import ClusterModel
from . import scoring

LAMBDA_DOWNTIME = 0.8
W_PERSIST = 0.5
CANDIDATES = {r.category: [name for name, _ in r.candidates] for r in RULES}
PRIORS = {r.category: dict(r.candidates) for r in RULES}


def reward(m: dict | None) -> float:
    if m is None:
        return -1.0  # the action could not be applied
    return m["containment_gain"] + W_PERSIST * m["persistence_removal"] - LAMBDA_DOWNTIME * m["downtime_cost"]


def sample_target(c: ClusterModel, category: str, rng: random.Random) -> dict:
    if category == "credential_exposure":
        s = rng.choice(sorted(c.secrets))
        return {"kind": "secret", "namespace": s[0], "name": s[1]}
    pods = [p for p in c.pods.values() if p.owner and p.namespace not in ("kube-system",)]
    p = rng.choice(sorted(pods, key=lambda x: x.name))
    t = {"kind": "pod", "namespace": p.namespace, "pod": p.name}
    if category in ("sa_misuse", "api_abuse"):
        t.update({"sa": p.spec.service_account, "sa_namespace": p.namespace})
    return t


class PlaybookLearner:
    def __init__(self, eps: float = 0.25, seed: int = 0):
        self.eps = eps
        self.rng = random.Random(seed)
        self.q: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
        self.n: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self.episodes = 0
        self.report: dict | None = None

    def choose(self, ctx: str, explore: bool = True) -> str:
        acts = CANDIDATES.get(ctx, [])
        if not acts:
            raise KeyError(ctx)
        if explore and self.rng.random() < self.eps:
            return self.rng.choice(acts)
        if ctx not in self.q:
            return max(acts, key=lambda a: PRIORS[ctx].get(a, 0))
        return max(acts, key=lambda a: (self.q[ctx][a], PRIORS[ctx].get(a, 0)))

    def update(self, ctx: str, a: str, r: float) -> None:
        self.n[ctx][a] += 1
        self.q[ctx][a] += (r - self.q[ctx][a]) / self.n[ctx][a]
        self.episodes += 1

    def suggest(self, ctx: str) -> dict | None:
        if self.episodes == 0 or ctx not in self.q:
            return None
        a = self.choose(ctx, explore=False)
        return {"playbook": a, "mean_reward": round(self.q[ctx][a], 3), "samples": self.n[ctx][a],
                "note": "Advisory. Learned against the simulator's own reward."}

    def train(self, make_cluster: Callable[[], ClusterModel], episodes: int = 600, seed: int = 0, protected: set[str] | None = None,
              eval_per_rule: int = 20) -> dict:
        rng = random.Random(seed)
        self.rng = random.Random(seed)
        c = make_cluster()
        cats = sorted(CANDIDATES)
        for _ in range(episodes):
            ctx = rng.choice(cats)
            a = self.choose(ctx, explore=True)
            m = scoring.simulate(c, a, sample_target(c, ctx, rng), protected)
            self.update(ctx, a, reward(m))
        self.report = self.evaluate(make_cluster, seed + 1000, protected, eval_per_rule)
        self.report["episodes"] = episodes
        return self.report

    def evaluate(self, make_cluster: Callable[[], ClusterModel], seed: int, protected: set[str] | None = None, per_rule: int = 40) -> dict:
        """Compare the learned greedy policy with the static prior on targets the learner never saw."""
        rng = random.Random(seed)
        c = make_cluster()
        rows, learned_all, static_all = [], [], []
        for ctx in sorted(CANDIDATES):
            la, sa_ = [], []
            for _ in range(per_rule):
                t = sample_target(c, ctx, rng)
                la.append(reward(scoring.simulate(c, self.choose(ctx, explore=False), t, protected)))
                sa_.append(reward(scoring.simulate(c, max(CANDIDATES[ctx], key=lambda a: PRIORS[ctx].get(a, 0)), t, protected)))
            learned_all += la
            static_all += sa_
            rows.append({"context": ctx, "learned_choice": self.choose(ctx, explore=False),
                         "static_choice": max(CANDIDATES[ctx], key=lambda a: PRIORS[ctx].get(a, 0)),
                         "learned_reward": round(statistics.fmean(la), 3), "static_reward": round(statistics.fmean(sa_), 3),
                         "q": {a: round(v, 3) for a, v in self.q[ctx].items()}})
        return {"rules": rows, "mean_learned": round(statistics.fmean(learned_all), 3), "mean_static": round(statistics.fmean(static_all), 3),
                "caveat": "Reward is defined by this repository's own scoring model. A win here is not evidence about real clusters."}
