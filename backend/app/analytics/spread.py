"""Monte Carlo model of attacker spread against a defence timeline.

The attacker holds an entry node at t=0. Every attack edge out of a compromised
node succeeds with the edge probability. A successful hop takes an exponentially
distributed time. A defence that completes at time T stops every hop that would
land after T. Repeating this many times gives the distribution of what is lost
for different response speeds.

Assumptions (not measurements): edge probabilities from analytics.probabilistic
and the mean hop times below. Results describe the in-memory model only.
"""
from __future__ import annotations

import heapq
import math
import random
import statistics

import networkx as nx

from ..simulator.model import ClusterModel
from .graph import BlastRadiusAnalyzer, CRITICAL_THRESHOLD, attack_subgraph, build_graph
from .probabilistic import LOSS_TYPES, edge_probability

# Mean seconds an attacker needs per hop. Assumptions.
HOP_SECONDS = {
    "uses": 5.0, "exposes": 2.0, "has_permission": 20.0, "grants_access_to": 15.0,
    "communicates_with": 30.0, "runs_on": 90.0, "hosts": 10.0,
}
DEFAULT_HOP = 30.0


def _hop(rel: str) -> float:
    return HOP_SECONDS.get(rel, DEFAULT_HOP)


def _trial(h: nx.DiGraph, src: str, rng: random.Random, horizon: float) -> dict[str, float]:
    """Return node -> compromise time for one random run with no defence."""
    seen: dict[str, float] = {src: 0.0}
    pq = [(0.0, src)]
    done: set[str] = set()
    while pq:
        t, u = heapq.heappop(pq)
        if u in done:
            continue
        done.add(u)
        for v, d in h[u].items():
            if v in done or rng.random() > edge_probability(d):
                continue
            tv = t + rng.expovariate(1.0 / _hop(d["rel"]))
            if tv <= horizon and tv < seen.get(v, math.inf):
                seen[v] = tv
                heapq.heappush(pq, (tv, v))
    return seen


def simulate(c: ClusterModel, target: dict, *, trials: int = 400, seed: int = 7, horizon: float = 900.0,
             response_times: list[float] | None = None, curve_points: int = 12) -> dict:
    """Compare outcomes for several response completion times (seconds after the first compromise)."""
    response_times = response_times if response_times is not None else [5.0, 30.0, 120.0]
    g = build_graph(c)
    src = BlastRadiusAnalyzer().source_node(g, target)
    if src is None:
        return {"source": None, "error": "source not found in graph"}
    h = attack_subgraph(g)
    rng = random.Random(seed)
    runs = [_trial(h, src, rng, horizon) for _ in range(trials)]
    crit = {n for n, d in g.nodes(data=True) if d["type"] in LOSS_TYPES and d.get("criticality", 0) >= CRITICAL_THRESHOLD and n != src}
    lossy = {n: d.get("criticality", 0) for n, d in g.nodes(data=True) if d["type"] in LOSS_TYPES and n != src}
    total_loss = sum(lossy.values()) or 1.0

    def stats(limit: float) -> dict:
        losses, counts, first_crit = [], [], []
        hits = {n: 0 for n in crit}
        for r in runs:
            got = {n: t for n, t in r.items() if t <= limit and n != src}
            counts.append(len([n for n in got if n in lossy]))
            losses.append(sum(lossy[n] for n in got if n in lossy))
            ct = [t for n, t in got.items() if n in crit]
            if ct:
                first_crit.append(min(ct))
            for n in got:
                if n in hits:
                    hits[n] += 1
        reached = len(first_crit) / trials
        return {
            "limit_seconds": None if limit >= horizon else limit,
            "mean_assets_lost": round(statistics.fmean(counts), 2),
            "mean_loss": round(statistics.fmean(losses), 3),
            "loss_fraction": round(statistics.fmean(losses) / total_loss, 4),
            "probability_critical_asset": round(reached, 3),
            "median_seconds_to_critical": round(statistics.median(first_crit), 1) if first_crit else None,
            "top_critical": sorted(({"asset": g.nodes[n]["label"], "type": g.nodes[n]["type"], "probability": round(k / trials, 3)}
                                    for n, k in hits.items() if k), key=lambda x: -x["probability"])[:6],
        }

    grid = [horizon * (i + 1) / curve_points for i in range(curve_points)]
    curve = [{"t": round(t, 1), "probability_critical_asset": round(
        sum(1 for r in runs if any(tt <= t for n, tt in r.items() if n in crit)) / trials, 3)} for t in grid]
    base = stats(horizon)
    scenarios = []
    for rt in response_times:
        s = stats(rt)
        s["loss_avoided_fraction"] = round(1 - s["mean_loss"] / base["mean_loss"], 3) if base["mean_loss"] else 0.0
        scenarios.append(s)
    return {
        "source": src, "source_label": g.nodes[src]["label"], "trials": trials, "seed": seed, "horizon_seconds": horizon,
        "no_defence": base, "with_response": scenarios, "critical_curve": curve,
        "assumptions": {"hop_seconds_mean": HOP_SECONDS, "note": "Edge probabilities and hop times are assumptions, not measurements."},
    }
