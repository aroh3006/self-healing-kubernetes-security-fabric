"""Probabilistic blast radius.

Each attack edge carries the probability that an attacker holding the source can
obtain the target. The reach probability of a node is the best single path
probability (a Dijkstra search on -log p). Expected loss is the sum of
criticality times reach probability over the assets that can be lost.

The edge probabilities are modelling assumptions kept in EDGE_P. They are not
measured. The additive cost model in graph.py stays the primary score. This
view answers a different question: how likely is it that the attacker gets each
asset.
"""
from __future__ import annotations

import math

import networkx as nx

from .graph import CRITICAL_THRESHOLD, attack_subgraph

EDGE_P = {
    "uses": 1.0,                 # pod to its service account and mounted secrets
    "exposes": 1.0,              # service to its endpoints
    "has_permission": 0.9,       # service account to a secret it may read or to the API
    "grants_access_to": 0.8,     # secret to the service it authenticates to
    "call_declared": 0.6,        # pod to a service it normally calls
    "call_undeclared": 0.3,      # pod to a service it can reach but never calls
    "escape_privileged": 0.6,    # privileged pod to its node
    "escape_default": 0.05,      # unprivileged pod to its node
    "hosts": 0.9,                # node to the pods it hosts (only after an escape)
    "internet_entry": 1.0,
}
LOSS_TYPES = ("pod", "secret", "node", "api")
MIN_PROB = 0.05


def edge_probability(data: dict) -> float:
    rel = data["rel"]
    if rel == "communicates_with":
        return EDGE_P["call_declared"] if data.get("declared") else EDGE_P["call_undeclared"]
    if rel == "runs_on":
        return EDGE_P["escape_privileged"] if data["weight"] < 5 else EDGE_P["escape_default"]
    return EDGE_P.get(rel, 0.5)


def reach_probabilities(g: nx.DiGraph, src: str, pmin: float = MIN_PROB) -> dict[str, float]:
    h = nx.DiGraph()
    for a, b, d in attack_subgraph(g).edges(data=True):
        h.add_edge(a, b, w=-math.log(max(edge_probability(d), 1e-9)))
    if src not in h:
        return {}
    dist = nx.single_source_dijkstra_path_length(h, src, cutoff=-math.log(pmin), weight="w")
    return {n: math.exp(-d) for n, d in dist.items() if n != src}


def analyze(g: nx.DiGraph, src: str, pmin: float = MIN_PROB) -> dict:
    reach = reach_probabilities(g, src, pmin)
    lossy = {n: d for n, d in g.nodes(data=True) if d["type"] in LOSS_TYPES and n != src}
    total = sum(d.get("criticality", 0) for d in lossy.values()) or 1.0
    loss = sum(lossy[n].get("criticality", 0) * p for n, p in reach.items() if n in lossy)
    top = sorted(((n, p) for n, p in reach.items() if n in lossy), key=lambda x: -(g.nodes[x[0]].get("criticality", 0) * x[1]))[:8]
    crit = [(n, p) for n, p in reach.items() if n in lossy and g.nodes[n].get("criticality", 0) >= CRITICAL_THRESHOLD]
    return {
        "expected_loss": round(loss, 3),
        "loss_fraction": round(loss / total, 4),
        "max_loss": round(total, 3),
        "critical_assets_reachable": len(crit),
        "max_critical_probability": round(max((p for _, p in crit), default=0.0), 3),
        "top_assets": [{"id": n, "label": g.nodes[n]["label"], "type": g.nodes[n]["type"], "probability": round(p, 3),
                        "criticality": g.nodes[n].get("criticality", 0)} for n, p in top],
        "assumption": "Edge probabilities are modelling assumptions, not measurements.",
        "edge_probabilities": EDGE_P,
    }
