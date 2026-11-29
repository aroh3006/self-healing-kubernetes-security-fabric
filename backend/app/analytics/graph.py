"""Attack graph construction, blast radius and explainable risk scoring."""
from __future__ import annotations

import heapq
from dataclasses import dataclass

import networkx as nx

from ..simulator.model import ClusterModel

INTERNET = "internet"
API = "api:kube-apiserver"
CRITICAL_THRESHOLD = 0.85
SEVERITY_WEIGHT = {"low": 0.2, "medium": 0.45, "high": 0.75, "critical": 1.0}

# Attack edge cost: lower means easier for an attacker. These are modelling
# assumptions, documented in docs/BLAST_RADIUS_ANALYSIS.md. They are not measured.
COST = {
    "exposes": 0.2, "communicates_with": 1.5, "uses": 0.3, "has_permission": 0.5, "grants_access_to": 0.4,
    "escape_to_node": 1.0, "hosts": 0.5, "internet_entry": 0.3,
}
TYPE_CRITICALITY = {"node": 0.7, "api": 0.9, "cluster": 0.5}


def pid(ns: str, name: str) -> str:
    return f"pod:{ns}/{name}"


def build_graph(c: ClusterModel) -> nx.DiGraph:
    g = nx.DiGraph(cluster_id=c.cluster_id)

    def node(nid: str, type_: str, label: str, **kw):
        g.add_node(nid, type=type_, label=label, **kw)

    def edge(a: str, b: str, rel: str, attack: bool = False, cost: float | None = None, **kw):
        g.add_edge(a, b, rel=rel, attack=attack, weight=cost if cost is not None else COST.get(rel, 1.0), **kw)

    cid = f"cluster:{c.cluster_id}"
    node(cid, "cluster", c.cluster_id, criticality=TYPE_CRITICALITY["cluster"])
    node(API, "api", "kube-apiserver", criticality=TYPE_CRITICALITY["api"])
    node(INTERNET, "external", "internet", criticality=0.0)
    edge(API, cid, "belongs_to")
    for n in c.nodes:
        node(f"node:{n}", "node", n, criticality=TYPE_CRITICALITY["node"])
        edge(f"node:{n}", cid, "belongs_to")
    for ns in c.namespaces.values():
        node(f"ns:{ns.name}", "namespace", ns.name, criticality=ns.criticality, isolated=ns.isolated)
        edge(f"ns:{ns.name}", cid, "belongs_to")

    for (ns, name), sa in c.service_accounts.items():
        node(f"sa:{ns}/{name}", "serviceaccount", name, namespace=ns, criticality=0.4, suspended=sa.suspended)
        edge(f"sa:{ns}/{name}", f"ns:{ns}", "belongs_to")
    for (nsn, name), role in c.roles.items():
        node(f"role:{nsn or '*'}/{name}", "role", name, namespace=nsn or "*", criticality=0.4)
    for (ns, name), s in c.secrets.items():
        node(f"secret:{ns}/{name}", "secret", name, namespace=ns, criticality=s.criticality, exposed=s.exposed, version=s.version)
        edge(f"secret:{ns}/{name}", f"ns:{ns}", "belongs_to")
    for (ns, name), d in c.deployments.items():
        node(f"dep:{ns}/{name}", "deployment", name, namespace=ns, criticality=d.criticality, suspended=d.suspended)
        edge(f"dep:{ns}/{name}", f"ns:{ns}", "belongs_to")
    for (ns, name), s in c.services.items():
        node(f"svc:{ns}/{name}", "service", name, namespace=ns, exposure=s.exposure, criticality=_svc_crit(c, s))
        edge(f"svc:{ns}/{name}", f"ns:{ns}", "belongs_to")
        if s.exposure == "external":
            edge(INTERNET, f"svc:{ns}/{name}", "communicates_with", True, COST["internet_entry"], declared=True)

    for (ns, name), p in c.pods.items():
        dep = c.deployments.get((ns, p.owner)) if p.owner else None
        crit = dep.criticality if dep else 0.3
        priv = any(ct.privileged for ct in p.spec.containers)
        node(pid(ns, name), "pod", name, namespace=ns, app=p.app, criticality=crit, privileged=priv, quarantined=p.quarantined,
             compromised_flag=False, phase=p.phase)
        edge(pid(ns, name), f"ns:{ns}", "belongs_to")
        edge(pid(ns, name), f"node:{p.node}", "runs_on", priv, COST["escape_to_node"] if priv else 9.0)
        if priv:
            edge(f"node:{p.node}", pid(ns, name), "hosts", True, COST["hosts"])
        for ct in p.spec.containers:
            cid_ = f"container:{ns}/{name}/{ct.name}"
            node(cid_, "container", ct.name, namespace=ns, privileged=ct.privileged, image=ct.image, criticality=crit)
            edge(cid_, pid(ns, name), "belongs_to")
        if dep:
            edge(f"dep:{ns}/{dep.name}", pid(ns, name), "controls")
        sa_id = f"sa:{ns}/{p.spec.service_account}"
        if sa_id in g:
            edge(pid(ns, name), sa_id, "uses", not p.quarantined)
        for ref in p.spec.secret_refs:
            sid = f"secret:{ns}/{ref}"
            if sid in g:
                edge(pid(ns, name), sid, "uses", not p.quarantined)

    # Service to endpoint routing
    for (ns, name), s in c.services.items():
        for ep in c.service_endpoints(s):
            edge(f"svc:{ns}/{name}", pid(ns, ep.name), "exposes", True)

    # Actual reachability: pod -> service when policy allows it
    declared = {(d.src_namespace, d.src_app, d.dst_namespace, d.dst_service) for d in c.dependencies}
    for (ns, name), p in c.pods.items():
        if p.quarantined:
            continue
        for (sns, sname), s in c.services.items():
            if s.name == p.app and s.namespace == ns:
                continue
            if c.can_reach_service(p, s):
                edge(pid(ns, name), f"svc:{sns}/{sname}", "communicates_with", True,
                     declared=(ns, p.app, sns, sname) in declared)

    # Declared dependencies (intended topology)
    for d in c.dependencies:
        a, b = f"dep:{d.src_namespace}/{d.src_app}", f"svc:{d.dst_namespace}/{d.dst_service}"
        if a in g and b in g:
            edge(a, b, "depends_on")

    # Identity: role bindings and secret access
    for rb in c.role_bindings.values():
        rid = f"role:{rb.role_namespace or '*'}/{rb.role}"
        for ns, sa in rb.subjects:
            if f"sa:{ns}/{sa}" in g and rid in g:
                edge(f"sa:{ns}/{sa}", rid, "bound_to")
    for (ns, sa), acct in c.service_accounts.items():
        sid = f"sa:{ns}/{sa}"
        if c.sa_permissions(ns, sa):
            edge(sid, API, "has_permission", True)
        for sec in c.secrets_readable_by(ns, sa):
            edge(sid, f"secret:{sec.namespace}/{sec.name}", "has_permission", True, via="get secrets")
    for (ns, name), sec in c.secrets.items():
        for tgt in sec.grants:
            if f"svc:{tgt}" in g:
                edge(f"secret:{ns}/{name}", f"svc:{tgt}", "grants_access_to", True)
    return g


def _svc_crit(c: ClusterModel, s) -> float:
    d = c.deployments.get((s.namespace, s.name))
    return d.criticality if d else 0.3


def attack_subgraph(g: nx.DiGraph) -> nx.DiGraph:
    h = nx.DiGraph()
    h.add_nodes_from(g.nodes(data=True))
    for a, b, d in g.edges(data=True):
        if d.get("attack"):
            h.add_edge(a, b, **d)
    return h


def dijkstra_budget(h: nx.DiGraph, src: str, budget: float) -> dict[str, float]:
    dist = {src: 0.0}
    pq = [(0.0, src)]
    while pq:
        d, u = heapq.heappop(pq)
        if d > dist.get(u, 1e9):
            continue
        for v, data in h[u].items():
            nd = d + data["weight"]
            if nd <= budget and nd < dist.get(v, 1e9):
                dist[v] = nd
                heapq.heappush(pq, (nd, v))
    return dist


@dataclass
class Component:
    name: str
    value: float
    weight: float
    reason: str

    def as_dict(self):
        return {"name": self.name, "value": round(self.value, 3), "weight": self.weight,
                "contribution": round(self.value * self.weight * 100, 1), "reason": self.reason}


WEIGHTS = {"severity": 0.25, "criticality": 0.20, "reachability": 0.20, "privilege": 0.15, "exposure": 0.10, "dependency": 0.10}


def band(score: float) -> str:
    return "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"


class BlastRadiusAnalyzer:
    def __init__(self, budget: float = 3.0):
        self.budget = budget

    def source_node(self, g: nx.DiGraph, target: dict) -> str | None:
        kind = target.get("kind", "pod")
        ns = target.get("namespace", "")
        if kind == "secret":
            nid = f"secret:{ns}/{target['name']}"
        elif kind in ("service_account", "binding"):
            nid = f"sa:{target.get('sa_namespace', ns)}/{target['sa']}"
        elif kind == "deployment":
            # prefer a running pod of the deployment
            pods = [n for n, d in g.nodes(data=True) if d.get("type") == "pod" and d.get("namespace") == ns and d.get("app") == target.get("name")]
            nid = pods[0] if pods else f"dep:{ns}/{target.get('name')}"
        else:
            nid = pid(ns, target.get("pod", ""))
        return nid if nid in g else None

    def analyze(self, c: ClusterModel, target: dict, severity: str = "high", g: nx.DiGraph | None = None) -> dict:
        g = g or build_graph(c)
        src = self.source_node(g, target)
        if src is None:
            return self._empty(target, severity)
        h = attack_subgraph(g)
        dist = dijkstra_budget(h, src, self.budget)
        # a compromised pod also yields its service account and mounted secrets (already attack edges)
        reach = {n: d for n, d in dist.items() if n != src}
        pods = [n for n in reach if g.nodes[n]["type"] == "pod"]
        svcs = [n for n in reach if g.nodes[n]["type"] == "service"]
        secrets = [n for n in reach if g.nodes[n]["type"] == "secret"]
        nss = {g.nodes[n].get("namespace") for n in pods + secrets + svcs if g.nodes[n].get("namespace")}
        crit_assets = [n for n in reach if g.nodes[n].get("criticality", 0) >= CRITICAL_THRESHOLD and g.nodes[n]["type"] in ("pod", "secret", "service", "api")]
        total_pods = max(1, sum(1 for _, d in g.nodes(data=True) if d["type"] == "pod") - 1)

        paths = []
        for n in crit_assets:
            try:
                p = nx.shortest_path(h, src, n, weight="weight")
            except nx.NetworkXNoPath:
                continue
            cost = dist[n]
            paths.append({"target": n, "target_label": g.nodes[n]["label"], "cost": round(cost, 2),
                          "score": round(g.nodes[n].get("criticality", 0.5) / (1 + cost), 3),
                          "nodes": p, "labels": [g.nodes[x]["label"] for x in p],
                          "rels": [h[a][b]["rel"] for a, b in zip(p, p[1:])]})
        paths.sort(key=lambda x: -x["score"])

        priv = self._privilege(g, src, reach, secrets)
        exposure_dist = dijkstra_budget(h, INTERNET, self.budget).get(src)
        sev_w = SEVERITY_WEIGHT.get(severity, 0.5)
        src_crit = g.nodes[src].get("criticality", 0.3)
        pod_frac = len(pods) / total_pods
        reach_val = min(1.0, 0.5 * pod_frac + 0.5 * min(1.0, len(crit_assets) / 3))
        dep_val, dep_n = self._dependents(c, g, src)
        comps = [
            Component("severity", sev_w, WEIGHTS["severity"], f"detection severity is {severity}"),
            Component("criticality", src_crit, WEIGHTS["criticality"], f"{g.nodes[src]['label']} has criticality {src_crit:.2f}"),
            Component("reachability", reach_val, WEIGHTS["reachability"],
                      f"{len(pods)} of {total_pods} other workloads reachable ({pod_frac:.0%}); {len(crit_assets)} critical assets within cost budget {self.budget}"),
            Component("privilege", priv["score"], WEIGHTS["privilege"], priv["reason"]),
            Component("exposure", 1.0 if exposure_dist is not None else 0.3, WEIGHTS["exposure"],
                      "reachable from the internet through an externally exposed service" if exposure_dist is not None
                      else "no attack path from the internet within the cost budget"),
            Component("dependency", dep_val, WEIGHTS["dependency"], f"{dep_n} declared dependencies target this workload"),
        ]
        score = round(100 * sum(x.value * x.weight for x in comps), 1)
        from .probabilistic import analyze as prob_analyze

        return {
            "probabilistic": prob_analyze(g, src),
            "source": src, "source_label": g.nodes[src]["label"], "cluster_id": c.cluster_id,
            "affected_workloads": sorted(g.nodes[n]["label"] for n in pods),
            "affected_workload_ids": sorted(pods),
            "affected_namespaces": sorted(nss),
            "reachable_services": sorted(g.nodes[n]["label"] for n in svcs),
            "reachable_secrets": sorted(f"{g.nodes[n]['namespace']}/{g.nodes[n]['label']}" for n in secrets),
            "critical_assets": sorted(f"{g.nodes[n]['type']}:{g.nodes[n]['label']}" for n in crit_assets),
            "critical_asset_ids": sorted(crit_assets),
            "privilege_exposure": priv,
            "attack_paths": paths[:5],
            "counts": {"workloads": len(pods), "namespaces": len(nss), "critical_assets": len(crit_assets),
                       "services": len(svcs), "secrets": len(secrets), "paths": len(paths)},
            "risk": {"score": score, "band": band(score), "components": [x.as_dict() for x in comps]},
            "budget": self.budget,
        }

    def _empty(self, target: dict, severity: str) -> dict:
        return {"source": None, "source_label": str(target), "affected_workloads": [], "affected_workload_ids": [], "affected_namespaces": [],
                "reachable_services": [], "reachable_secrets": [], "critical_assets": [], "critical_asset_ids": [],
                "privilege_exposure": {"score": 0.0, "reason": "source not found in graph", "secrets": [], "cluster_wide": False},
                "attack_paths": [], "counts": {"workloads": 0, "namespaces": 0, "critical_assets": 0, "services": 0, "secrets": 0, "paths": 0},
                "risk": {"score": round(100 * SEVERITY_WEIGHT.get(severity, 0.5) * WEIGHTS["severity"], 1), "band": "low",
                         "components": [Component("severity", SEVERITY_WEIGHT.get(severity, 0.5), WEIGHTS["severity"], "source not resolved, only severity counted").as_dict()]},
                "budget": self.budget}

    @staticmethod
    def _privilege(g: nx.DiGraph, src: str, reach: dict, secrets: list[str]) -> dict:
        escape = any(g.nodes[n]["type"] == "node" for n in reach)
        api = API in reach
        cluster_wide = any(d.get("via") == "get secrets" for _, _, d in g.edges(data=True)) and any(
            g.nodes[s].get("namespace") != g.nodes[src].get("namespace") for s in secrets)
        score, parts = 0.0, []
        if escape:
            score = max(score, 0.9)
            parts.append("privileged container can reach its node")
        if cluster_wide:
            score = max(score, 1.0)
            parts.append("identity can read secrets outside its own namespace")
        elif secrets:
            score = max(score, min(0.8, 0.3 + 0.15 * len(secrets)))
            parts.append(f"{len(secrets)} secret(s) reachable")
        if api and score < 0.3:
            score = 0.3
            parts.append("identity holds some Kubernetes API permissions")
        return {"score": round(score, 2), "reason": "; ".join(parts) or "no privileged capability reachable",
                "secrets": [g.nodes[s]["label"] for s in secrets], "cluster_wide": cluster_wide, "node_escape": escape}

    @staticmethod
    def _dependents(c: ClusterModel, g: nx.DiGraph, src: str) -> tuple[float, int]:
        d = g.nodes[src]
        app = d.get("app") or d.get("label")
        n = sum(1 for dep in c.dependencies if dep.dst_service == app and dep.dst_namespace == d.get("namespace"))
        return min(1.0, n / max(1, len(c.dependencies)) * 2), n


def lateral_exposure(c: ClusterModel, g: nx.DiGraph | None = None) -> dict:
    """Cluster wide exposure: for each pod, how many other namespaces and critical assets it can reach."""
    g = g or build_graph(c)
    h = attack_subgraph(g)
    analyzer = BlastRadiusAnalyzer()
    per_pod = {}
    for n, d in g.nodes(data=True):
        if d["type"] != "pod" or d.get("quarantined"):
            continue
        dist = dijkstra_budget(h, n, analyzer.budget)
        reach = [m for m in dist if m != n]
        per_pod[d["label"]] = {
            "namespaces": len({g.nodes[m].get("namespace") for m in reach if g.nodes[m]["type"] in ("pod", "secret") and g.nodes[m].get("namespace") != d["namespace"]}),
            "critical_assets": sum(1 for m in reach if g.nodes[m].get("criticality", 0) >= CRITICAL_THRESHOLD and g.nodes[m]["type"] in ("pod", "secret", "service", "api")),
            "workloads": sum(1 for m in reach if g.nodes[m]["type"] == "pod"),
        }
    total = sum(v["critical_assets"] + v["namespaces"] + v["workloads"] for v in per_pod.values())
    return {"per_pod": per_pod, "total": total}


def to_cytoscape(g: nx.DiGraph, highlight_paths: list[list[str]] | None = None, affected: list[str] | None = None,
                 include_structural: bool = True) -> dict:
    hl_nodes = {n for p in (highlight_paths or []) for n in p}
    hl_edges = {(a, b) for p in (highlight_paths or []) for a, b in zip(p, p[1:])}
    affected_set = set(affected or [])
    nodes = []
    for n, d in g.nodes(data=True):
        nodes.append({"data": {"id": n, **{k: v for k, v in d.items()}, "highlight": n in hl_nodes, "affected": n in affected_set}})
    edges = []
    for i, (a, b, d) in enumerate(g.edges(data=True)):
        if not include_structural and d["rel"] in ("belongs_to",):
            continue
        edges.append({"data": {"id": f"e{i}", "source": a, "target": b, **d, "highlight": (a, b) in hl_edges}})
    return {"nodes": nodes, "edges": edges, "stats": {"nodes": g.number_of_nodes(), "edges": g.number_of_edges()}}
