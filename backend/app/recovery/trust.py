"""Trusted deployment specifications.

A compromised workload is never used as the source of its own recovery
configuration. Specs are captured from a validated baseline (or loaded from a
reviewed file in real mode) and compared by hash.
"""
from __future__ import annotations

import copy
import json
import threading
from pathlib import Path

from ..core.util import now_iso
from ..simulator.model import ClusterModel, ContainerSpec, NetworkPolicy, PodSpec


class TrustedSpecStore:
    def __init__(self):
        self._specs: dict[tuple[str, str, str], dict] = {}
        self._baseline_policies: dict[str, dict[tuple[str, str], NetworkPolicy]] = {}
        self._lock = threading.RLock()

    def register_from_cluster(self, c: ClusterModel, approved_by: str = "bootstrap") -> int:
        """Capture every deployment template and network policy as the approved baseline."""
        n = 0
        with self._lock:
            for (ns, name), d in c.deployments.items():
                self._specs[(c.cluster_id, ns, name)] = {
                    "template": copy.deepcopy(d.template), "labels": dict(d.labels), "hash": d.template.spec_hash(),
                    "approved_by": approved_by, "approved_at": now_iso(),
                }
                n += 1
            self._baseline_policies[c.cluster_id] = {k: copy.deepcopy(v) for k, v in c.network_policies.items()}
        return n

    def register(self, cluster_id: str, ns: str, name: str, template: PodSpec, labels: dict, approved_by: str) -> None:
        with self._lock:
            self._specs[(cluster_id, ns, name)] = {"template": copy.deepcopy(template), "labels": dict(labels),
                                                   "hash": template.spec_hash(), "approved_by": approved_by, "approved_at": now_iso()}

    def get(self, cluster_id: str, ns: str, name: str) -> dict | None:
        return self._specs.get((cluster_id, ns, name))

    def approved_digests(self, cluster_id: str) -> set[str]:
        return {c.digest for (cid, _, _), s in self._specs.items() if cid == cluster_id for c in s["template"].containers}

    def baseline_policies(self, cluster_id: str) -> dict[tuple[str, str], NetworkPolicy]:
        return self._baseline_policies.get(cluster_id, {})

    def verify_template(self, cluster_id: str, ns: str, name: str, live: PodSpec | None = None) -> dict:
        s = self.get(cluster_id, ns, name)
        if not s:
            return {"trusted": False, "reasons": ["no approved specification exists for this deployment"], "drift": None}
        reasons = []
        for c in s["template"].containers:
            if not c.digest.startswith("sha256:") or len(c.digest) < 71:
                reasons.append(f"container {c.name} has no valid pinned digest")
        drift = None
        if live is not None:
            drift = live.spec_hash() != s["hash"]
        return {"trusted": not reasons, "reasons": reasons, "drift": drift, "hash": s["hash"], "approved_by": s["approved_by"],
                "images": [c.image for c in s["template"].containers], "digests": [c.digest for c in s["template"].containers]}

    def list(self, cluster_id: str | None = None) -> list[dict]:
        return [{"cluster_id": cid, "namespace": ns, "deployment": name, "hash": s["hash"], "approved_by": s["approved_by"],
                 "approved_at": s["approved_at"], "images": [c.image for c in s["template"].containers],
                 "digests": [c.digest for c in s["template"].containers]}
                for (cid, ns, name), s in self._specs.items() if not cluster_id or cid == cluster_id]

    def load_file(self, path: str) -> int:
        """Load reviewed templates (real mode). Format: list of {cluster_id,namespace,deployment,labels,service_account,secret_refs,containers[]}."""
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        n = 0
        for item in data:
            cs = [ContainerSpec(**c) for c in item["containers"]]
            self.register(item["cluster_id"], item["namespace"], item["deployment"],
                          PodSpec(cs, item.get("service_account", "default"), item.get("secret_refs", [])),
                          item.get("labels", {"app": item["deployment"]}), approved_by=item.get("approved_by", "file"))
            n += 1
        return n
