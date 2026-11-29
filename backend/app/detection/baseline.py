"""Behavioral baselines.

Baselines are plain frequency sets learned from events marked as baseline
observations. They are not a trained model. A deviation only means "never seen
during the learning period".
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field


@dataclass
class WorkloadBaseline:
    processes: set[str] = field(default_factory=set)
    destinations: set[str] = field(default_factory=set)
    files: set[str] = field(default_factory=set)
    api_calls: set[str] = field(default_factory=set)
    shells_seen: bool = False
    samples: int = 0


class BaselineStore:
    def __init__(self):
        self._b: dict[tuple[str, str, str], WorkloadBaseline] = defaultdict(WorkloadBaseline)

    @staticmethod
    def key(cluster: str, namespace: str, app: str) -> tuple[str, str, str]:
        return (cluster, namespace, app)

    def get(self, cluster: str, namespace: str, app: str) -> WorkloadBaseline:
        return self._b[self.key(cluster, namespace, app)]

    def learn(self, cluster: str, namespace: str, app: str, attrs: dict) -> None:
        b = self.get(cluster, namespace, app)
        b.samples += 1
        if attrs.get("process"):
            b.processes.add(attrs["process"])
            if attrs["process"] in ("sh", "bash", "ash", "zsh"):
                b.shells_seen = True
        if attrs.get("dest"):
            b.destinations.add(attrs["dest"])
        if attrs.get("file"):
            b.files.add(attrs["file"])
        if attrs.get("api_call"):
            b.api_calls.add(attrs["api_call"])

    def known_workloads(self) -> int:
        return len(self._b)

    def summary(self) -> list[dict]:
        return [{"cluster": k[0], "namespace": k[1], "workload": k[2], "samples": v.samples, "processes": len(v.processes),
                 "destinations": len(v.destinations)} for k, v in self._b.items()]
