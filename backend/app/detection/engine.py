"""Detection engine: rules, baselines, confidence, dedupe and false positive handling."""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field

from ..core.util import now, parse_ts, short_hash
from ..schemas.events import SEVERITY_ORDER, Detection, RuntimeEvent
from .baseline import BaselineStore
from .rules import RULES, Rule, RuleContext

_LEVELS = ["low", "medium", "high", "critical"]


def classify_severity(base: str, confidence: float, occurrences: int) -> str:
    """Escalate or relax the rule's base severity using confidence and repetition."""
    i = _LEVELS.index(base)
    if confidence < 0.4:
        i = max(0, i - 1)
    elif confidence >= 0.9 and occurrences >= 3:
        i = min(3, i + 1)
    return _LEVELS[i]


@dataclass
class EvalResult:
    new: list[Detection] = field(default_factory=list)
    updated: list[Detection] = field(default_factory=list)
    suppressed: int = 0
    learned: bool = False
    notes: list[str] = field(default_factory=list)


class _Windows:
    def __init__(self):
        self._times: dict[str, deque] = defaultdict(deque)
        self._dest: dict[str, deque] = defaultdict(deque)
        self.t = now()

    def set_time(self, t):
        self.t = t

    def count(self, key: str, window_s: int) -> int:
        q = self._times[key]
        q.append(self.t)
        while q and (self.t - q[0]).total_seconds() > window_s:
            q.popleft()
        return len(q)

    def distinct_dest(self, key: str, dest: str, window_s: int) -> int:
        q = self._dest[key]
        q.append((self.t, dest))
        while q and (self.t - q[0][0]).total_seconds() > window_s:
            q.popleft()
        return len({d for _, d in q})


class DetectionEngine:
    def __init__(self, dedupe_window_s: int = 300, resolve_app=None):
        self.rules: dict[str, Rule] = {r.id: r for r in RULES}
        self.config: dict[str, dict] = {r.id: {"enabled": True, **r.default_cfg} for r in RULES}
        self.baselines = BaselineStore()
        self.dedupe_window_s = dedupe_window_s
        self.resolve_app = resolve_app or (lambda ev: ev.pod.rsplit("-", 1)[0] if ev.pod else "")
        self.detections: dict[str, Detection] = {}
        self._latest: dict[str, str] = {}  # fingerprint -> detection id
        self._false_positive: set[str] = set()
        self._windows = _Windows()
        self._lock = threading.RLock()
        self.stats = {"events": 0, "detections": 0, "suppressed": 0, "false_positive_suppressed": 0}

    # ----- configuration -----
    def rule_catalog(self) -> list[dict]:
        return [{"id": r.id, "name": r.name, "category": r.category, "severity": self.config[r.id].get("severity", r.severity),
                 "mitre": r.mitre, "description": r.description, "event_types": r.event_types,
                 "enabled": self.config[r.id]["enabled"], "config": {k: v for k, v in self.config[r.id].items() if k != "enabled"},
                 "response_candidates": [{"playbook": p, "assumed_effectiveness": e} for p, e in r.candidates]} for r in RULES]

    def configure(self, rule_id: str, updates: dict) -> dict:
        if rule_id not in self.rules:
            raise KeyError(rule_id)
        allowed = {"enabled", *self.rules[rule_id].default_cfg.keys(), "severity"}
        bad = set(updates) - allowed
        if bad:
            raise ValueError(f"unknown config keys: {sorted(bad)}")
        if "severity" in updates and updates["severity"] not in SEVERITY_ORDER:
            raise ValueError("invalid severity")
        self.config[rule_id].update(updates)
        return self.config[rule_id]

    # ----- false positives -----
    def mark_false_positive(self, detection_id: str) -> Detection:
        with self._lock:
            d = self.detections[detection_id]
            d.status = "false_positive"
            self._false_positive.add(d.fingerprint)
            return d

    def clear_false_positive(self, detection_id: str) -> Detection:
        with self._lock:
            d = self.detections[detection_id]
            d.status = "open"
            self._false_positive.discard(d.fingerprint)
            return d

    # ----- evaluation -----
    def evaluate(self, event: RuntimeEvent) -> EvalResult:
        t0 = time.perf_counter()
        res = EvalResult()
        with self._lock:
            self.stats["events"] += 1
            try:
                self._windows.set_time(parse_ts(event.timestamp))
            except ValueError:
                self._windows.set_time(now())
            app = self.resolve_app(event)
            if event.event_type == "baseline_observation" or event.attributes.get("baseline"):
                self.baselines.learn(event.cluster_id, event.namespace, app, event.attributes)
                res.learned = True
                return res
            baseline = self.baselines.get(event.cluster_id, event.namespace, app)
            window = {"count": self._windows.count, "distinct_dest": self._windows.distinct_dest}
            for r in RULES:
                cfg = self.config[r.id]
                if not cfg["enabled"] or event.event_type not in r.event_types:
                    continue
                hit = r.fn(RuleContext(event, baseline, cfg, window))
                if hit is None:
                    continue
                fp = short_hash(r.id, event.cluster_id, event.namespace, event.pod or hit.target.get("name", ""), hit.key, n=16)
                if fp in self._false_positive:
                    res.suppressed += 1
                    self.stats["false_positive_suppressed"] += 1
                    res.notes.append(f"{r.id} suppressed: fingerprint marked false positive")
                    continue
                prior_id = self._latest.get(fp)
                prior = self.detections.get(prior_id) if prior_id else None
                if prior and (self._windows.t - parse_ts(prior.created_at)).total_seconds() <= self.dedupe_window_s:
                    prior.occurrences += 1
                    prior.confidence = max(prior.confidence, hit.confidence)
                    prior.severity = classify_severity(cfg.get("severity", r.severity), prior.confidence, prior.occurrences)
                    res.updated.append(prior)
                    res.suppressed += 1
                    self.stats["suppressed"] += 1
                    continue
                sev = classify_severity(cfg.get("severity", r.severity), hit.confidence, 1)
                top = max(r.candidates, key=lambda c: c[1])[0] if r.candidates else "alert"
                det = Detection(
                    event_id=event.event_id, event_timestamp=event.timestamp, rule_id=r.id, rule_name=r.name, category=r.category,
                    severity=sev, confidence=round(hit.confidence, 3), cluster_id=event.cluster_id, namespace=event.namespace,
                    pod=event.pod, container=event.container, reasons=hit.reasons, mitre=r.mitre, recommended_action=top,
                    fingerprint=fp, target=hit.target,
                )
                det.detect_latency_ms = round((time.perf_counter() - t0) * 1000, 3)
                self.detections[det.detection_id] = det
                self._latest[fp] = det.detection_id
                self.stats["detections"] += 1
                res.new.append(det)
        return res

    def candidates_for(self, rule_id: str) -> list[tuple[str, float]]:
        return list(self.rules[rule_id].candidates)
