"""Normalized event and detection schemas."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from ..core.util import new_id, now_iso

Severity = Literal["low", "medium", "high", "critical"]
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

EVENT_TYPES = [
    "privileged_container", "process_exec", "shell_spawned", "sensitive_file_access", "network_connection",
    "service_account_usage", "k8s_api_call", "workload_change", "container_restart", "cryptomining_indicator",
    "privilege_change", "credential_exposure", "baseline_observation",
]


class RuntimeEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: new_id("evt"))
    timestamp: str = Field(default_factory=now_iso)
    cluster_id: str = "cluster-01"
    namespace: str = ""
    pod: str = ""
    container: str = ""
    event_type: str
    severity: Severity = "low"
    source: str = "simulator"
    description: str = ""
    attributes: dict[str, Any] = Field(default_factory=dict)
    received_at: str | None = None


class Detection(BaseModel):
    detection_id: str = Field(default_factory=lambda: new_id("det"))
    created_at: str = Field(default_factory=now_iso)
    event_id: str
    event_timestamp: str
    rule_id: str
    rule_name: str
    category: str
    severity: Severity
    confidence: float
    cluster_id: str
    namespace: str
    pod: str
    container: str = ""
    reasons: list[str]
    mitre: str = ""
    recommended_action: str = ""
    fingerprint: str
    occurrences: int = 1
    status: Literal["open", "false_positive", "suppressed"] = "open"
    incident_id: str | None = None
    detect_latency_ms: float = 0.0
    target: dict[str, Any] = Field(default_factory=dict)


class IngestResult(BaseModel):
    event_id: str
    accepted: bool
    detections: list[str]
    suppressed: int = 0
    incident_ids: list[str] = []
    notes: list[str] = []


def parse_ts_safe(ts: str) -> datetime | None:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
