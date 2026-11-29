"""Safety controls: kill switch and remediation gate."""
from __future__ import annotations

import threading

from ..core.config import Settings
from ..core.errors import SafetyViolation
from ..simulator.model import ClusterModel


class KillSwitch:
    def __init__(self, engaged: bool = False):
        self._engaged = engaged
        self._lock = threading.Lock()

    @property
    def engaged(self) -> bool:
        return self._engaged

    def set(self, value: bool) -> None:
        with self._lock:
            self._engaged = value


class RemediationGate:
    """Single choke point in front of every state changing remediation action.

    Review carefully before modifying. It decides whether a mutation may reach a
    cluster at all.
    """

    def __init__(self, settings: Settings, kill_switch: KillSwitch):
        self.settings, self.kill_switch = settings, kill_switch

    def check(self, cluster: ClusterModel, namespace: str | None, action: str) -> None:
        if self.kill_switch.engaged:
            raise SafetyViolation("remediation kill switch is engaged", action=action)
        if namespace and namespace in self.settings.protected_namespaces:
            raise SafetyViolation(f"namespace {namespace} is protected", action=action, namespace=namespace)
        if cluster.kind == "real":
            if not self.settings.real_remediation_allowed():
                raise SafetyViolation("real cluster remediation is not enabled (opt-in required)", action=action)
            if namespace not in self.settings.real_namespace_allowlist:
                raise SafetyViolation(f"namespace {namespace} is not in the real remediation allowlist", action=action)

    def allowed(self, cluster: ClusterModel, namespace: str | None, action: str) -> tuple[bool, str]:
        try:
            self.check(cluster, namespace, action)
            return True, ""
        except SafetyViolation as e:
            return False, e.message
