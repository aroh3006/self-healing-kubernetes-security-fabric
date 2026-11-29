"""Credential inventory and rotation workflows.

Everything here is SIMULATED for the in-memory cluster. A synthetic credential
is generated and hashed. The plaintext is dropped immediately. Only the
fingerprint is stored. Real providers are declared with their honest status.
"""
from __future__ import annotations

import hashlib
import secrets as pysecrets
import threading
from abc import ABC, abstractmethod

from ..core.errors import NotFound, PreconditionFailed
from ..core.util import now_iso
from ..simulator.model import ClusterModel


class RotationNotSupported(Exception):
    pass


class SecretProvider(ABC):
    name: str
    status: str  # implemented_tested | implemented_untested | simulated | planned
    mode: str

    @abstractmethod
    def issue(self, namespace: str, name: str) -> str:
        """Return the fingerprint of a newly issued credential."""

    @abstractmethod
    def revoke(self, namespace: str, name: str, version: int) -> bool: ...


class SimulatedSecretProvider(SecretProvider):
    name, status, mode = "simulated", "simulated", "simulation"

    def issue(self, namespace: str, name: str) -> str:
        value = pysecrets.token_hex(24)  # synthetic, never stored or logged
        fp = hashlib.sha256(value.encode()).hexdigest()[:16]
        del value
        return fp

    def revoke(self, namespace: str, name: str, version: int) -> bool:
        return True


class KubernetesSecretProvider(SecretProvider):
    name, status, mode = "kubernetes-secrets", "implemented_untested", "real"

    def issue(self, namespace, name):
        raise RotationNotSupported(
            "Kubernetes Secrets cannot mint upstream credentials. Rotate through an external secret manager.")

    def revoke(self, namespace, name, version):
        raise RotationNotSupported("revocation must happen at the credential issuer")


class ExternalSecretsProvider(SecretProvider):
    name, status, mode = "external-secrets-operator", "planned", "real"

    def issue(self, namespace, name):
        raise NotImplementedError("External Secrets Operator integration is planned")

    def revoke(self, namespace, name, version):
        raise NotImplementedError("External Secrets Operator integration is planned")


class VaultProvider(SecretProvider):
    name, status, mode = "hashicorp-vault", "planned", "real"

    def issue(self, namespace, name):
        raise NotImplementedError("Vault integration is planned")

    def revoke(self, namespace, name, version):
        raise NotImplementedError("Vault integration is planned")


PROVIDERS = [SimulatedSecretProvider(), KubernetesSecretProvider(), ExternalSecretsProvider(), VaultProvider()]


class SecretService:
    def __init__(self, provider: SecretProvider | None = None):
        self.provider = provider or SimulatedSecretProvider()
        self._rec: dict[tuple[str, str, str], dict] = {}
        self._lock = threading.RLock()

    def _key(self, cluster: ClusterModel, ns: str, name: str):
        return (cluster.cluster_id, ns, name)

    def sync(self, cluster: ClusterModel) -> None:
        with self._lock:
            for (ns, name), s in cluster.secrets.items():
                k = self._key(cluster, ns, name)
                if k not in self._rec:
                    fp = hashlib.sha256(f"baseline:{cluster.cluster_id}:{ns}:{name}".encode()).hexdigest()[:16]
                    self._rec[k] = {"versions": [{"version": s.version, "fingerprint": fp, "created_at": now_iso(), "status": "active"}],
                                    "exposed_at": None, "exposure_reason": None, "history": []}

    def inventory(self, cluster: ClusterModel) -> list[dict]:
        self.sync(cluster)
        out = []
        for (ns, name), s in cluster.secrets.items():
            r = self._rec[self._key(cluster, ns, name)]
            deps = cluster.dependents_of_secret(ns, name)
            out.append({
                "cluster_id": cluster.cluster_id, "namespace": ns, "name": name, "type": s.type, "version": s.version,
                "exposed": s.exposed, "exposed_at": r["exposed_at"], "exposure_reason": r["exposure_reason"],
                "criticality": s.criticality, "dependents": sorted(p.name for p in deps),
                "stale_dependents": sorted(p.name for p in deps if p.secret_versions.get(name) != s.version),
                "versions": r["versions"], "history": r["history"], "provider": self.provider.name, "mode": self.provider.mode,
                "value_exposed_via_api": False,
            })
        return out

    def mark_exposed(self, cluster: ClusterModel, ns: str, name: str, reason: str) -> dict:
        self.sync(cluster)
        s = cluster.secrets.get((ns, name))
        if not s:
            raise NotFound(f"secret {ns}/{name} not found")
        with self._lock:
            r = self._rec[self._key(cluster, ns, name)]
            s.exposed = True
            r["exposed_at"] = r["exposed_at"] or now_iso()
            r["exposure_reason"] = reason
            r["history"].append({"ts": now_iso(), "event": "exposure_recorded", "reason": reason})
        return {"namespace": ns, "name": name, "exposed": True}

    def rotate(self, cluster: ClusterModel, ns: str, name: str, reason: str = "manual", actor: str = "system") -> dict:
        """Rotate one secret. Steps: issue, switch dependents, revoke old, validate."""
        self.sync(cluster)
        s = cluster.secrets.get((ns, name))
        if not s:
            raise NotFound(f"secret {ns}/{name} not found")
        steps: list[dict] = []

        def step(n, ok, detail=""):
            steps.append({"step": n, "ok": ok, "detail": detail, "ts": now_iso()})

        with self._lock:
            r = self._rec[self._key(cluster, ns, name)]
            old = s.version
            dependents = [p.name for p in cluster.dependents_of_secret(ns, name)]
            step("identify_dependents", True, f"{len(dependents)} dependent pods")
            try:
                fp = self.provider.issue(ns, name)
            except (RotationNotSupported, NotImplementedError) as e:
                step("issue_credential", False, str(e))
                raise PreconditionFailed(str(e), steps=steps)
            new = old + 1
            r["versions"].append({"version": new, "fingerprint": fp, "created_at": now_iso(), "status": "active"})
            step("issue_credential", True, f"version {new} issued by {self.provider.name} ({self.provider.mode})")
            updated = cluster.set_secret_version(ns, name, new)
            step("update_dependents", True, f"{len(updated)} workloads switched to version {new}")
            self.provider.revoke(ns, name, old)
            for v in r["versions"]:
                if v["version"] == old:
                    v["status"] = "revoked"
                    v["revoked_at"] = now_iso()
            step("revoke_old_version", True, f"version {old} revoked")
            stale = [p.name for p in cluster.dependents_of_secret(ns, name) if p.secret_versions.get(name) != new]
            active = [v["version"] for v in r["versions"] if v["status"] == "active"]
            ok = not stale and active == [new] and not s.exposed
            step("validate", ok, "all dependents on new version, old version revoked" if ok else f"stale: {stale}, active: {active}")
            r["exposed_at"], r["exposure_reason"] = None, None
            r["history"].append({"ts": now_iso(), "event": "rotated", "from": old, "to": new, "reason": reason, "actor": actor, "validated": ok})
        return {"secret": f"{ns}/{name}", "from_version": old, "to_version": new, "dependents_updated": updated,
                "validated": ok, "steps": steps, "mode": self.provider.mode, "provider": self.provider.name,
                "note": "SIMULATED rotation. No real credential was changed." if self.provider.mode == "simulation" else ""}

    def dependents(self, cluster: ClusterModel, ns: str, name: str) -> list[str]:
        return sorted(p.name for p in cluster.dependents_of_secret(ns, name))
