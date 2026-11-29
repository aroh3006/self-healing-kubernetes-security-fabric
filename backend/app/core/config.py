"""Runtime configuration. Everything is read from SHF_* environment variables or .env."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB = f"sqlite:///{(REPO_ROOT / 'data' / 'fabric.db').as_posix()}"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SHF_", env_file=".env", extra="ignore")

    env: str = "development"
    mode: Literal["simulation", "real"] = "simulation"
    database_url: str = DEFAULT_DB
    log_level: str = "INFO"
    log_json: bool = True

    # API access. When auth is off every caller is treated as admin (local demo only).
    auth_enabled: bool = False
    api_keys: dict[str, str] = Field(default_factory=dict)  # key -> role
    rate_limit_per_minute: int = 1200
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]

    # Autonomy and safety
    autonomous_response: bool = True
    kill_switch: bool = False
    real_remediation_enabled: bool = False
    real_namespace_allowlist: list[str] = Field(default_factory=list)
    trusted_specs_file: str | None = None
    kubeconfig: str | None = None
    protected_namespaces: list[str] = ["kube-system", "kube-public", "kube-node-lease"]

    # Detection tuning
    default_cluster_id: str = "cluster-01"
    dedupe_window_seconds: int = 300
    correlation_window_seconds: int = 900
    seed_demo_cluster: bool = True
    simulate_playbooks: bool = True  # score candidate playbooks on a cloned cluster before deciding
    static_dir: str | None = None  # built dashboard to serve from the API process (single service deploys)

    def real_remediation_allowed(self) -> bool:
        return (
            self.mode == "real"
            and self.real_remediation_enabled
            and bool(self.real_namespace_allowlist)
            and bool(self.trusted_specs_file)
        )


def validate_environment(s: Settings) -> list[str]:
    """Return a list of warnings. Raise ValueError on unsafe combinations."""
    warnings: list[str] = []
    if s.mode == "simulation" and s.real_remediation_enabled:
        warnings.append("real_remediation_enabled is ignored in simulation mode")
    if s.mode == "real" and s.real_remediation_enabled:
        if not s.real_namespace_allowlist:
            raise ValueError("real remediation requires SHF_REAL_NAMESPACE_ALLOWLIST")
        if not s.trusted_specs_file:
            raise ValueError("real remediation requires SHF_TRUSTED_SPECS_FILE")
        if set(s.real_namespace_allowlist) & set(s.protected_namespaces):
            raise ValueError("allowlist must not include protected namespaces")
    if s.auth_enabled and not s.api_keys:
        raise ValueError("auth is enabled but SHF_API_KEYS is empty")
    if not s.auth_enabled and s.env != "development":
        warnings.append("authentication is disabled outside development")
    for role in s.api_keys.values():
        if role not in {"viewer", "analyst", "admin"}:
            raise ValueError(f"unknown role in SHF_API_KEYS: {role}")
    return warnings


@lru_cache
def get_settings() -> Settings:
    return Settings()
