"""Configuration management and security boundaries for SentinelX."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")


def _split_csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings loaded from environment variables."""

    project_root: Path = PROJECT_ROOT
    env: str = field(default_factory=lambda: os.getenv("SENTINELX_ENV", "lab"))
    host: str = field(default_factory=lambda: os.getenv("SENTINELX_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(os.getenv("SENTINELX_PORT", "8000")))
    db_path: Path = field(
        default_factory=lambda: Path(
            os.getenv("SENTINELX_DB_PATH", str(PROJECT_ROOT / "data" / "sentinelx.db"))
        )
    )
    evidence_dir_override: Path | None = field(
        default_factory=lambda: Path(os.getenv("SENTINELX_EVIDENCE_DIR"))
        if os.getenv("SENTINELX_EVIDENCE_DIR")
        else None
    )
    api_key: str = field(
        default_factory=lambda: os.getenv("SENTINELX_API_KEY", "sentinelx-lab-analyst-key")
    )
    allow_unauthenticated_demo: bool = field(
        default_factory=lambda: _bool_env("SENTINELX_ALLOW_UNAUTHENTICATED_DEMO", True)
    )
    allowed_lab_cidrs: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            _split_csv(
                os.getenv(
                    "SENTINELX_ALLOWED_LAB_CIDRS",
                    "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,198.51.100.0/24,203.0.113.0/24",
                )
            )
        )
    )
    protected_ips: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            _split_csv(os.getenv("SENTINELX_PROTECTED_IPS", "127.0.0.1,10.10.10.10"))
        )
    )
    dedup_window_sec: int = field(
        default_factory=lambda: int(os.getenv("SENTINELX_DEDUP_WINDOW_SEC", "120"))
    )
    correlation_window_sec: int = field(
        default_factory=lambda: int(os.getenv("SENTINELX_CORRELATION_WINDOW_SEC", "900"))
    )
    llm_provider: str = field(
        default_factory=lambda: os.getenv("SENTINELX_LLM_PROVIDER", "gemini").lower()
    )
    llm_model: str = field(
        default_factory=lambda: os.getenv("SENTINELX_LLM_MODEL", "gemini-2.5-flash")
    )
    gemini_api_key: str = field(default_factory=lambda: os.getenv("GEMINI_API_KEY", ""))
    openai_api_key: str = field(default_factory=lambda: os.getenv("OPENAI_API_KEY", ""))
    llm_timeout_sec: float = field(
        default_factory=lambda: float(os.getenv("SENTINELX_LLM_TIMEOUT_SEC", "20"))
    )
    soar_execution_mode: str = field(
        default_factory=lambda: os.getenv("SENTINELX_SOAR_EXECUTION_MODE", "dry_run").lower()
    )

    @property
    def sigma_dir(self) -> Path:
        return self.project_root / "detection" / "sigma"

    @property
    def evidence_dir(self) -> Path:
        return self.evidence_dir_override or (self.project_root / "incident-response" / "evidence")

    @property
    def playbooks_path(self) -> Path:
        return self.project_root / "incident-response" / "playbooks" / "default_playbooks.yaml"

    @property
    def ti_feeds_dir(self) -> Path:
        return self.project_root / "threat-intelligence" / "feeds"

    def is_ip_in_lab_scope(self, ip_str: str) -> bool:
        """Return True iff ip_str is a valid IP inside allowed lab/test CIDRs."""
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        for cidr in self.allowed_lab_cidrs:
            try:
                if addr in ipaddress.ip_network(cidr, strict=False):
                    return True
            except ValueError:
                continue
        return False

    def is_ip_protected(self, ip_str: str) -> bool:
        """Return True if the IP is a protected SOC/management address."""
        return ip_str in self.protected_ips


def get_settings() -> Settings:
    """Return fresh settings reflecting current environment variables."""
    return Settings()
