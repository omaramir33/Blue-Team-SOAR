"""Environment-driven configuration and safety allowlist loading."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ALLOWLIST_PATH = PROJECT_ROOT / "config" / "allowlist.yaml"
DEFAULT_DATA_DIR = PROJECT_ROOT / "data"

# Hardcoded safety floor: these infrastructure IPs can never be blocked even if
# config/allowlist.yaml is edited or missing.
CORE_PROTECTED_IPS: frozenset[str] = frozenset(
    {
        "127.0.0.1",
        "10.0.2.2",
        "192.168.10.1",
        "192.168.20.1",
        "192.168.20.10",
        "192.168.20.50",
        "203.0.113.100",
    }
)


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Invalid boolean environment value: {value!r}")


def _parse_int(value: str | None, default: int, name: str) -> int:
    if value is None or not value.strip():
        return default
    try:
        return int(value.strip())
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer, got {value!r}") from exc


@dataclass(frozen=True)
class Settings:
    """Typed runtime configuration sourced from environment / .env."""

    fortigate_host: str = "127.0.0.1"
    fortigate_port: int = 2222
    fortigate_user: str = "admin"
    fortigate_password: str = ""
    fortigate_blocklist_group: str = "SOC_Blocklist"
    fortigate_placeholder_member: str = "SOC_Blocklist_IP"
    fortigate_known_hosts: Path | None = None
    syslog_bind_host: str = "0.0.0.0"
    syslog_bind_port: int = 514
    dry_run: bool = True
    allowlist_path: Path = DEFAULT_ALLOWLIST_PATH
    raw_syslog_path: Path = DEFAULT_DATA_DIR / "raw_syslog.log"
    normalized_events_path: Path = DEFAULT_DATA_DIR / "normalized_events.jsonl"
    parse_errors_path: Path = DEFAULT_DATA_DIR / "parse_errors.log"
    alerts_path: Path = DEFAULT_DATA_DIR / "alerts.jsonl"
    soar_actions_path: Path = DEFAULT_DATA_DIR / "soar_actions.jsonl"
    ssh_timeout: float = 10.0
    ssh_retries: int = 3
    ssh_retry_delay: float = 1.5

    @classmethod
    def from_env(cls, env_file: Path | None = None) -> Settings:
        """Load settings from `.env` (if present) and process environment."""
        if env_file is not None:
            load_dotenv(dotenv_path=env_file, override=False)
        else:
            load_dotenv(dotenv_path=PROJECT_ROOT / ".env", override=False)

        known_hosts_raw = os.getenv("FORTIGATE_KNOWN_HOSTS", "").strip()
        known_hosts = Path(known_hosts_raw) if known_hosts_raw else None

        allowlist_raw = os.getenv("ALLOWLIST_PATH", "").strip()
        allowlist_path = Path(allowlist_raw) if allowlist_raw else DEFAULT_ALLOWLIST_PATH

        return cls(
            fortigate_host=os.getenv("FORTIGATE_HOST", "127.0.0.1").strip(),
            fortigate_port=_parse_int(os.getenv("FORTIGATE_PORT"), 2222, "FORTIGATE_PORT"),
            fortigate_user=os.getenv("FORTIGATE_USER", "admin").strip(),
            fortigate_password=os.getenv("FORTIGATE_PASSWORD", ""),
            fortigate_blocklist_group=os.getenv("FORTIGATE_BLOCKLIST_GROUP", "SOC_Blocklist").strip(),
            fortigate_placeholder_member=os.getenv(
                "FORTIGATE_PLACEHOLDER_MEMBER", "SOC_Blocklist_IP"
            ).strip(),
            fortigate_known_hosts=known_hosts,
            syslog_bind_host=os.getenv("SYSLOG_BIND_HOST", "0.0.0.0").strip(),
            syslog_bind_port=_parse_int(os.getenv("SYSLOG_BIND_PORT"), 514, "SYSLOG_BIND_PORT"),
            dry_run=_parse_bool(os.getenv("DRY_RUN"), True),
            allowlist_path=allowlist_path,
        )


@dataclass(frozen=True)
class Allowlist:
    """Protected IPv4 addresses and CIDR networks that must never be blocked."""

    ips: frozenset[ipaddress.IPv4Address]
    networks: tuple[ipaddress.IPv4Network, ...]

    def is_protected(self, ip: str | ipaddress.IPv4Address) -> bool:
        """Return True if the given IPv4 address is in the allowlist."""
        addr = ip if isinstance(ip, ipaddress.IPv4Address) else ipaddress.IPv4Address(ip)
        if addr in self.ips:
            return True
        return any(addr in network for network in self.networks)

    def match_reason(self, ip: str | ipaddress.IPv4Address) -> str | None:
        """Return a human-readable reason if protected, else None."""
        addr = ip if isinstance(ip, ipaddress.IPv4Address) else ipaddress.IPv4Address(ip)
        if addr in self.ips:
            return f"exact IP allowlist entry ({addr})"
        for network in self.networks:
            if addr in network:
                return f"CIDR allowlist entry ({network})"
        return None


def load_allowlist(path: Path | None = None) -> Allowlist:
    """Load allowlist from YAML, always unioned with CORE_PROTECTED_IPS."""
    ips: set[ipaddress.IPv4Address] = {ipaddress.IPv4Address(ip) for ip in CORE_PROTECTED_IPS}
    networks: list[ipaddress.IPv4Network] = []

    target_path = path if path is not None else DEFAULT_ALLOWLIST_PATH
    if target_path.exists():
        raw_content: Any = yaml.safe_load(target_path.read_text(encoding="utf-8"))
        if raw_content is None:
            raw_content = {}
        if not isinstance(raw_content, dict):
            raise ValueError(f"Allowlist file {target_path} must be a YAML mapping")

        for entry in raw_content.get("protected_ips", []) or []:
            text = str(entry).strip()
            if not text:
                continue
            ips.add(ipaddress.IPv4Address(text))

        for entry in raw_content.get("protected_cidrs", []) or []:
            text = str(entry).strip()
            if not text:
                continue
            networks.append(ipaddress.IPv4Network(text, strict=False))

    return Allowlist(ips=frozenset(ips), networks=tuple(networks))
