"""Canonical Pydantic v2 schemas for normalized events, alerts, and SOAR audit logs."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

SourceType = Literal["fortigate", "windows_sysmon", "windows_security", "linux_syslog"]
EventCategory = Literal["network", "process", "authentication", "dns", "file", "system"]
Severity = Literal["low", "medium", "high", "critical"]
RecommendedAction = Literal["block_ip", "alert_only"]
SoarStatus = Literal[
    "blocked",
    "unblocked",
    "already_blocked",
    "not_blocked",
    "skipped_allowlist",
    "skipped_alert_only",
    "skipped_protected_member",
    "invalid_ip",
    "dry_run",
    "error",
]

_SAFE_IPV4_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


def utc_now_iso() -> str:
    """Return current UTC time formatted as ISO-8601 with trailing 'Z'."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def validate_strict_ipv4(value: str) -> str:
    """Validate strict dotted-quad IPv4 format to prevent CLI/command injection."""
    if not isinstance(value, str):
        raise ValueError("IP address must be a string")
    if value != value.strip():
        raise ValueError(f"IP address must not contain leading/trailing whitespace: {value!r}")
    if not _SAFE_IPV4_RE.fullmatch(value):
        raise ValueError(f"Invalid strict IPv4 format: {value!r}")
    parsed = ipaddress.IPv4Address(value)
    canonical = str(parsed)
    if canonical != value:
        raise ValueError(f"IPv4 address must be in canonical dotted-quad form: {value!r}")
    return canonical


def validate_iso8601_utc(value: str) -> str:
    """Validate ISO-8601 timestamp string and normalize to UTC with 'Z'."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be a non-empty ISO-8601 string")
    raw = value.strip()
    parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include timezone information (UTC)")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class NormalizedEvent(BaseModel):
    """Canonical ECS-inspired event written to `data/normalized_events.jsonl`."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: str = Field(default_factory=utc_now_iso)
    source_type: SourceType
    host: str | None = None
    event_category: EventCategory
    event_action: str
    severity: Severity
    src_ip: str | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_ip: str | None = None
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = None
    service: str | None = None
    user: str | None = None
    process_name: str | None = None
    process_cmd: str | None = None
    parent_process: str | None = None
    firewall_policy_id: int | None = None
    firewall_policy_name: str | None = None
    bytes_sent: int | None = Field(default=None, ge=0)
    bytes_rcvd: int | None = Field(default=None, ge=0)
    raw_log: str
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp")
    @classmethod
    def _check_timestamp(cls, value: str) -> str:
        return validate_iso8601_utc(value)


class Alert(BaseModel):
    """Input contract read from `data/alerts.jsonl` by the SOAR blocker.

    Detection rules are intentionally outside this repository's scope; any
    external detection engine emits lines conforming to this schema.
    """

    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(min_length=1, max_length=128)
    timestamp: str
    rule_id: str | None = None
    reason: str | None = None
    target_ip_to_block: str
    recommended_action: RecommendedAction

    @field_validator("alert_id")
    @classmethod
    def _check_alert_id(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("alert_id must not be blank")
        return value.strip()

    @field_validator("timestamp")
    @classmethod
    def _check_timestamp(cls, value: str) -> str:
        return validate_iso8601_utc(value)

    @field_validator("target_ip_to_block")
    @classmethod
    def _check_target_ip(cls, value: str) -> str:
        return validate_strict_ipv4(value)


class SoarActionRecord(BaseModel):
    """Audit record appended to `data/soar_actions.jsonl`."""

    model_config = ConfigDict(extra="forbid")

    timestamp: str = Field(default_factory=utc_now_iso)
    alert_id: str
    target_ip: str
    action: str
    status: SoarStatus
    dry_run: bool
    object_name: str | None = None
    cli_response_excerpt: str = ""
    commands: list[str] = Field(default_factory=list)
    error: str | None = None

    @field_validator("timestamp")
    @classmethod
    def _check_timestamp(cls, value: str) -> str:
        return validate_iso8601_utc(value)
