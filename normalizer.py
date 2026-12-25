"""Multi-source log normalizer outputting canonical ECS-inspired JSONL events.

Supported sources:
- FortiGate `format default` syslog (quoted key-value pairs)
- Windows Security JSON exports (Event IDs 4624, 4625, 4688)
- Windows Sysmon JSON exports (Event IDs 1, 3, 11, 22)
- Linux syslog / auth.log (SSH auth events, sudo, generic syslog)
"""

from __future__ import annotations

import argparse
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, TextIO

from src.schemas import EventCategory, NormalizedEvent, Severity, SourceType, utc_now_iso

logger = logging.getLogger(__name__)


class LogParseError(ValueError):
    """Raised when a raw log line cannot be parsed into a valid NormalizedEvent."""


_SYSLOG_PRI_RE = re.compile(r"^<\d{1,3}>")
_FORTIGATE_MARKER_KEYS = frozenset({"logid", "devname", "type", "subtype", "srcip", "dstip", "policyid"})

_PROTOCOL_MAP: dict[str, str] = {
    "1": "ICMP",
    "6": "TCP",
    "17": "UDP",
    "41": "IPv6",
    "47": "GRE",
    "50": "ESP",
    "51": "AH",
    "58": "ICMPv6",
}

_FORTIGATE_SEVERITY_MAP: dict[str, Severity] = {
    "emergency": "critical",
    "alert": "critical",
    "critical": "critical",
    "error": "high",
    "warning": "medium",
    "notice": "low",
    "information": "low",
    "info": "low",
    "debug": "low",
}

_LINUX_RFC3164_RE = re.compile(
    r"^(?:<\d{1,3}>)?"
    r"(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<tag>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)

_LINUX_ISO_RE = re.compile(
    r"^(?:<\d{1,3}>)?"
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<tag>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)

_SSH_AUTH_RE = re.compile(
    r"^(?P<outcome>Accepted|Failed)\s+(?P<method>[^\s]+)\s+for\s+"
    r"(?:(?P<invalid>invalid user)\s+)?"
    r"(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)\s+port\s+(?P<src_port>\d+)"
)
_SSH_INVALID_USER_RE = re.compile(
    r"^Invalid user\s+(?P<user>\S*)\s+from\s+(?P<src_ip>\S+)(?:\s+port\s+(?P<src_port>\d+))?"
)
_SUDO_RE = re.compile(
    r"^(?P<user>\S+)\s*:\s*(?:(?P<note>[^;]+?)\s*;\s*)?"
    r"(?:TTY=(?P<tty>\S+)\s*;\s*)?"
    r"(?:PWD=(?P<pwd>[^;]+?)\s*;\s*)?"
    r"(?:USER=(?P<target_user>\S+)\s*;\s*)?"
    r"COMMAND=(?P<command>.*)$"
)

_MONTH_MAP: dict[str, int] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}


def _to_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _to_port(value: Any) -> int | None:
    parsed = _to_int(value)
    if parsed is None or parsed < 0 or parsed > 65535:
        return None
    return parsed


def _to_non_neg_int(value: Any) -> int | None:
    parsed = _to_int(value)
    if parsed is None or parsed < 0:
        return None
    return parsed


def _clean_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text == "-":
        return None
    return text


def _normalize_protocol(value: Any) -> str | None:
    text = _clean_str(value)
    if text is None:
        return None
    return _PROTOCOL_MAP.get(text, text.upper())


def _parse_tz_offset(tz_value: str | None) -> timezone:
    if not tz_value:
        return timezone.utc
    text = tz_value.strip()
    match = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", text)
    if not match:
        return timezone.utc
    sign = 1 if match.group(1) == "+" else -1
    hours = int(match.group(2))
    minutes = int(match.group(3))
    return timezone(timedelta(hours=sign * hours, minutes=sign * minutes))


def _parse_iso_to_utc(value: Any) -> str | None:
    text = _clean_str(value)
    if text is None:
        return None
    try:
        normalized = text.replace("Z", "+00:00")
        if " " in normalized and "T" not in normalized:
            normalized = normalized.replace(" ", "T", 1)
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except ValueError:
        return None


def parse_fortigate_kv(payload: str) -> dict[str, str]:
    """Parse FortiGate `format default` key=value pairs supporting quoted strings with spaces."""
    text = _SYSLOG_PRI_RE.sub("", payload).strip()
    # Some relays prepend a timestamp/hostname before date=...; jump to first key=value if needed.
    if not text:
        raise LogParseError("Empty FortiGate log line")

    result: dict[str, str] = {}
    idx = 0
    length = len(text)

    while idx < length:
        while idx < length and text[idx].isspace():
            idx += 1
        if idx >= length:
            break

        eq_pos = text.find("=", idx)
        if eq_pos == -1:
            raise LogParseError(f"Missing '=' in FortiGate key-value segment near: {text[idx:idx + 40]!r}")

        key = text[idx:eq_pos].strip()
        if not key or not re.fullmatch(r"[A-Za-z0-9_.\-]+", key):
            raise LogParseError(f"Invalid FortiGate key name: {key!r}")

        idx = eq_pos + 1
        if idx < length and text[idx] == '"':
            idx += 1
            chars: list[str] = []
            closed = False
            while idx < length:
                ch = text[idx]
                if ch == "\\" and idx + 1 < length and text[idx + 1] in {'"', "\\"}:
                    chars.append(text[idx + 1])
                    idx += 2
                    continue
                if ch == '"':
                    closed = True
                    idx += 1
                    break
                chars.append(ch)
                idx += 1
            if not closed:
                raise LogParseError(f"Unclosed quote for FortiGate key {key!r}")
            value = "".join(chars)
        else:
            start = idx
            while idx < length and not text[idx].isspace():
                idx += 1
            value = text[start:idx]

        result[key] = value

    if not result:
        raise LogParseError("No key-value pairs parsed from FortiGate log line")

    return result


def _fortigate_timestamp(kv: dict[str, str]) -> str:
    date_part = _clean_str(kv.get("date"))
    time_part = _clean_str(kv.get("time"))
    if date_part and time_part:
        tz = _parse_tz_offset(kv.get("tz"))
        try:
            dt = datetime.fromisoformat(f"{date_part}T{time_part}").replace(tzinfo=tz)
            return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            pass

    eventtime = _clean_str(kv.get("eventtime"))
    if eventtime and eventtime.isdigit():
        raw_num = int(eventtime)
        # FortiOS eventtime is nanoseconds since epoch on 7.x; handle seconds/ms defensively.
        if raw_num > 10**16:
            seconds = raw_num / 1_000_000_000
        elif raw_num > 10**13:
            seconds = raw_num / 1_000_000
        elif raw_num > 10**10:
            seconds = raw_num / 1_000
        else:
            seconds = float(raw_num)
        return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat().replace("+00:00", "Z")

    return utc_now_iso()


def parse_fortigate_line(line: str) -> NormalizedEvent:
    """Normalize a single FortiGate `format default` syslog line."""
    raw = line.rstrip("\r\n")
    kv = parse_fortigate_kv(raw)

    present_markers = _FORTIGATE_MARKER_KEYS.intersection(kv.keys())
    if len(present_markers) < 2:
        raise LogParseError(
            f"Line lacks required FortiGate fields (found markers: {sorted(present_markers)})"
        )

    log_type = (kv.get("type") or "").lower()
    subtype = (kv.get("subtype") or "").lower()

    if log_type == "traffic":
        category: EventCategory = "network"
    elif log_type == "event" and subtype in {"user", "vpn"}:
        category = "authentication"
    elif log_type == "utm" and subtype == "dns":
        category = "dns"
    else:
        category = "system"

    level = (kv.get("level") or "notice").lower()
    severity: Severity = _FORTIGATE_SEVERITY_MAP.get(level, "low")

    action = (
        _clean_str(kv.get("action"))
        or _clean_str(kv.get("msg"))
        or _clean_str(subtype)
        or "unknown"
    )

    core_keys = {
        "date",
        "time",
        "tz",
        "devname",
        "srcip",
        "srcport",
        "dstip",
        "dstport",
        "proto",
        "service",
        "user",
        "policyid",
        "policyname",
        "sentbyte",
        "rcvdbyte",
        "action",
        "level",
    }
    metadata: dict[str, Any] = {k: v for k, v in kv.items() if k not in core_keys}
    metadata["level"] = level

    return NormalizedEvent(
        timestamp=_fortigate_timestamp(kv),
        source_type="fortigate",
        host=_clean_str(kv.get("devname")),
        event_category=category,
        event_action=action,
        severity=severity,
        src_ip=_clean_str(kv.get("srcip")),
        src_port=_to_port(kv.get("srcport")),
        dst_ip=_clean_str(kv.get("dstip")),
        dst_port=_to_port(kv.get("dstport")),
        protocol=_normalize_protocol(kv.get("proto")),
        service=_clean_str(kv.get("service")),
        user=_clean_str(kv.get("user")),
        firewall_policy_id=_to_int(kv.get("policyid")),
        firewall_policy_name=_clean_str(kv.get("policyname")),
        bytes_sent=_to_non_neg_int(kv.get("sentbyte")),
        bytes_rcvd=_to_non_neg_int(kv.get("rcvdbyte")),
        raw_log=raw,
        metadata=metadata,
    )


def _extract_windows_fields(doc: dict[str, Any]) -> tuple[int, dict[str, Any], str | None, str | None, str]:
    """Flatten common Windows Event JSON export layouts into (event_id, data, host, channel, ts)."""
    system = doc.get("System") if isinstance(doc.get("System"), dict) else {}
    winlog = doc.get("winlog") if isinstance(doc.get("winlog"), dict) else {}

    event_id_raw = (
        doc.get("EventID")
        or doc.get("event_id")
        or system.get("EventID")
        or winlog.get("event_id")
    )
    event_id = _to_int(event_id_raw)
    if event_id is None:
        raise LogParseError("Windows JSON event missing numeric EventID")

    data: dict[str, Any] = {}
    if isinstance(doc.get("EventData"), dict):
        data.update(doc["EventData"])
    elif isinstance(doc.get("Data"), dict):
        data.update(doc["Data"])
    elif isinstance(winlog.get("event_data"), dict):
        data.update(winlog["event_data"])
    # Allow flat JSON exports to provide fields directly.
    for key, value in doc.items():
        if key not in {"EventData", "Data", "System", "winlog"} and key not in data:
            data[key] = value

    host = (
        _clean_str(doc.get("Computer"))
        or _clean_str(doc.get("hostname"))
        or _clean_str(doc.get("host"))
        or _clean_str(system.get("Computer"))
        or _clean_str(winlog.get("computer_name"))
    )
    channel = (
        _clean_str(doc.get("Channel"))
        or _clean_str(system.get("Channel"))
        or _clean_str(winlog.get("channel"))
    )

    ts_candidates = [
        doc.get("UtcTime"),
        data.get("UtcTime"),
        doc.get("TimeCreated"),
        system.get("TimeCreated"),
        doc.get("@timestamp"),
        doc.get("timestamp"),
    ]
    timestamp: str | None = None
    for candidate in ts_candidates:
        if isinstance(candidate, dict):
            candidate = candidate.get("SystemTime")
        timestamp = _parse_iso_to_utc(candidate)
        if timestamp is not None:
            break
    if timestamp is None:
        timestamp = utc_now_iso()

    return event_id, data, host, channel, timestamp


def parse_windows_json_line(line: str, source_hint: str = "auto") -> NormalizedEvent:
    """Normalize a single Windows Security or Sysmon JSON event line."""
    raw = line.rstrip("\r\n")
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise LogParseError(f"Invalid Windows JSON: {exc}") from exc

    if not isinstance(doc, dict):
        raise LogParseError("Windows JSON log line must be a JSON object")

    event_id, data, host, channel, timestamp = _extract_windows_fields(doc)

    channel_lower = (channel or "").lower()
    if source_hint == "windows_sysmon" or (
        source_hint == "auto" and ("sysmon" in channel_lower or event_id in {1, 3, 11, 22})
    ):
        source_type: SourceType = "windows_sysmon"
    elif source_hint == "windows_security" or (
        source_hint == "auto" and ("security" in channel_lower or event_id in {4624, 4625, 4688})
    ):
        source_type = "windows_security"
    else:
        raise LogParseError(f"Unrecognized Windows event source/channel for EventID {event_id}")

    category: EventCategory = "system"
    event_action = f"event_{event_id}"
    severity: Severity = "low"
    src_ip: str | None = None
    src_port: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    protocol: str | None = None
    service: str | None = None
    user: str | None = None
    process_name: str | None = None
    process_cmd: str | None = None
    parent_process: str | None = None

    metadata: dict[str, Any] = {"event_code": event_id}
    if channel:
        metadata["channel"] = channel

    if source_type == "windows_security":
        if event_id == 4624:
            category = "authentication"
            event_action = "logon_success"
            severity = "low"
            src_ip = _clean_str(data.get("IpAddress"))
            src_port = _to_port(data.get("IpPort"))
            user = _clean_str(data.get("TargetUserName")) or _clean_str(data.get("SubjectUserName"))
            process_name = _clean_str(data.get("ProcessName"))
            for key in ("LogonType", "TargetDomainName", "AuthenticationPackageName", "WorkstationName"):
                if data.get(key) is not None:
                    metadata[key] = data[key]
        elif event_id == 4625:
            category = "authentication"
            event_action = "logon_failure"
            severity = "medium"
            src_ip = _clean_str(data.get("IpAddress"))
            src_port = _to_port(data.get("IpPort"))
            user = _clean_str(data.get("TargetUserName")) or _clean_str(data.get("SubjectUserName"))
            process_name = _clean_str(data.get("ProcessName"))
            for key in ("LogonType", "Status", "SubStatus", "FailureReason", "WorkstationName"):
                if data.get(key) is not None:
                    metadata[key] = data[key]
        elif event_id == 4688:
            category = "process"
            event_action = "process_create"
            severity = "low"
            user = _clean_str(data.get("SubjectUserName")) or _clean_str(data.get("TargetUserName"))
            process_name = _clean_str(data.get("NewProcessName"))
            process_cmd = _clean_str(data.get("CommandLine"))
            parent_process = _clean_str(data.get("ParentProcessName"))
            for key in ("NewProcessId", "ProcessId", "TokenElevationType"):
                if data.get(key) is not None:
                    metadata[key] = data[key]
        else:
            raise LogParseError(f"Unsupported Windows Security EventID: {event_id}")
    else:
        if event_id == 1:
            category = "process"
            event_action = "process_create"
            severity = "low"
            user = _clean_str(data.get("User"))
            process_name = _clean_str(data.get("Image"))
            process_cmd = _clean_str(data.get("CommandLine"))
            parent_process = _clean_str(data.get("ParentImage"))
            for key in ("ProcessId", "ParentProcessId", "ParentCommandLine", "Hashes", "IntegrityLevel", "CurrentDirectory"):
                if data.get(key) is not None:
                    metadata[key] = data[key]
        elif event_id == 3:
            category = "network"
            event_action = "network_connect"
            severity = "low"
            src_ip = _clean_str(data.get("SourceIp"))
            src_port = _to_port(data.get("SourcePort"))
            dst_ip = _clean_str(data.get("DestinationIp"))
            dst_port = _to_port(data.get("DestinationPort"))
            protocol = _normalize_protocol(data.get("Protocol"))
            service = _clean_str(data.get("DestinationPortName"))
            user = _clean_str(data.get("User"))
            process_name = _clean_str(data.get("Image"))
            for key in ("Initiated", "DestinationHostname", "ProcessId"):
                if data.get(key) is not None:
                    metadata[key] = data[key]
        elif event_id == 11:
            category = "file"
            event_action = "file_create"
            severity = "low"
            user = _clean_str(data.get("User"))
            process_name = _clean_str(data.get("Image"))
            for key in ("TargetFilename", "CreationUtcTime", "ProcessId"):
                if data.get(key) is not None:
                    metadata[key] = data[key]
        elif event_id == 22:
            category = "dns"
            event_action = "dns_query"
            severity = "low"
            user = _clean_str(data.get("User"))
            process_name = _clean_str(data.get("Image"))
            protocol = "DNS"
            service = "DNS"
            for key in ("QueryName", "QueryStatus", "QueryResults", "ProcessId"):
                if data.get(key) is not None:
                    metadata[key] = data[key]
        else:
            raise LogParseError(f"Unsupported Windows Sysmon EventID: {event_id}")

    return NormalizedEvent(
        timestamp=timestamp,
        source_type=source_type,
        host=host,
        event_category=category,
        event_action=event_action,
        severity=severity,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=protocol,
        service=service,
        user=user,
        process_name=process_name,
        process_cmd=process_cmd,
        parent_process=parent_process,
        raw_log=raw,
        metadata=metadata,
    )


def parse_linux_syslog_line(line: str, default_year: int | None = None) -> NormalizedEvent:
    """Normalize a single Linux syslog / auth.log line."""
    raw = line.rstrip("\r\n")
    if not raw.strip():
        raise LogParseError("Empty Linux syslog line")

    iso_match = _LINUX_ISO_RE.match(raw)
    if iso_match:
        timestamp = _parse_iso_to_utc(iso_match.group("timestamp")) or utc_now_iso()
        host = iso_match.group("host")
        tag = iso_match.group("tag")
        pid = _to_int(iso_match.group("pid"))
        message = iso_match.group("message").strip()
    else:
        rfc_match = _LINUX_RFC3164_RE.match(raw)
        if not rfc_match:
            raise LogParseError(f"Line does not match Linux syslog format: {raw[:80]!r}")
        month = _MONTH_MAP[rfc_match.group("month")]
        day = int(rfc_match.group("day"))
        hour, minute, second = (int(part) for part in rfc_match.group("time").split(":"))
        year = default_year if default_year is not None else datetime.now(timezone.utc).year
        try:
            dt = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
        except ValueError as exc:
            raise LogParseError(f"Invalid syslog date in line: {exc}") from exc
        timestamp = dt.isoformat().replace("+00:00", "Z")
        host = rfc_match.group("host")
        tag = rfc_match.group("tag")
        pid = _to_int(rfc_match.group("pid"))
        message = rfc_match.group("message").strip()

    category: EventCategory = "system"
    event_action = "syslog_message"
    severity: Severity = "low"
    src_ip: str | None = None
    src_port: int | None = None
    protocol: str | None = None
    service: str | None = tag
    user: str | None = None
    process_name: str | None = tag
    process_cmd: str | None = None
    metadata: dict[str, Any] = {"message": message}
    if pid is not None:
        metadata["pid"] = pid

    tag_lower = tag.lower()
    if tag_lower == "sshd":
        service = "ssh"
        protocol = "TCP"
        auth_match = _SSH_AUTH_RE.match(message)
        if auth_match:
            category = "authentication"
            outcome = auth_match.group("outcome").lower()
            event_action = f"ssh_login_{'success' if outcome == 'accepted' else 'failure'}"
            severity = "low" if outcome == "accepted" else "medium"
            user = _clean_str(auth_match.group("user"))
            src_ip = _clean_str(auth_match.group("src_ip"))
            src_port = _to_port(auth_match.group("src_port"))
            metadata["auth_method"] = auth_match.group("method")
            if auth_match.group("invalid"):
                metadata["invalid_user"] = True
        else:
            invalid_match = _SSH_INVALID_USER_RE.match(message)
            if invalid_match:
                category = "authentication"
                event_action = "ssh_invalid_user"
                severity = "medium"
                user = _clean_str(invalid_match.group("user"))
                src_ip = _clean_str(invalid_match.group("src_ip"))
                src_port = _to_port(invalid_match.group("src_port"))
    elif tag_lower == "sudo":
        sudo_match = _SUDO_RE.match(message)
        if sudo_match:
            category = "process"
            event_action = "sudo_command"
            severity = "low"
            user = _clean_str(sudo_match.group("user"))
            process_cmd = _clean_str(sudo_match.group("command"))
            for key in ("tty", "pwd", "target_user", "note"):
                val = _clean_str(sudo_match.group(key))
                if val is not None:
                    metadata[key] = val

    return NormalizedEvent(
        timestamp=timestamp,
        source_type="linux_syslog",
        host=host,
        event_category=category,
        event_action=event_action,
        severity=severity,
        src_ip=src_ip,
        src_port=src_port,
        protocol=protocol,
        service=service,
        user=user,
        process_name=process_name,
        process_cmd=process_cmd,
        raw_log=raw,
        metadata=metadata,
    )


def normalize_line(
    line: str,
    source_hint: str = "auto",
    default_year: int | None = None,
) -> NormalizedEvent:
    """Parse a single raw log line into a validated NormalizedEvent."""
    stripped = line.strip()
    if not stripped:
        raise LogParseError("Blank log line")

    if source_hint == "fortigate":
        return parse_fortigate_line(stripped)
    if source_hint in {"windows_sysmon", "windows_security", "windows_json"}:
        hint = "auto" if source_hint == "windows_json" else source_hint
        return parse_windows_json_line(stripped, source_hint=hint)
    if source_hint == "linux_syslog":
        return parse_linux_syslog_line(stripped, default_year=default_year)
    if source_hint != "auto":
        raise ValueError(f"Unsupported source_hint: {source_hint!r}")

    if stripped.startswith("{"):
        return parse_windows_json_line(stripped, source_hint="auto")

    no_pri = _SYSLOG_PRI_RE.sub("", stripped)
    if "date=" in no_pri and ("logid=" in no_pri or "devname=" in no_pri or "type=" in no_pri):
        return parse_fortigate_line(stripped)

    return parse_linux_syslog_line(stripped, default_year=default_year)


def record_parse_error(errors_path: Path, raw_line: str, reason: str) -> None:
    """Append a malformed/skipped log line record without crashing ingestion."""
    errors_path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "timestamp": utc_now_iso(),
        "reason": reason,
        "raw_log": raw_line.rstrip("\r\n"),
    }
    with errors_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")


def normalize_stream(
    stream: TextIO,
    output_path: Path,
    errors_path: Path,
    source_hint: str = "auto",
    default_year: int | None = None,
) -> tuple[int, int]:
    """Normalize lines from a text stream; return (parsed_count, error_count)."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    parsed_count = 0
    error_count = 0

    with output_path.open("a", encoding="utf-8") as out_handle:
        for line in stream:
            if not line.strip():
                continue
            try:
                event = normalize_line(line, source_hint=source_hint, default_year=default_year)
            except (LogParseError, ValueError) as exc:
                error_count += 1
                record_parse_error(errors_path, line, str(exc))
                logger.warning("Skipped malformed log line: %s", exc)
                continue
            out_handle.write(event.model_dump_json() + "\n")
            parsed_count += 1

    return parsed_count, error_count


def normalize_file(
    input_path: Path,
    output_path: Path,
    errors_path: Path,
    source_hint: str = "auto",
    default_year: int | None = None,
) -> tuple[int, int]:
    """Normalize all lines from a log file into JSONL."""
    with input_path.open("r", encoding="utf-8", errors="replace") as in_handle:
        return normalize_stream(
            in_handle,
            output_path=output_path,
            errors_path=errors_path,
            source_hint=source_hint,
            default_year=default_year,
        )


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Multi-source SOC log normalizer")
    parser.add_argument("--input", required=True, type=Path, help="Path to raw input log file")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/normalized_events.jsonl"),
        help="Destination JSONL path (default: data/normalized_events.jsonl)",
    )
    parser.add_argument(
        "--errors",
        type=Path,
        default=Path("data/parse_errors.log"),
        help="Path to record skipped/malformed lines (default: data/parse_errors.log)",
    )
    parser.add_argument(
        "--source",
        choices=("auto", "fortigate", "windows_json", "windows_sysmon", "windows_security", "linux_syslog"),
        default="auto",
        help="Input log format hint (default: auto)",
    )
    parser.add_argument(
        "--default-year",
        type=int,
        default=None,
        help="Year assumed for RFC 3164 Linux syslog lines without a year",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    args = _build_cli_parser().parse_args(argv)
    parsed, errors = normalize_file(
        input_path=args.input,
        output_path=args.output,
        errors_path=args.errors,
        source_hint=args.source,
        default_year=args.default_year,
    )
    logger.info("Normalization complete: parsed=%d skipped=%d output=%s", parsed, errors, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
