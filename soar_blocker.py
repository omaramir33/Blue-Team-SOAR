"""Automated FortiGate 7.6 SOAR blocker with allowlist guardrails and audit logging.

IMPORTANT:
- Never creates, deletes, or reorders firewall policies (Evaluation license cap: 3).
- Always uses `append member` (never `set member`) and `unselect member` on rollback.
- Never removes the placeholder address object (`SOC_Blocklist_IP`).
- Never embeds `#` comments in generated FortiOS CLI commands.
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import time
from pathlib import Path
from typing import Any, Protocol

import paramiko
from pydantic import ValidationError

from src.config import Allowlist, Settings, load_allowlist
from src.schemas import Alert, SoarActionRecord, validate_strict_ipv4

logger = logging.getLogger(__name__)

FORTIOS_ERROR_PATTERNS: tuple[str, ...] = (
    "command fail",
    "unknown action",
    "object check operator error",
)

_SAFE_FORTIOS_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,79}$")
_SAFE_COMMENT_CHARS_RE = re.compile(r"[^A-Za-z0-9_.\-:/ ]+")
_PROMPT_RE = re.compile(r"[\r\n][^\r\n]{1,64}\s*[#$]\s*$")
_MEMBER_LINE_RE = re.compile(r"\bset\s+member\s+(.+)$", re.MULTILINE)
_QUOTED_TOKEN_RE = re.compile(r'"([^"]+)"')
_PLACEHOLDER_IP_STR = "203.0.113.100"


class FortiGateCommandError(RuntimeError):
    """Raised when FortiOS returns a CLI error or SSH execution fails."""


class CommandRunner(Protocol):
    """Minimal SSH command execution protocol (mockable in unit tests)."""

    def run_commands(self, commands: list[str]) -> str: ...

    def close(self) -> None: ...


def build_object_name(ipv4: str) -> str:
    """Return canonical FortiGate address object name `SOAR_BLK_<ip_underscores>`."""
    canonical = validate_strict_ipv4(ipv4)
    return f"SOAR_BLK_{canonical.replace('.', '_')}"


def _validate_fortios_name(name: str, label: str) -> str:
    if not _SAFE_FORTIOS_NAME_RE.fullmatch(name):
        raise ValueError(f"Unsafe FortiOS {label} name: {name!r}")
    return name


def _sanitize_alert_id_for_comment(alert_id: str) -> str:
    cleaned = _SAFE_COMMENT_CHARS_RE.sub("_", alert_id).strip()
    return (cleaned or "manual")[:64]


def assert_no_hash_comments(commands: list[str]) -> None:
    """Guardrail: FortiOS CLI rejects `#` comments as syntax errors."""
    for cmd in commands:
        if "#" in cmd:
            raise ValueError(f"FortiOS CLI command must not contain '#': {cmd!r}")


def detect_fortios_error(output: str) -> str | None:
    """Return matched FortiOS error phrase if present in CLI response, else None."""
    lowered = output.lower()
    for pattern in FORTIOS_ERROR_PATTERNS:
        if pattern in lowered:
            return pattern
    return None


def parse_addrgrp_members(show_output: str) -> set[str]:
    """Extract exact quoted member names from `show firewall addrgrp <group>` output."""
    members: set[str] = set()
    for match in _MEMBER_LINE_RE.finditer(show_output):
        raw_members = match.group(1)
        for token in _QUOTED_TOKEN_RE.findall(raw_members):
            members.add(token)
    return members


def is_member_present(show_output: str, member_name: str) -> bool:
    """Return True if exact member_name appears in the group's `set member` list."""
    return member_name in parse_addrgrp_members(show_output)


def build_block_commands(
    target_ip: str,
    alert_id: str,
    blocklist_group: str = "SOC_Blocklist",
) -> list[str]:
    """Build exact FortiOS 7.6 CLI sequence to create object, append to group, clear sessions, verify."""
    canonical_ip = validate_strict_ipv4(target_ip)
    group = _validate_fortios_name(blocklist_group, "address group")
    obj_name = build_object_name(canonical_ip)
    safe_alert_id = _sanitize_alert_id_for_comment(alert_id)

    commands = [
        "config firewall address",
        f'    edit "{obj_name}"',
        f"        set subnet {canonical_ip} 255.255.255.255",
        f'        set comment "Auto-blocked by SOAR alert {safe_alert_id}"',
        "    next",
        "end",
        "config firewall addrgrp",
        f'    edit "{group}"',
        f'        append member "{obj_name}"',
        "    next",
        "end",
        "diagnose sys session filter clear",
        f"diagnose sys session filter dst {canonical_ip}",
        "diagnose sys session clear",
        "diagnose sys session filter clear",
        f"show firewall addrgrp {group}",
    ]
    assert_no_hash_comments(commands)
    return commands


def build_unblock_commands(
    target_ip: str,
    blocklist_group: str = "SOC_Blocklist",
    delete_object: bool = True,
) -> list[str]:
    """Build exact FortiOS 7.6 CLI sequence to unselect member and optionally delete object."""
    canonical_ip = validate_strict_ipv4(target_ip)
    group = _validate_fortios_name(blocklist_group, "address group")
    obj_name = build_object_name(canonical_ip)

    commands = [
        "config firewall addrgrp",
        f'    edit "{group}"',
        f'        unselect member "{obj_name}"',
        "    next",
        "end",
    ]
    if delete_object:
        commands.extend(
            [
                "config firewall address",
                f'    delete "{obj_name}"',
                "end",
            ]
        )
    commands.append(f"show firewall addrgrp {group}")
    assert_no_hash_comments(commands)
    return commands


def _format_excerpt(text: str, limit: int = 500) -> str:
    compact = text.strip()
    if len(compact) <= limit:
        return compact
    return compact[:limit] + "...[truncated]"


class FortiGateSSHClient:
    """Paramiko SSH client tuned for FortiOS 7.6 interactive CLI sessions."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._client: paramiko.SSHClient | None = None
        self._channel: paramiko.Channel | None = None

    def connect(self) -> None:
        """Connect with retries and exponential backoff."""
        if not self.settings.fortigate_password:
            raise FortiGateCommandError(
                "FORTIGATE_PASSWORD is empty; configure credentials in .env before running live mode"
            )

        last_exc: Exception | None = None
        for attempt in range(1, max(1, self.settings.ssh_retries) + 1):
            client = paramiko.SSHClient()
            try:
                if self.settings.fortigate_known_hosts is not None:
                    client.load_host_keys(str(self.settings.fortigate_known_hosts))
                    client.set_missing_host_key_policy(paramiko.RejectPolicy())
                else:
                    # Isolated lab default; set FORTIGATE_KNOWN_HOSTS to enforce strict verification.
                    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

                client.connect(
                    hostname=self.settings.fortigate_host,
                    port=self.settings.fortigate_port,
                    username=self.settings.fortigate_user,
                    password=self.settings.fortigate_password,
                    timeout=self.settings.ssh_timeout,
                    banner_timeout=self.settings.ssh_timeout,
                    auth_timeout=self.settings.ssh_timeout,
                    look_for_keys=False,
                    allow_agent=False,
                )
                channel = client.invoke_shell(width=240, height=1000)
                channel.settimeout(self.settings.ssh_timeout)
                self._client = client
                self._channel = channel
                self._drain_until_idle(max_wait=2.0, idle_wait=0.3)
                logger.info(
                    "Connected to FortiGate SSH %s:%d as %s",
                    self.settings.fortigate_host,
                    self.settings.fortigate_port,
                    self.settings.fortigate_user,
                )
                return
            except Exception as exc:
                client.close()
                last_exc = exc
                if attempt < self.settings.ssh_retries:
                    delay = self.settings.ssh_retry_delay * (2 ** (attempt - 1))
                    logger.warning(
                        "SSH connection attempt %d/%d failed (%s); retrying in %.1fs",
                        attempt,
                        self.settings.ssh_retries,
                        exc,
                        delay,
                    )
                    time.sleep(delay)

        raise FortiGateCommandError(
            f"Failed to connect to FortiGate {self.settings.fortigate_host}:{self.settings.fortigate_port} "
            f"after {self.settings.ssh_retries} attempts: {last_exc}"
        )

    def _drain_until_idle(self, max_wait: float, idle_wait: float = 0.25) -> str:
        assert self._channel is not None
        chunks: list[str] = []
        start = time.monotonic()
        last_data = start
        while time.monotonic() - start < max_wait:
            if self._channel.recv_ready():
                data = self._channel.recv(65535).decode("utf-8", errors="replace")
                if "--More--" in data:
                    self._channel.send(" ")
                chunks.append(data)
                last_data = time.monotonic()
                combined = "".join(chunks)
                if _PROMPT_RE.search(combined):
                    break
            else:
                if chunks and (time.monotonic() - last_data >= idle_wait):
                    break
                time.sleep(0.05)
        return "".join(chunks)

    def run_commands(self, commands: list[str]) -> str:
        """Send commands line-by-line over the interactive shell and collect output."""
        assert_no_hash_comments(commands)
        if self._channel is None:
            self.connect()
        assert self._channel is not None

        outputs: list[str] = []
        for cmd in commands:
            self._channel.send(cmd + "\n")
            chunk = self._drain_until_idle(max_wait=self.settings.ssh_timeout, idle_wait=0.35)
            outputs.append(chunk)
            matched_error = detect_fortios_error(chunk)
            if matched_error:
                raise FortiGateCommandError(
                    f"FortiOS reported {matched_error!r} for command {cmd!r}: {_format_excerpt(chunk)}"
                )
        return "\n".join(outputs)

    def close(self) -> None:
        if self._channel is not None:
            try:
                self._channel.close()
            finally:
                self._channel = None
        if self._client is not None:
            try:
                self._client.close()
            finally:
                self._client = None


class FortiGateSoarBlocker:
    """Enforces IP blocks and rollbacks against FortiGate with hard safety guardrails."""

    def __init__(
        self,
        settings: Settings,
        allowlist: Allowlist | None = None,
        dry_run: bool | None = None,
        audit_log_path: Path | None = None,
        runner: CommandRunner | None = None,
    ) -> None:
        self.settings = settings
        self.allowlist = allowlist if allowlist is not None else load_allowlist(settings.allowlist_path)
        self.dry_run = settings.dry_run if dry_run is None else dry_run
        self.audit_log_path = audit_log_path or settings.soar_actions_path
        self._runner = runner
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)

    def _get_runner(self) -> tuple[CommandRunner, bool]:
        if self._runner is not None:
            return self._runner, False
        return FortiGateSSHClient(self.settings), True

    def _append_audit(self, record: SoarActionRecord) -> None:
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_log_path.open("a", encoding="utf-8") as handle:
            handle.write(record.model_dump_json() + "\n")

    def block_ip(
        self,
        raw_ip: str,
        alert_id: str = "manual",
        reason: str | None = None,
    ) -> SoarActionRecord:
        """Block an attacker IPv4 address using FortiOS 7.6 address group + session clear."""
        try:
            canonical_ip = validate_strict_ipv4(raw_ip)
        except ValueError as exc:
            record = SoarActionRecord(
                alert_id=alert_id,
                target_ip=str(raw_ip),
                action="block_ip",
                status="invalid_ip",
                dry_run=self.dry_run,
                error=str(exc),
            )
            self._append_audit(record)
            logger.error("Rejected invalid IPv4 for alert %s: %s", alert_id, exc)
            return record

        allow_reason = self.allowlist.match_reason(canonical_ip)
        if allow_reason is not None:
            record = SoarActionRecord(
                alert_id=alert_id,
                target_ip=canonical_ip,
                action="block_ip",
                status="skipped_allowlist",
                dry_run=self.dry_run,
                object_name=build_object_name(canonical_ip),
                error=f"Protected by {allow_reason}",
            )
            self._append_audit(record)
            logger.warning("Refused to block allowlisted IP %s (%s)", canonical_ip, allow_reason)
            return record

        obj_name = build_object_name(canonical_ip)
        group = _validate_fortios_name(self.settings.fortigate_blocklist_group, "address group")
        check_cmd = [f"show firewall addrgrp {group}"]
        block_cmds = build_block_commands(canonical_ip, alert_id=alert_id, blocklist_group=group)

        if self.dry_run:
            all_cmds = check_cmd + block_cmds
            print(f"[DRY-RUN] Block {canonical_ip} (alert={alert_id}{f', reason={reason}' if reason else ''}):")
            for cmd in all_cmds:
                print(cmd)
            record = SoarActionRecord(
                alert_id=alert_id,
                target_ip=canonical_ip,
                action="block_ip",
                status="dry_run",
                dry_run=True,
                object_name=obj_name,
                commands=all_cmds,
                cli_response_excerpt="dry-run: no SSH connection made",
            )
            self._append_audit(record)
            return record

        runner, should_close = self._get_runner()
        try:
            show_out = runner.run_commands(check_cmd)
            if is_member_present(show_out, obj_name):
                record = SoarActionRecord(
                    alert_id=alert_id,
                    target_ip=canonical_ip,
                    action="block_ip",
                    status="already_blocked",
                    dry_run=False,
                    object_name=obj_name,
                    commands=check_cmd,
                    cli_response_excerpt=_format_excerpt(show_out),
                )
                self._append_audit(record)
                logger.info("IP %s (%s) already present in %s; skipping", canonical_ip, obj_name, group)
                return record

            session_clear_started = False
            try:
                object_cmds = block_cmds[:11]
                session_cmds = block_cmds[11:15]
                verify_cmds = block_cmds[15:]

                resp_obj = runner.run_commands(object_cmds)
                session_clear_started = True
                resp_sess = runner.run_commands(session_cmds)
                session_clear_started = False
                resp_verify = runner.run_commands(verify_cmds)
                combined = "\n".join((resp_obj, resp_sess, resp_verify))
            except Exception:
                if session_clear_started:
                    # Always clear any leftover session filter if clearing failed midway.
                    try:
                        runner.run_commands(["diagnose sys session filter clear"])
                    except Exception:
                        logger.warning("Cleanup session filter clear also failed", exc_info=True)
                raise

            record = SoarActionRecord(
                alert_id=alert_id,
                target_ip=canonical_ip,
                action="block_ip",
                status="blocked",
                dry_run=False,
                object_name=obj_name,
                commands=check_cmd + block_cmds,
                cli_response_excerpt=_format_excerpt(combined),
            )
            self._append_audit(record)
            logger.info("Blocked %s (%s) in %s", canonical_ip, obj_name, group)
            return record
        except Exception as exc:
            record = SoarActionRecord(
                alert_id=alert_id,
                target_ip=canonical_ip,
                action="block_ip",
                status="error",
                dry_run=False,
                object_name=obj_name,
                commands=check_cmd + block_cmds,
                error=str(exc),
            )
            self._append_audit(record)
            logger.error("Failed to block %s: %s", canonical_ip, exc)
            return record
        finally:
            if should_close:
                runner.close()

    def unblock_ip(
        self,
        raw_ip: str,
        alert_id: str = "manual-unblock",
        delete_object: bool = True,
    ) -> SoarActionRecord:
        """Remove an IP address object from the blocklist group (never touches placeholder)."""
        try:
            canonical_ip = validate_strict_ipv4(raw_ip)
        except ValueError as exc:
            record = SoarActionRecord(
                alert_id=alert_id,
                target_ip=str(raw_ip),
                action="unblock_ip",
                status="invalid_ip",
                dry_run=self.dry_run,
                error=str(exc),
            )
            self._append_audit(record)
            logger.error("Rejected invalid IPv4 for unblock: %s", exc)
            return record

        obj_name = build_object_name(canonical_ip)
        placeholder = self.settings.fortigate_placeholder_member
        if canonical_ip == _PLACEHOLDER_IP_STR or obj_name == placeholder:
            record = SoarActionRecord(
                alert_id=alert_id,
                target_ip=canonical_ip,
                action="unblock_ip",
                status="skipped_protected_member",
                dry_run=self.dry_run,
                object_name=obj_name,
                error=f"Refused to remove placeholder member {placeholder}",
            )
            self._append_audit(record)
            logger.warning("Refused to remove placeholder member %s (%s)", placeholder, canonical_ip)
            return record

        group = _validate_fortios_name(self.settings.fortigate_blocklist_group, "address group")
        check_cmd = [f"show firewall addrgrp {group}"]
        unblock_cmds = build_unblock_commands(
            canonical_ip,
            blocklist_group=group,
            delete_object=delete_object,
        )

        if self.dry_run:
            all_cmds = check_cmd + unblock_cmds
            print(f"[DRY-RUN] Unblock {canonical_ip} (delete_object={delete_object}):")
            for cmd in all_cmds:
                print(cmd)
            record = SoarActionRecord(
                alert_id=alert_id,
                target_ip=canonical_ip,
                action="unblock_ip",
                status="dry_run",
                dry_run=True,
                object_name=obj_name,
                commands=all_cmds,
                cli_response_excerpt="dry-run: no SSH connection made",
            )
            self._append_audit(record)
            return record

        runner, should_close = self._get_runner()
        try:
            show_out = runner.run_commands(check_cmd)
            if not is_member_present(show_out, obj_name):
                record = SoarActionRecord(
                    alert_id=alert_id,
                    target_ip=canonical_ip,
                    action="unblock_ip",
                    status="not_blocked",
                    dry_run=False,
                    object_name=obj_name,
                    commands=check_cmd,
                    cli_response_excerpt=_format_excerpt(show_out),
                )
                self._append_audit(record)
                logger.info("IP %s (%s) not present in %s; skipping unblock", canonical_ip, obj_name, group)
                return record

            response = runner.run_commands(unblock_cmds)
            record = SoarActionRecord(
                alert_id=alert_id,
                target_ip=canonical_ip,
                action="unblock_ip",
                status="unblocked",
                dry_run=False,
                object_name=obj_name,
                commands=check_cmd + unblock_cmds,
                cli_response_excerpt=_format_excerpt(response),
            )
            self._append_audit(record)
            logger.info("Unblocked %s (%s) from %s", canonical_ip, obj_name, group)
            return record
        except Exception as exc:
            record = SoarActionRecord(
                alert_id=alert_id,
                target_ip=canonical_ip,
                action="unblock_ip",
                status="error",
                dry_run=False,
                object_name=obj_name,
                commands=check_cmd + unblock_cmds,
                error=str(exc),
            )
            self._append_audit(record)
            logger.error("Failed to unblock %s: %s", canonical_ip, exc)
            return record
        finally:
            if should_close:
                runner.close()

    def process_alert_line(self, line: str) -> SoarActionRecord | None:
        """Validate a single JSONL line from alerts.jsonl and enforce if `block_ip`."""
        stripped = line.strip()
        if not stripped:
            return None

        try:
            payload: Any = json.loads(stripped)
            alert = Alert.model_validate(payload)
        except (json.JSONDecodeError, ValidationError) as exc:
            logger.error("Invalid alert JSONL line skipped: %s", exc)
            record = SoarActionRecord(
                alert_id="invalid-alert",
                target_ip="unknown",
                action="parse_alert",
                status="invalid_ip" if "IPv4" in str(exc) else "error",
                dry_run=self.dry_run,
                error=str(exc),
            )
            self._append_audit(record)
            return record

        if alert.recommended_action != "block_ip":
            record = SoarActionRecord(
                alert_id=alert.alert_id,
                target_ip=alert.target_ip_to_block,
                action=alert.recommended_action,
                status="skipped_alert_only",
                dry_run=self.dry_run,
                cli_response_excerpt=alert.reason or "recommended_action=alert_only",
            )
            self._append_audit(record)
            logger.info("Alert %s marked alert_only; no firewall change taken", alert.alert_id)
            return record

        return self.block_ip(
            raw_ip=alert.target_ip_to_block,
            alert_id=alert.alert_id,
            reason=alert.reason,
        )

    def process_alerts_file(self, alerts_path: Path) -> list[SoarActionRecord]:
        """Batch-process all lines in an alerts JSONL file."""
        records: list[SoarActionRecord] = []
        with alerts_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                result = self.process_alert_line(line)
                if result is not None:
                    records.append(result)
        return records

    def watch_alerts_file(
        self,
        alerts_path: Path,
        poll_interval: float = 1.0,
        start_at_end: bool = False,
    ) -> None:
        """Continuously tail alerts JSONL file, handling truncation and partial writes."""
        alerts_path.parent.mkdir(parents=True, exist_ok=True)
        if not alerts_path.exists():
            alerts_path.touch()

        offset = alerts_path.stat().st_size if start_at_end else 0
        logger.info("Watching alerts file %s (offset=%d, dry_run=%s)", alerts_path, offset, self.dry_run)

        try:
            while True:
                if not alerts_path.exists():
                    time.sleep(poll_interval)
                    continue
                size = alerts_path.stat().st_size
                if size < offset:
                    logger.info("Alerts file rotated/truncated; resetting offset to 0")
                    offset = 0
                if size > offset:
                    with alerts_path.open("r", encoding="utf-8", errors="replace") as handle:
                        handle.seek(offset)
                        while True:
                            pos = handle.tell()
                            line = handle.readline()
                            if not line:
                                break
                            if not line.endswith("\n"):
                                # Wait for writer to finish flushing partial line.
                                offset = pos
                                break
                            offset = handle.tell()
                            self.process_alert_line(line)
                time.sleep(poll_interval)
        except KeyboardInterrupt:
            logger.info("Stopping alerts watcher")


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="FortiGate 7.6 SOAR blocker")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--block-ip", help="Single-shot block for an IPv4 address")
    mode.add_argument("--unblock", help="Single-shot unblock/rollback for an IPv4 address")
    mode.add_argument("--alerts-file", type=Path, help="Batch-process alerts JSONL file")
    mode.add_argument("--watch", action="store_true", help="Continuously tail alerts JSONL file")

    parser.add_argument("--watch-path", type=Path, default=None, help="Override path for --watch")
    parser.add_argument("--alert-id", default="manual", help="Alert ID tag for single-shot --block-ip")
    parser.add_argument("--reason", default=None, help="Optional reason note for single-shot --block-ip")
    parser.add_argument(
        "--keep-object",
        action="store_true",
        help="On --unblock, remove from group but keep the firewall address object",
    )
    parser.add_argument("--audit-log", type=Path, default=None, help="Audit JSONL output path")
    parser.add_argument("--allowlist", type=Path, default=None, help="Override allowlist YAML path")
    parser.add_argument("--poll-interval", type=float, default=1.0, help="Watch poll interval in seconds")
    parser.add_argument(
        "--start-at-end",
        action="store_true",
        help="When using --watch, only process alerts appended after startup",
    )
    run_mode = parser.add_mutually_exclusive_group()
    run_mode.add_argument("--dry-run", action="store_true", help="Print CLI commands without connecting")
    run_mode.add_argument("--live", action="store_true", help="Execute commands over SSH (overrides DRY_RUN)")
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = Settings.from_env()
    args = _build_cli_parser().parse_args(argv)

    if args.dry_run:
        dry_run = True
    elif args.live:
        dry_run = False
    else:
        dry_run = settings.dry_run

    allowlist = load_allowlist(args.allowlist or settings.allowlist_path)
    blocker = FortiGateSoarBlocker(
        settings=settings,
        allowlist=allowlist,
        dry_run=dry_run,
        audit_log_path=args.audit_log or settings.soar_actions_path,
    )

    if args.block_ip is not None:
        record = blocker.block_ip(args.block_ip, alert_id=args.alert_id, reason=args.reason)
        return 0 if record.status in {"blocked", "already_blocked", "dry_run"} else 1

    if args.unblock is not None:
        record = blocker.unblock_ip(
            args.unblock,
            alert_id=args.alert_id,
            delete_object=not args.keep_object,
        )
        return 0 if record.status in {"unblocked", "not_blocked", "dry_run"} else 1

    if args.alerts_file is not None:
        records = blocker.process_alerts_file(args.alerts_file)
        logger.info("Processed %d alert entries from %s", len(records), args.alerts_file)
        return 0

    watch_target = args.watch_path or settings.alerts_path
    blocker.watch_alerts_file(
        watch_target,
        poll_interval=args.poll_interval,
        start_at_end=args.start_at_end,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
