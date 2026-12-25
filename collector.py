"""Lightweight UDP 514 Syslog collector with live and offline normalization."""

from __future__ import annotations

import argparse
import logging
import socketserver
import threading
from pathlib import Path

from src.config import Settings
from src.normalizer import LogParseError, normalize_file, normalize_line, record_parse_error

logger = logging.getLogger(__name__)


class SyslogIngestionPipeline:
    """Thread-safe writer for raw syslog lines and normalized JSONL events."""

    def __init__(
        self,
        raw_log_path: Path,
        normalized_events_path: Path,
        parse_errors_path: Path,
        normalize_enabled: bool = True,
        source_hint: str = "fortigate",
    ) -> None:
        self.raw_log_path = raw_log_path
        self.normalized_events_path = normalized_events_path
        self.parse_errors_path = parse_errors_path
        self.normalize_enabled = normalize_enabled
        self.source_hint = source_hint
        self._lock = threading.Lock()
        self.raw_count = 0
        self.parsed_count = 0
        self.error_count = 0

        self.raw_log_path.parent.mkdir(parents=True, exist_ok=True)
        if self.normalize_enabled:
            self.normalized_events_path.parent.mkdir(parents=True, exist_ok=True)
            self.parse_errors_path.parent.mkdir(parents=True, exist_ok=True)

    def handle_datagram(self, payload: bytes, client_ip: str = "") -> None:
        """Persist raw datagram lines and optionally normalize each line."""
        text = payload.decode("utf-8", errors="replace")
        lines = [ln for ln in text.splitlines() if ln.strip()]
        if not lines:
            return

        with self._lock:
            with self.raw_log_path.open("a", encoding="utf-8") as raw_handle:
                for line in lines:
                    raw_handle.write(line + "\n")
                    self.raw_count += 1

            if not self.normalize_enabled:
                return

            with self.normalized_events_path.open("a", encoding="utf-8") as out_handle:
                for line in lines:
                    try:
                        event = normalize_line(line, source_hint=self.source_hint)
                    except (LogParseError, ValueError) as exc:
                        self.error_count += 1
                        detail = f"{exc} (src={client_ip})" if client_ip else str(exc)
                        record_parse_error(self.parse_errors_path, line, detail)
                        logger.warning("Malformed syslog datagram from %s: %s", client_ip or "unknown", exc)
                        continue
                    out_handle.write(event.model_dump_json() + "\n")
                    self.parsed_count += 1


class SyslogUDPServer(socketserver.ThreadingUDPServer):
    """Threading UDP server carrying a reference to the ingestion pipeline."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        pipeline: SyslogIngestionPipeline,
    ) -> None:
        self.pipeline = pipeline
        super().__init__(server_address, _SyslogUDPHandler)


class _SyslogUDPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data: bytes = self.request[0]
        client_ip = str(self.client_address[0])
        server = self.server
        assert isinstance(server, SyslogUDPServer)
        server.pipeline.handle_datagram(data, client_ip=client_ip)


def create_syslog_server(
    host: str,
    port: int,
    pipeline: SyslogIngestionPipeline,
) -> SyslogUDPServer:
    """Create a configured UDP syslog server (pass port=0 in tests for ephemeral port)."""
    return SyslogUDPServer((host, port), pipeline)


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="UDP 514 FortiGate syslog collector & batch normalizer")
    parser.add_argument("--host", default=None, help="Bind address (default from SYSLOG_BIND_HOST)")
    parser.add_argument("--port", type=int, default=None, help="UDP bind port (default from SYSLOG_BIND_PORT)")
    parser.add_argument("--raw-log", type=Path, default=None, help="Raw syslog output path")
    parser.add_argument("--output", type=Path, default=None, help="Normalized JSONL output path")
    parser.add_argument("--errors", type=Path, default=None, help="Parse errors output path")
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Offline/batch mode: normalize an existing log file instead of binding UDP",
    )
    parser.add_argument(
        "--source",
        choices=("auto", "fortigate", "windows_json", "windows_sysmon", "windows_security", "linux_syslog"),
        default="fortigate",
        help="Source format hint (default: fortigate for UDP listener)",
    )
    parser.add_argument(
        "--no-normalize",
        action="store_true",
        help="Only record raw syslog messages without normalizing inline",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = Settings.from_env()
    args = _build_cli_parser().parse_args(argv)

    raw_log = args.raw_log or settings.raw_syslog_path
    output = args.output or settings.normalized_events_path
    errors = args.errors or settings.parse_errors_path

    if args.input is not None:
        parsed, skipped = normalize_file(
            input_path=args.input,
            output_path=output,
            errors_path=errors,
            source_hint=args.source,
        )
        logger.info("Batch mode finished: parsed=%d skipped=%d output=%s", parsed, skipped, output)
        return 0

    host = args.host or settings.syslog_bind_host
    port = args.port if args.port is not None else settings.syslog_bind_port

    pipeline = SyslogIngestionPipeline(
        raw_log_path=raw_log,
        normalized_events_path=output,
        parse_errors_path=errors,
        normalize_enabled=not args.no_normalize,
        source_hint=args.source,
    )
    with create_syslog_server(host, port, pipeline) as server:
        logger.info(
            "Listening for UDP syslog on %s:%d (raw=%s, normalized=%s)",
            host,
            port,
            raw_log,
            output if not args.no_normalize else "disabled",
        )
        try:
            server.serve_forever(poll_interval=0.5)
        except KeyboardInterrupt:
            logger.info("Shutting down syslog collector")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
