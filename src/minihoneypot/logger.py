"""Structured event logging (JSON Lines) and the terminal interface.

Two outputs, two audiences:

* **JSON Lines file** - one JSON object per line, for machines (the
  reporter, ``jq``, a SIEM). Appending one line per event means a crash
  can corrupt at most the final line, and the reporter skips bad lines.
* **Terminal** - short, coloured, human-readable status lines.

Only an allow-listed set of fields can ever be written to the file, and
there is no password field. This does not stop a person from typing a
password *as* their username, so logs are still potentially sensitive.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from .sanitize import safe_for_terminal

SCHEMA_VERSION = 1

# Event types written to the JSONL file.
EVENT_SERVER_STARTED = "server_started"
EVENT_SERVER_STOPPED = "server_stopped"
EVENT_CONNECTION_OPENED = "connection_opened"
EVENT_USERNAME_ATTEMPT = "username_attempt"
EVENT_REPEATED_ACTIVITY = "repeated_activity"
EVENT_RATE_LIMITED = "rate_limited"
EVENT_CAPACITY_REJECTED = "capacity_rejected"
EVENT_CONNECTION_TIMEOUT = "connection_timeout"
EVENT_CONNECTION_ERROR = "connection_error"
EVENT_CONNECTION_CLOSED = "connection_closed"

#: The only top-level keys an event may contain. Anything else is dropped.
ALLOWED_FIELDS = frozenset(
    {
        "session_id",
        "src_ip",
        "src_port",
        "dst_port",
        "username",
        "input_flags",
        "message",
        "details",
    }
)

#: Keys that must never appear anywhere in an event, even nested.
FORBIDDEN_KEYS = frozenset({"password", "passwd", "pass", "secret", "token", "api_key", "apikey"})

LOGGER_NAME = "minihoneypot"


def utc_now_iso() -> str:
    """Current time in UTC, ISO 8601 with a trailing ``Z``."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def new_id() -> str:
    return uuid.uuid4().hex[:12]


def _scrub(value: Any) -> Any:
    """Recursively drop forbidden keys from nested dicts."""
    if isinstance(value, dict):
        return {k: _scrub(v) for k, v in value.items() if str(k).lower() not in FORBIDDEN_KEYS}
    if isinstance(value, (list, tuple)):
        return [_scrub(v) for v in value]
    return value


class EventLogger:
    """Thread-safe JSON Lines writer with size-based rotation."""

    def __init__(
        self, path: Path, max_bytes: int = 0, backup_count: int = 3, console: Optional[logging.Logger] = None
    ) -> None:
        self.path = Path(path)
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self.console = console or logging.getLogger(LOGGER_NAME)
        self._lock = threading.Lock()
        self._file = None
        self.events_written = 0
        self.write_errors = 0
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._open()

    # -- file handling ----------------------------------------------------
    def _open(self) -> None:
        # newline="\n" keeps the file identical on Windows and Linux.
        self._file = open(self.path, "a", encoding="utf-8", newline="\n")

    def _rotate_if_needed(self) -> None:
        if not self.max_bytes or self._file is None:
            return
        try:
            if self.path.stat().st_size < self.max_bytes:
                return
        except OSError:
            return
        self._file.close()
        try:
            if self.backup_count > 0:
                for i in range(self.backup_count - 1, 0, -1):
                    src = self.path.with_name(f"{self.path.name}.{i}")
                    if src.exists():
                        os.replace(src, self.path.with_name(f"{self.path.name}.{i + 1}"))
                os.replace(self.path, self.path.with_name(f"{self.path.name}.1"))
            else:
                self.path.unlink()
        except OSError as exc:
            # On Windows another program holding the file open blocks the
            # rename. Keep appending to the current file rather than fail.
            self.console.warning("Log rotation skipped: %s", safe_for_terminal(exc))
        finally:
            self._open()

    # -- public API -------------------------------------------------------
    def log_event(self, event_type: str, **fields: Any) -> Dict[str, Any]:
        """Build, validate and append one event. Returns the event dict.

        Logging failures (e.g. a full disk) are reported on the console
        but never raised, so a logging problem cannot crash a client
        handler thread.
        """
        event: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "event_id": new_id(),
            "timestamp": utc_now_iso(),
            "event_type": event_type,
        }
        for key, value in fields.items():
            if key in ALLOWED_FIELDS and value is not None:
                event[key] = _scrub(value)

        line = json.dumps(event, ensure_ascii=True, separators=(",", ":"), sort_keys=False)
        with self._lock:
            if self._file is None:
                return event
            try:
                self._rotate_if_needed()
                self._file.write(line + "\n")
                self._file.flush()
                self.events_written += 1
                self.console.debug("Event saved successfully (%s)", event_type)
            except OSError as exc:
                self.write_errors += 1
                self.console.error("Could not write event to %s: %s", self.path, safe_for_terminal(exc))
        return event

    def close(self) -> None:
        with self._lock:
            if self._file is not None:
                try:
                    self._file.close()
                finally:
                    self._file = None

    def __enter__(self) -> "EventLogger":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Terminal interface
# ---------------------------------------------------------------------------

_COLOURS = {
    logging.DEBUG: "\033[90m",    # grey
    logging.INFO: "\033[36m",     # cyan
    logging.WARNING: "\033[33m",  # yellow
    logging.ERROR: "\033[31m",    # red
    logging.CRITICAL: "\033[1;31m",
}
_RESET = "\033[0m"


def _enable_windows_ansi() -> bool:
    """Turn on ANSI escape processing in the Windows console (Win10+)."""
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:  # pragma: no cover - depends on the console host
        return False


def colour_supported(stream: Any = None) -> bool:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    if not hasattr(stream, "isatty") or not stream.isatty():
        return False
    return _enable_windows_ansi()


class ConsoleFormatter(logging.Formatter):
    """Formats records as ``HH:MM:SSZ [LEVEL] message``."""

    def __init__(self, use_colour: bool) -> None:
        super().__init__()
        self.use_colour = use_colour

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created, timezone.utc).strftime("%H:%M:%SZ")
        level = f"[{record.levelname}]"
        if self.use_colour:
            level = f"{_COLOURS.get(record.levelno, '')}{level}{_RESET}"
        return f"{ts} {level} {record.getMessage()}"


def setup_console(verbose: bool = False, use_colour: Optional[bool] = None, stream: Any = None) -> logging.Logger:
    """Configure the package logger for terminal output (idempotent)."""
    stream = stream or sys.stdout
    if use_colour is None:
        use_colour = colour_supported(stream)
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    handler = logging.StreamHandler(stream)
    handler.setFormatter(ConsoleFormatter(use_colour))
    logger.addHandler(handler)
    logger.propagate = False
    return logger
