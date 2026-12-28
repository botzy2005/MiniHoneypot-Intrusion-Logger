"""Shared helpers for the test-suite (standard library only)."""

from __future__ import annotations

import contextlib
import importlib.util
import json
import logging
import socket
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
TOOLS = ROOT / "tools"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from minihoneypot.config import build_config  # noqa: E402
from minihoneypot.server import HoneypotServer  # noqa: E402

# Keep test output quiet: the console logger gets a NullHandler.
_quiet = logging.getLogger("minihoneypot.tests")
_quiet.addHandler(logging.NullHandler())
_quiet.propagate = False


def load_test_client():  # type: ignore[no-untyped-def]
    """Import tools/test_client.py as a module."""
    spec = importlib.util.spec_from_file_location("mh_test_client", TOOLS / "test_client.py")
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules["mh_test_client"] = module
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


@contextlib.contextmanager
def running_server(tmpdir: str, **overrides: Any) -> Iterator[Tuple[HoneypotServer, int]]:
    """Start a honeypot on a free loopback port; always stop it afterwards."""
    settings: Dict[str, Any] = {
        "port": 0,
        "log_file": str(Path(tmpdir) / "events.jsonl"),
        "connection_timeout": 2.0,
    }
    settings.update(overrides)
    cfg = build_config(None, settings)
    server = HoneypotServer(cfg, console=_quiet)
    _, port = server.start_in_background()
    try:
        yield server, port
    finally:
        server.stop()


def read_events(path: Path) -> List[Dict[str, Any]]:
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def events_of(path: Path, event_type: str) -> List[Dict[str, Any]]:
    return [e for e in read_events(path) if e["event_type"] == event_type]


def wait_for(predicate, timeout: float = 5.0, interval: float = 0.02) -> bool:  # type: ignore[no-untyped-def]
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def recv_until_closed(sock: socket.socket, timeout: float = 5.0) -> bytes:
    sock.settimeout(timeout)
    data = b""
    while True:
        try:
            chunk = sock.recv(4096)
        except (ConnectionResetError, ConnectionAbortedError):
            return data
        if not chunk:
            return data
        data += chunk


def send_line(port: int, payload: bytes, timeout: float = 5.0) -> Tuple[bytes, bytes]:
    """Connect, read the banner, send ``payload``, return (banner, reply)."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        banner = b""
        while b"login:" not in banner and b"Too many" not in banner:
            chunk = sock.recv(1024)
            if not chunk:
                break
            banner += chunk
        try:
            sock.sendall(payload)
        except OSError:
            return banner, b""
        return banner, recv_until_closed(sock, timeout)


def session_closed(server: HoneypotServer, expected_closed: int, log: Path, timeout: float = 5.0) -> bool:
    """Wait until ``expected_closed`` connection_closed events are on disk."""
    return wait_for(lambda: len(events_of(log, "connection_closed")) >= expected_closed, timeout)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])
