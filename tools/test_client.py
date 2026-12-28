#!/usr/bin/env python3
"""MiniHoneypot test client - simulates connection attempts with SYNTHETIC data.

This script is deliberately separate from the honeypot package and uses
only the Python standard library, so it behaves like an independent
outside client. Point it at a honeypot YOU are running, normally on
127.0.0.1.

Examples::

    python tools/test_client.py --list
    python tools/test_client.py --scenario normal
    python tools/test_client.py --scenario all
    python tools/test_client.py --scenario shutdown   # then stop the server

All usernames are invented test values. No passwords are ever sent.
"""

from __future__ import annotations

import argparse
import socket
import sys
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

BANNER_MARKER = b"login:"
DENIED_MARKER = b"Access denied"
RATE_LIMIT_MARKER = b"Too many connection attempts"

# Synthetic usernames only - common default account names used in training.
SYNTHETIC_USERNAMES = ["testuser01", "lab-admin", "demo_guest", "svc-backup", "qa.tester"]


@dataclass
class Exchange:
    """What happened during one connection."""

    outcome: str  # denied | rate_limited | server_closed | timeout | refused | unexpected
    banner: bytes = b""
    response: bytes = b""
    elapsed: float = 0.0


@dataclass
class ScenarioResult:
    name: str
    passed: bool
    details: List[str] = field(default_factory=list)
    #: True when the behaviour under test could not be exercised (for
    #: example the rate limiter refused the connection first).
    skipped: bool = False

    @property
    def status(self) -> str:
        return "SKIP" if self.skipped else ("PASS" if self.passed else "FAIL")


class Client:
    def __init__(self, host: str, port: int, io_timeout: float = 5.0) -> None:
        self.host, self.port, self.io_timeout = host, port, io_timeout

    def connect(self) -> socket.socket:
        sock = socket.create_connection((self.host, self.port), timeout=self.io_timeout)
        sock.settimeout(self.io_timeout)
        return sock

    @staticmethod
    def read_until(sock: socket.socket, markers: Tuple[bytes, ...], limit: int = 8192) -> Tuple[bytes, str]:
        """Read until a marker appears, the peer closes, or a timeout."""
        data = b""
        while len(data) < limit:
            try:
                chunk = sock.recv(1024)
            except socket.timeout:
                return data, "timeout"
            except (ConnectionResetError, ConnectionAbortedError):
                return data, "closed"
            if not chunk:
                return data, "closed"
            data += chunk
            if any(m in data for m in markers):
                return data, "marker"
        return data, "limit"

    def attempt(self, payload: bytes) -> Exchange:
        """Connect, wait for the banner, send ``payload``, read the reply."""
        start = time.monotonic()
        try:
            sock = self.connect()
        except ConnectionRefusedError:
            return Exchange("refused", elapsed=time.monotonic() - start)
        except OSError:
            return Exchange("refused", elapsed=time.monotonic() - start)
        with sock:
            banner, how = self.read_until(sock, (BANNER_MARKER, RATE_LIMIT_MARKER))
            if RATE_LIMIT_MARKER in banner:
                return Exchange("rate_limited", banner, elapsed=time.monotonic() - start)
            if how != "marker":
                return Exchange("server_closed" if how == "closed" else "timeout", banner,
                                elapsed=time.monotonic() - start)
            try:
                sock.sendall(payload)
            except OSError:
                return Exchange("server_closed", banner, elapsed=time.monotonic() - start)
            response, how = self.read_until(sock, (DENIED_MARKER,))
            elapsed = time.monotonic() - start
            if DENIED_MARKER in response:
                return Exchange("denied", banner, response, elapsed)
            if how == "closed":
                return Exchange("server_closed", banner, response, elapsed)
            if how == "timeout":
                return Exchange("timeout", banner, response, elapsed)
            return Exchange("unexpected", banner, response, elapsed)


def _handled(ex: Exchange) -> bool:
    """The server answered safely (denied, or rate-limited by design)."""
    return ex.outcome in ("denied", "rate_limited")


def _note(ex: Exchange) -> str:
    if ex.outcome == "rate_limited":
        return "rate-limited by the server (expected once the per-IP limit is reached)"
    return ex.outcome.replace("_", " ")


def _server_alive(client: Client) -> Tuple[bool, str]:
    ex = client.attempt(b"liveness-check\r\n")
    return _handled(ex), f"liveness check after scenario: {_note(ex)}"


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------

def scenario_normal(client: Client, opts: argparse.Namespace) -> ScenarioResult:
    ex = client.attempt(b"testuser01\r\n")
    ok = ex.outcome == "denied" and BANNER_MARKER in ex.banner
    details = [f"banner received: {BANNER_MARKER in ex.banner}", f"outcome: {_note(ex)}",
               f"round trip: {ex.elapsed * 1000:.0f} ms"]
    if ex.outcome == "rate_limited":
        return ScenarioResult("normal", False, details, skipped=True)
    return ScenarioResult("normal", ok, details)


def scenario_multiple(client: Client, opts: argparse.Namespace) -> ScenarioResult:
    outcomes = [client.attempt(f"{name}\r\n".encode()) for name in SYNTHETIC_USERNAMES]
    details = [f"{name}: {_note(ex)}" for name, ex in zip(SYNTHETIC_USERNAMES, outcomes)]
    return ScenarioResult("multiple", all(_handled(ex) for ex in outcomes), details)


def scenario_repeated_usernames(client: Client, opts: argparse.Namespace) -> ScenarioResult:
    outcomes = [client.attempt(b"lab-admin\r\n") for _ in range(4)]
    details = [f"attempt {i + 1} with 'lab-admin': {_note(ex)}" for i, ex in enumerate(outcomes)]
    return ScenarioResult("repeated-usernames", all(_handled(ex) for ex in outcomes), details)


def scenario_same_source(client: Client, opts: argparse.Namespace) -> ScenarioResult:
    count = opts.burst
    outcomes = [client.attempt(f"burst-{i:02d}\r\n".encode()) for i in range(count)]
    denied = sum(ex.outcome == "denied" for ex in outcomes)
    limited = sum(ex.outcome == "rate_limited" for ex in outcomes)
    details = [
        f"{count} rapid connections from this machine",
        f"answered normally: {denied}, refused by rate limiter: {limited}",
        "the server console should show a repeated-activity WARNING",
    ]
    return ScenarioResult("same-source", denied + limited == count, details)


def scenario_invalid_input(client: Client, opts: argparse.Namespace) -> ScenarioResult:
    payloads: Dict[str, bytes] = {
        "control characters": b"user\x00\x07\x08name\r\n",
        "ANSI escape codes": b"\x1b[31mred-user\x1b[0m\r\n",
        "invalid UTF-8": b"\xff\xfe\x80\x81bad-bytes\r\n",
        "telnet negotiation": b"\xff\xfb\x01\xff\xfd\x03telnet-user\r\n",
        "shell metacharacters": b"$(whoami);ls -la|cat /etc/passwd\r\n",
        "user:secret style": b"demo-user:not-a-real-password\r\n",
    }
    results = {label: client.attempt(data) for label, data in payloads.items()}
    alive, alive_note = _server_alive(client)
    details = [f"{label}: {_note(ex)}" for label, ex in results.items()] + [alive_note]
    return ScenarioResult("invalid-input", alive and all(_handled(ex) for ex in results.values()), details)


def scenario_empty(client: Client, opts: argparse.Namespace) -> ScenarioResult:
    ex1 = client.attempt(b"\r\n")
    ex2 = client.attempt(b"     \r\n")
    details = [f"empty line: {_note(ex1)}", f"whitespace only: {_note(ex2)}"]
    return ScenarioResult("empty", _handled(ex1) and _handled(ex2), details)


def scenario_oversized(client: Client, opts: argparse.Namespace) -> ScenarioResult:
    big = b"A" * opts.oversize + b"\r\n"
    ex = client.attempt(big)
    if ex.outcome == "rate_limited":
        return ScenarioResult("oversized", False, ["rate-limited before the oversized line was sent"], skipped=True)
    # The server may close while we are still sending: also acceptable.
    ok = _handled(ex) or ex.outcome == "server_closed"
    alive, alive_note = _server_alive(client)
    details = [f"sent {len(big)} bytes in one line", f"outcome: {_note(ex)}", alive_note]
    return ScenarioResult("oversized", ok and alive, details)


def scenario_timeout(client: Client, opts: argparse.Namespace) -> ScenarioResult:
    try:
        sock = client.connect()
    except OSError as exc:
        return ScenarioResult("timeout", False, [f"could not connect: {exc}"])
    with sock:
        banner, how = Client.read_until(sock, (BANNER_MARKER, RATE_LIMIT_MARKER))
        if RATE_LIMIT_MARKER in banner:
            return ScenarioResult("timeout", False, ["rate-limited before the idle test could run"], skipped=True)
        sock.settimeout(opts.idle_wait)
        start = time.monotonic()
        print(f"  ... staying idle for up to {opts.idle_wait:g}s, waiting for the server to disconnect us")
        try:
            data = sock.recv(1024)
            closed = data == b""
        except socket.timeout:
            closed = False
        except (ConnectionResetError, ConnectionAbortedError):
            closed = True
        waited = time.monotonic() - start
    details = [f"server closed idle connection: {closed}", f"after {waited:.1f}s"]
    return ScenarioResult("timeout", closed, details)


def scenario_shutdown(client: Client, opts: argparse.Namespace) -> ScenarioResult:
    try:
        sock = client.connect()
    except OSError as exc:
        return ScenarioResult("shutdown", False, [f"could not connect: {exc}"])
    with sock:
        banner, _ = Client.read_until(sock, (BANNER_MARKER, RATE_LIMIT_MARKER))
        if RATE_LIMIT_MARKER in banner:
            # The server closes rate-limited connections itself; that close
            # must not be mistaken for a shutdown.
            return ScenarioResult("shutdown", False, ["rate-limited before the shutdown test could run"],
                                  skipped=True)
        if BANNER_MARKER not in banner:
            return ScenarioResult("shutdown", False, ["no login banner received"])
        print(f"  ... connection open. Now stop the server (Ctrl+C in its window) within {opts.shutdown_wait:g}s")
        sock.settimeout(opts.shutdown_wait)
        try:
            data = sock.recv(1024)
            closed = data == b""
        except socket.timeout:
            closed = False
        except (ConnectionResetError, ConnectionAbortedError):
            closed = True
    if not closed:
        return ScenarioResult("shutdown", False, ["server did not close the connection in time"])
    time.sleep(0.5)
    after = client.attempt(b"after-shutdown\r\n")
    details = ["open connection was closed by the server", f"new connection after shutdown: {_note(after)}"]
    return ScenarioResult("shutdown", after.outcome == "refused", details)


SCENARIOS: Dict[str, Tuple[Callable[[Client, argparse.Namespace], ScenarioResult], str]] = {
    "normal": (scenario_normal, "one connection with a valid synthetic username"),
    "multiple": (scenario_multiple, "several connections with different usernames"),
    "repeated-usernames": (scenario_repeated_usernames, "the same username tried repeatedly"),
    "same-source": (scenario_same_source, "a rapid burst of connections from one IP"),
    "invalid-input": (scenario_invalid_input, "control chars, ANSI codes, bad UTF-8, shell syntax"),
    "empty": (scenario_empty, "empty and whitespace-only usernames"),
    "oversized": (scenario_oversized, "a single line far larger than the input limit"),
    "timeout": (scenario_timeout, "connect and send nothing until the server times out"),
    "shutdown": (scenario_shutdown, "interactive: keeps a connection open while you stop the server"),
}
# "shutdown" is interactive, so it only runs when asked for by name.
# The burst runs last because it is designed to trip the rate limiter.
ALL_ORDER = ["normal", "timeout", "multiple", "repeated-usernames", "empty", "invalid-input", "oversized",
             "same-source"]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Send synthetic test traffic to a MiniHoneypot you are running.")
    p.add_argument("--host", default="127.0.0.1", help="honeypot address (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=2222, help="honeypot port (default 2222)")
    p.add_argument("--scenario", "-s", action="append", choices=sorted(SCENARIOS) + ["all"],
                   help="scenario to run (repeatable). 'all' runs every non-interactive scenario")
    p.add_argument("--list", action="store_true", help="list scenarios and exit")
    p.add_argument("--burst", type=int, default=15, help="connections in the same-source burst (default 15)")
    p.add_argument("--oversize", type=int, default=5000, help="bytes sent by the oversized scenario")
    p.add_argument("--idle-wait", type=float, default=15.0,
                   help="seconds to wait for the server's idle timeout (default 15)")
    p.add_argument("--shutdown-wait", type=float, default=60.0,
                   help="seconds to wait for you to stop the server (default 60)")
    p.add_argument("--io-timeout", type=float, default=5.0, help="socket timeout for normal reads (default 5)")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list:
        for name, (_, desc) in SCENARIOS.items():
            print(f"  {name:<20} {desc}")
        return 0

    requested = args.scenario or ["normal"]
    names: List[str] = []
    for name in requested:
        for item in (ALL_ORDER if name == "all" else [name]):
            if item not in names:
                names.append(item)

    client = Client(args.host, args.port, args.io_timeout)
    print(f"MiniHoneypot test client -> {args.host}:{args.port}  (synthetic data only)\n")
    results: List[ScenarioResult] = []
    for name in names:
        print(f"[RUN ] {name}: {SCENARIOS[name][1]}")
        try:
            result = SCENARIOS[name][0](client, args)
        except Exception as exc:  # report, keep going
            result = ScenarioResult(name, False, [f"client error: {type(exc).__name__}: {exc}"])
        results.append(result)
        for line in result.details:
            print(f"       {line}")
        print(f"[{result.status}] {name}\n")

    passed = sum(r.status == "PASS" for r in results)
    skipped = sum(r.status == "SKIP" for r in results)
    failed = sum(r.status == "FAIL" for r in results)
    print(f"Summary: {passed} passed, {skipped} skipped, {failed} failed ({len(results)} scenarios)")
    if skipped:
        print("Skipped scenarios were refused by the per-IP rate limiter before they could run.")
        print("Wait for the rate-limit window to pass, or restart the server with a higher --rate-limit.")
    if any("refused" in " ".join(r.details) for r in results if r.status == "FAIL"):
        print("Hint: is the honeypot running? Start it with:  python -m minihoneypot serve", file=sys.stderr)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
