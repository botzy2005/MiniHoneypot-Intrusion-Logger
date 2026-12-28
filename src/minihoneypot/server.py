"""The honeypot TCP server.

Lifecycle of one client connection::

    accept -> log connection_opened
           -> repeated-activity detector (may log a WARNING)
           -> rate limiter (may refuse and close)
           -> send fake login banner
           -> read ONE line (bounded size, bounded time)
           -> sanitize and log the username attempt
           -> reply "Access denied." and close
           -> log connection_closed

The server never asks for a password, never authenticates anyone and
never interprets client input as a command: input is only ever measured,
sanitized and logged.

Concurrency: :class:`socketserver.ThreadingTCPServer` handles each
client in its own thread. A semaphore caps simultaneous clients, so a
connection flood cannot spawn unlimited threads.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import socket
import socketserver
import threading
import time
from typing import Any, Dict, Optional, Tuple

from . import logger as ev
from .config import HoneypotConfig
from .detector import RateLimiter, RepeatedActivityDetector
from .sanitize import FLAG_EMPTY, FLAG_INVALID_CHARS, FLAG_OVERSIZED, safe_for_terminal, sanitize_username

# How often a handler waiting for input re-checks the shutdown flag. On Linux,
# socket.shutdown() wakes a blocked recv(); on Windows it does not, so without
# this poll a graceful stop would hang until the client's idle timeout.
SHUTDOWN_POLL_SECONDS = 0.25

RATE_LIMIT_MESSAGE = "Too many connection attempts. Try again later.\r\n"

# Reasons recorded in connection_closed events.
REASON_DENIED = "login_denied"
REASON_RATE_LIMITED = "rate_limited"
REASON_TIMEOUT = "timeout"
REASON_CLIENT_CLOSED = "client_closed"
REASON_SHUTDOWN = "server_shutdown"
REASON_ERROR = "error"


class _ClientHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:  # pragma: no cover - thin adapter
        self.server.honeypot.handle_client(self.request, self.client_address)  # type: ignore[attr-defined]


class _ThreadingServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR lets *another* process steal the port, so we
    # use SO_EXCLUSIVEADDRUSE there instead (see server_bind).
    allow_reuse_address = os.name != "nt"
    request_queue_size = 64

    def __init__(self, address: Tuple[str, int], honeypot: "HoneypotServer") -> None:
        self.honeypot = honeypot
        self.address_family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        super().__init__(address, _ClientHandler)

    def server_bind(self) -> None:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)  # type: ignore[attr-defined]
        super().server_bind()

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self.honeypot.try_acquire_slot():
            self.honeypot.on_capacity_rejected(request, client_address)
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.honeypot.release_slot()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.honeypot.release_slot()

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Replaces socketserver's default traceback dump on stderr.
        self.honeypot.on_unhandled_error(client_address)


class HoneypotServer:
    """Owns the listening socket, detectors, statistics and event log."""

    def __init__(
        self,
        config: HoneypotConfig,
        events: Optional[ev.EventLogger] = None,
        console: Optional[logging.Logger] = None,
    ) -> None:
        self.config = config.validate()
        self.console = console or logging.getLogger(ev.LOGGER_NAME)
        self.events = events or ev.EventLogger(
            config.log_path,
            max_bytes=config.max_log_bytes,
            backup_count=config.log_backup_count,
            console=self.console,
        )
        self.rate_limiter = RateLimiter(
            config.rate_limit_max_connections,
            config.rate_limit_window_seconds,
            enabled=config.rate_limit_enabled,
        )
        self.detector = RepeatedActivityDetector(
            config.repeat_threshold,
            config.repeat_window_seconds,
            cooldown_seconds=config.repeat_alert_cooldown_seconds,
        )
        self._slots = threading.BoundedSemaphore(config.max_concurrent_connections)
        self._tcp: Optional[_ThreadingServer] = None
        self._thread: Optional[threading.Thread] = None
        self._serve_called = False
        self._stopping = threading.Event()
        self._stopped = False
        self._state_lock = threading.Lock()
        self._sessions: Dict[str, socket.socket] = {}
        self._sessions_cv = threading.Condition()
        self._stats_lock = threading.Lock()
        self.stats: Dict[str, int] = {
            "connections": 0,
            "username_attempts": 0,
            "repeated_activity_alerts": 0,
            "rate_limited": 0,
            "capacity_rejected": 0,
            "timeouts": 0,
            "errors": 0,
        }

    # ------------------------------------------------------------------ setup
    def start(self) -> Tuple[str, int]:
        """Bind and listen. Returns the actual (host, port)."""
        if self._tcp is not None:
            return self.address
        self._tcp = _ThreadingServer((self.config.host, self.config.port), self)
        host, port = self.address
        self.events.log_event(
            ev.EVENT_SERVER_STARTED,
            dst_port=port,
            message="Honeypot listening",
            details={
                "host": host,
                "loopback_only": self.config.is_loopback,
                "rate_limit": {
                    "enabled": self.config.rate_limit_enabled,
                    "max_connections": self.config.rate_limit_max_connections,
                    "window_seconds": self.config.rate_limit_window_seconds,
                },
                "repeat_threshold": self.config.repeat_threshold,
                "repeat_window_seconds": self.config.repeat_window_seconds,
            },
        )
        return host, port

    @property
    def address(self) -> Tuple[str, int]:
        if self._tcp is None:
            return self.config.host, self.config.port
        addr = self._tcp.server_address
        return str(addr[0]), int(addr[1])

    def serve_forever(self) -> None:
        """Block and serve until :meth:`stop` is called from another thread
        (or a KeyboardInterrupt arrives in this one)."""
        if self._tcp is None:
            self.start()
        self._serve_called = True
        if self._tcp is None:  # pragma: no cover - start() always sets it
            raise RuntimeError("server failed to start")
        self._tcp.serve_forever(poll_interval=0.25)

    def start_in_background(self) -> Tuple[str, int]:
        """Start serving in a daemon thread (used by tests and embedding)."""
        addr = self.start()
        self._serve_called = True
        self._thread = threading.Thread(target=self.serve_forever, name="minihoneypot-accept", daemon=True)
        self._thread.start()
        return addr

    def stop(self, timeout: float = 5.0) -> None:
        """Graceful shutdown: stop accepting, close live clients, flush logs.

        Safe to call more than once and from any thread except the one
        running :meth:`serve_forever`.
        """
        with self._state_lock:
            if self._stopped:
                return
            self._stopped = True
        self._stopping.set()

        if self._tcp is not None:
            if self._serve_called:
                self._tcp.shutdown()  # waits for the accept loop to exit
            self._tcp.server_close()

        with self._sessions_cv:
            live = list(self._sessions.values())
        if live:
            self.console.info("Closing %d active connection(s)", len(live))
        for sock in live:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        deadline = time.monotonic() + timeout
        with self._sessions_cv:
            while self._sessions and time.monotonic() < deadline:
                self._sessions_cv.wait(timeout=max(0.0, deadline - time.monotonic()))

        if self._thread is not None:
            self._thread.join(timeout=timeout)

        self.events.log_event(
            ev.EVENT_SERVER_STOPPED,
            dst_port=self.address[1],
            message="Honeypot stopped",
            details={"stats": self.snapshot_stats()},
        )
        self.events.close()

    @property
    def is_stopping(self) -> bool:
        return self._stopping.is_set()

    # --------------------------------------------------------------- capacity
    def try_acquire_slot(self) -> bool:
        return self._slots.acquire(blocking=False)

    def release_slot(self) -> None:
        try:
            self._slots.release()
        except ValueError:  # pragma: no cover - defensive
            pass

    def on_capacity_rejected(self, sock: socket.socket, addr: Any) -> None:
        self._bump("capacity_rejected")
        src_ip, src_port = _split_addr(addr)
        self.events.log_event(
            ev.EVENT_CAPACITY_REJECTED,
            src_ip=src_ip,
            src_port=src_port,
            dst_port=_local_port(sock),
            message="Connection refused: server at capacity",
            details={"max_concurrent_connections": self.config.max_concurrent_connections},
        )
        self.console.warning("Connection from %s refused: server at capacity", src_ip)

    def on_unhandled_error(self, addr: Any) -> None:  # pragma: no cover - last resort
        self._bump("errors")
        src_ip, src_port = _split_addr(addr)
        self.events.log_event(
            ev.EVENT_CONNECTION_ERROR, src_ip=src_ip, src_port=src_port, message="Unhandled handler error"
        )
        self.console.error("Unhandled error while serving %s", src_ip)

    # -------------------------------------------------------------- per client
    def handle_client(self, sock: socket.socket, addr: Any) -> None:
        src_ip, src_port = _split_addr(addr)
        dst_port = _local_port(sock)
        session_id = ev.new_id()
        started = time.monotonic()
        reason = REASON_ERROR
        reset = False
        base = {"session_id": session_id, "src_ip": src_ip, "src_port": src_port, "dst_port": dst_port}

        with self._sessions_cv:
            self._sessions[session_id] = sock
        try:
            sock.settimeout(self.config.connection_timeout)
            self._bump("connections")
            self.events.log_event(ev.EVENT_CONNECTION_OPENED, **base)
            self.console.info("Incoming connection received from %s:%s (session %s)", src_ip, src_port, session_id)

            repeat = self.detector.record(src_ip)
            if repeat.alert:
                self._bump("repeated_activity_alerts")
                self.events.log_event(
                    ev.EVENT_REPEATED_ACTIVITY,
                    **base,
                    message="Repeated connection activity detected - suspicious, requires investigation",
                    details={
                        "connections_in_window": repeat.count,
                        # True: the detector stores a saturated count, so the
                        # real number may be higher (the event log has it).
                        "count_is_lower_bound": repeat.saturated,
                        "threshold": repeat.threshold,
                        "window_seconds": repeat.window_seconds,
                    },
                )
                self.console.warning(
                    "Repeated connection activity detected from %s (%s%d connections in %ss)",
                    src_ip,
                    "at least " if repeat.saturated else "",
                    repeat.count,
                    _fmt_num(repeat.window_seconds),
                )

            decision = self.rate_limiter.check(src_ip)
            if not decision.allowed:
                self._bump("rate_limited")
                self.events.log_event(
                    ev.EVENT_RATE_LIMITED,
                    **base,
                    message="Connection refused by rate limiter",
                    details={
                        "connections_in_window": decision.count,
                        "count_is_lower_bound": decision.saturated,
                        "limit": decision.limit,
                        "window_seconds": decision.window_seconds,
                    },
                )
                self.console.warning("Rate limit exceeded by %s - connection refused", src_ip)
                self._send(sock, RATE_LIMIT_MESSAGE)
                reason = REASON_RATE_LIMITED
                return

            self._send(sock, self.config.banner)
            raw, oversized, status = self._read_line(sock)

            if status == "timeout":
                self._bump("timeouts")
                self.events.log_event(
                    ev.EVENT_CONNECTION_TIMEOUT,
                    **base,
                    message="Client idle - no username received before timeout",
                    details={"timeout_seconds": self.config.connection_timeout, "partial_input_bytes": len(raw)},
                )
                self.console.info("Connection from %s timed out waiting for a username", src_ip)
                reason = REASON_TIMEOUT
                return

            if status == "shutdown":
                reason = REASON_SHUTDOWN
                return

            if status == "closed" and not raw:
                reason = REASON_SHUTDOWN if self.is_stopping else REASON_CLIENT_CLOSED
                return

            user = sanitize_username(raw, self.config.max_username_length, oversized=oversized)
            self._bump("username_attempts")
            self.events.log_event(
                ev.EVENT_USERNAME_ATTEMPT,
                **base,
                username=user.value,
                input_flags=user.flags,
                details={"raw_input_bytes": len(raw)},
            )
            if FLAG_EMPTY in user.flags:
                self.console.info("Empty username submitted by %s", src_ip)
            else:
                self.console.info("Username attempt recorded from %s: %r", src_ip, user.value)
            if FLAG_OVERSIZED in user.flags or FLAG_INVALID_CHARS in user.flags:
                self.console.warning("Malformed or oversized input from %s handled safely %s", src_ip, user.flags)

            self._send(sock, self.config.denied_message)
            reason = REASON_DENIED
        except socket.timeout:
            self._bump("timeouts")
            reason = REASON_TIMEOUT
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            # The peer hung up abruptly (TCP RST). That is ordinary scanner
            # behaviour, not a server fault. Windows reports it far more often
            # than Linux, e.g. when a client closes without reading the banner.
            reset = not self.is_stopping
            reason = REASON_SHUTDOWN if self.is_stopping else REASON_CLIENT_CLOSED
        except OSError as exc:
            if self.is_stopping:
                reason = REASON_SHUTDOWN
            else:
                self._bump("errors")
                reason = REASON_ERROR
                self.events.log_event(
                    ev.EVENT_CONNECTION_ERROR,
                    **base,
                    message="Socket error",
                    details={"error": type(exc).__name__},
                )
                self.console.info("Connection from %s ended with %s", src_ip, type(exc).__name__)
        except Exception as exc:  # never let one client crash the server
            self._bump("errors")
            reason = REASON_ERROR
            self.events.log_event(
                ev.EVENT_CONNECTION_ERROR,
                **base,
                message="Unexpected error while handling client",
                details={"error": type(exc).__name__},
            )
            self.console.error(
                "Unexpected %s while handling %s: %s", type(exc).__name__, src_ip, safe_for_terminal(exc)
            )
        finally:
            self.events.log_event(
                ev.EVENT_CONNECTION_CLOSED,
                **base,
                details={
                    "reason": reason,
                    "duration_seconds": round(time.monotonic() - started, 3),
                    **({"connection_reset": True} if reset else {}),
                },
            )
            with self._sessions_cv:
                self._sessions.pop(session_id, None)
                self._sessions_cv.notify_all()

    # ---------------------------------------------------------------- helpers
    def _send(self, sock: socket.socket, text: str) -> None:
        sock.sendall(text.encode("utf-8", errors="replace"))

    def _read_line(self, sock: socket.socket) -> Tuple[bytes, bool, str]:
        """Read one line with a hard byte limit and an overall deadline.

        The deadline covers the *whole* line, so a client trickling one
        byte at a time ("slowloris") cannot hold a slot forever.

        Returns ``(data, oversized, status)`` where status is one of
        ``line``, ``oversized``, ``closed``, ``timeout`` or ``shutdown``.
        """
        limit = self.config.max_input_bytes
        deadline = time.monotonic() + self.config.connection_timeout
        buf = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return bytes(buf), False, "timeout"
            if self.is_stopping:
                return bytes(buf), False, "shutdown"
            sock.settimeout(min(remaining, SHUTDOWN_POLL_SECONDS))
            try:
                chunk = sock.recv(min(1024, limit + 1 - len(buf)))
            except socket.timeout:
                continue  # re-check the deadline and the shutdown flag
            if not chunk:
                return bytes(buf), False, "closed"
            buf += chunk
            # Accept \n, \r\n and bare \r (some Telnet clients) as line ends.
            ends = [pos for pos in (buf.find(b"\n"), buf.find(b"\r")) if pos != -1]
            if ends:
                return bytes(buf[: min(ends)]), False, "line"
            if len(buf) > limit:
                return bytes(buf[:limit]), True, "oversized"

    def _bump(self, key: str) -> None:
        with self._stats_lock:
            self.stats[key] += 1

    def snapshot_stats(self) -> Dict[str, int]:
        with self._stats_lock:
            return dict(self.stats)

    def active_connections(self) -> int:
        with self._sessions_cv:
            return len(self._sessions)


def _split_addr(addr: Any) -> Tuple[str, Optional[int]]:
    try:
        host, port = str(addr[0]), int(addr[1])
    except (TypeError, IndexError, ValueError):
        return "unknown", None
    # Show IPv4 clients on a dual-stack socket as plain IPv4.
    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            host = str(ip.ipv4_mapped)
    except ValueError:
        pass
    return host, port


def _local_port(sock: socket.socket) -> Optional[int]:
    try:
        return int(sock.getsockname()[1])
    except (OSError, IndexError, TypeError, ValueError):
        return None


def _fmt_num(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else str(value)
