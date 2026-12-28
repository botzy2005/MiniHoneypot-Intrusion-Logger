"""Integration tests: a real server on a loopback port, real sockets."""

import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

import helpers
from helpers import events_of, read_events, running_server, send_line, session_closed, wait_for
from minihoneypot.config import ConfigError, build_config
from minihoneypot.server import RATE_LIMIT_MESSAGE, HoneypotServer


class ServerTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = Path(self.tmp.name) / "events.jsonl"


class ConnectionFlowTest(ServerTestCase):
    def test_normal_connection(self):
        with running_server(self.tmp.name) as (server, port):
            banner, reply = send_line(port, b"testuser01\r\n")
            self.assertIn(b"login:", banner)
            self.assertIn(b"Access denied", reply)
            self.assertTrue(session_closed(server, 1, self.log))

        opened = events_of(self.log, "connection_opened")[0]
        attempt = events_of(self.log, "username_attempt")[0]
        closed = events_of(self.log, "connection_closed")[0]
        self.assertEqual(opened["src_ip"], "127.0.0.1")
        self.assertIsInstance(opened["src_port"], int)
        self.assertEqual(opened["dst_port"], port)
        self.assertTrue(opened["timestamp"].endswith("Z"))
        self.assertEqual(attempt["username"], "testuser01")
        self.assertEqual(attempt["session_id"], opened["session_id"])
        self.assertEqual(closed["details"]["reason"], "login_denied")

    def test_server_lifecycle_events(self):
        with running_server(self.tmp.name):
            pass
        types = [e["event_type"] for e in read_events(self.log)]
        self.assertEqual(types[0], "server_started")
        self.assertEqual(types[-1], "server_stopped")

    def test_never_asks_for_password(self):
        with running_server(self.tmp.name) as (_, port):
            banner, reply = send_line(port, b"testuser01\r\n")
        self.assertNotIn(b"password", (banner + reply).lower())

    def test_password_after_username_is_never_logged(self):
        with running_server(self.tmp.name) as (server, port):
            send_line(port, b"demo-user not-a-real-password\r\nsecond-line-secret\r\n")
            send_line(port, b"demo-user:hunter2-fake\r\n")
            self.assertTrue(session_closed(server, 2, self.log))
        raw = self.log.read_text(encoding="utf-8")
        for secret in ("not-a-real-password", "second-line-secret", "hunter2-fake"):
            self.assertNotIn(secret, raw)
        self.assertEqual([e["username"] for e in events_of(self.log, "username_attempt")], ["demo-user"] * 2)

    def test_commands_are_never_executed(self):
        marker = Path(self.tmp.name) / "pwned.txt"
        payload = f"$(touch {marker});touch {marker}`touch {marker}`\r\n".encode()
        with running_server(self.tmp.name) as (server, port):
            _, reply = send_line(port, payload)
            self.assertIn(b"Access denied", reply)
            self.assertTrue(session_closed(server, 1, self.log))
        self.assertFalse(marker.exists())

    def test_empty_username(self):
        with running_server(self.tmp.name) as (server, port):
            _, reply = send_line(port, b"\r\n")
            self.assertIn(b"Access denied", reply)
            self.assertTrue(session_closed(server, 1, self.log))
        attempt = events_of(self.log, "username_attempt")[0]
        self.assertEqual(attempt["username"], "")
        self.assertIn("empty", attempt["input_flags"])

    def test_username_without_newline_then_close(self):
        with running_server(self.tmp.name) as (server, port):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.recv(1024)
                sock.sendall(b"no-newline-user")
                sock.shutdown(socket.SHUT_WR)
                helpers.recv_until_closed(sock)
            self.assertTrue(session_closed(server, 1, self.log))
        self.assertEqual(events_of(self.log, "username_attempt")[0]["username"], "no-newline-user")

    def test_client_disconnects_immediately(self):
        with running_server(self.tmp.name) as (server, port):
            socket.create_connection(("127.0.0.1", port), timeout=5).close()
            self.assertTrue(session_closed(server, 1, self.log))
            _, reply = send_line(port, b"still-alive\r\n")
            self.assertIn(b"Access denied", reply)
        self.assertEqual(events_of(self.log, "connection_closed")[0]["details"]["reason"], "client_closed")


class MalformedInputTest(ServerTestCase):
    def test_oversized_input_is_truncated(self):
        with running_server(self.tmp.name, max_input_bytes=256, max_username_length=32) as (server, port):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.recv(1024)
                try:
                    sock.sendall(b"B" * 100_000)
                except OSError:
                    pass  # server may close early: that is the point
                helpers.recv_until_closed(sock)
            self.assertTrue(session_closed(server, 1, self.log))
            _, reply = send_line(port, b"after-oversize\r\n")
            self.assertIn(b"Access denied", reply)
        attempt = events_of(self.log, "username_attempt")[0]
        self.assertEqual(attempt["username"], "B" * 32)
        self.assertIn("oversized_input", attempt["input_flags"])
        self.assertIn("truncated", attempt["input_flags"])
        self.assertLessEqual(attempt["details"]["raw_input_bytes"], 256)

    def test_binary_and_escape_sequences(self):
        payloads = [bytes(range(256)) + b"\n", b"\x1b[2J\x1b[31mred-user\r\n", b"\xff\xfb\x01\xff\xfd\x03oracle\r\n",
                    b"\x00\x00\x00\n", b"\xc3\x28\xa0\xa1\n"]
        with running_server(self.tmp.name) as (server, port):
            for payload in payloads:
                send_line(port, payload)
            self.assertTrue(session_closed(server, len(payloads), self.log))
            _, reply = send_line(port, b"still-alive\r\n")
            self.assertIn(b"Access denied", reply)
        for event in events_of(self.log, "username_attempt"):
            self.assertTrue(all(0x21 <= ord(c) <= 0x7E for c in event["username"]), event)
        self.assertEqual(events_of(self.log, "connection_error"), [])
        names = [e["username"] for e in events_of(self.log, "username_attempt")]
        self.assertIn("red-user", names)
        self.assertIn("oracle", names)


class TimeoutTest(ServerTestCase):
    def test_idle_client_is_disconnected(self):
        with running_server(self.tmp.name, connection_timeout=0.5) as (server, port):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.recv(1024)
                start = time.monotonic()
                self.assertEqual(helpers.recv_until_closed(sock, timeout=5), b"")
                self.assertLess(time.monotonic() - start, 3)
            self.assertTrue(session_closed(server, 1, self.log))
        self.assertEqual(len(events_of(self.log, "connection_timeout")), 1)
        self.assertEqual(events_of(self.log, "connection_closed")[0]["details"]["reason"], "timeout")

    def test_slow_drip_client_cannot_extend_deadline(self):
        with running_server(self.tmp.name, connection_timeout=1.0) as (server, port):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.recv(1024)
                start = time.monotonic()
                try:
                    for _ in range(20):  # one byte every 0.2s would take 4s
                        sock.sendall(b"x")
                        time.sleep(0.2)
                except OSError:
                    pass
                helpers.recv_until_closed(sock, timeout=5)
                self.assertLess(time.monotonic() - start, 3.5)
            self.assertTrue(session_closed(server, 1, self.log))
        self.assertEqual(len(events_of(self.log, "connection_timeout")), 1)


class DetectionAndRateLimitTest(ServerTestCase):
    def test_repeated_connections_raise_one_warning(self):
        with running_server(self.tmp.name, repeat_threshold=3, rate_limit_max_connections=100) as (server, port):
            for i in range(6):
                send_line(port, f"repeat-{i}\r\n".encode())
            self.assertTrue(session_closed(server, 6, self.log))
        alerts = events_of(self.log, "repeated_activity")
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["src_ip"], "127.0.0.1")
        self.assertEqual(alerts[0]["details"]["connections_in_window"], 3)
        self.assertTrue(alerts[0]["details"]["count_is_lower_bound"])
        self.assertLessEqual(server.detector.stored_timestamps(), 3)
        self.assertIn("suspicious", alerts[0]["message"].lower())
        self.assertNotIn("malicious", alerts[0]["message"].lower())

    def test_rate_limit_refuses_excess_connections(self):
        with running_server(self.tmp.name, rate_limit_max_connections=3, repeat_threshold=100) as (server, port):
            replies = [send_line(port, f"rl-{i}\r\n".encode()) for i in range(5)]
            self.assertTrue(session_closed(server, 5, self.log))
        self.assertEqual(sum(b"login:" in banner for banner, _ in replies), 3)
        self.assertEqual(sum(RATE_LIMIT_MESSAGE.encode() in banner for banner, _ in replies), 2)
        limited = events_of(self.log, "rate_limited")
        self.assertEqual(len(limited), 2)
        self.assertEqual(len(events_of(self.log, "username_attempt")), 3)
        # Counts are saturated at limit + 1 and flagged as a lower bound.
        self.assertEqual([e["details"]["connections_in_window"] for e in limited], [4, 4])
        self.assertTrue(all(e["details"]["count_is_lower_bound"] for e in limited))
        self.assertLessEqual(server.rate_limiter.stored_timestamps(), 4)

    def test_rate_limit_can_be_disabled(self):
        with running_server(self.tmp.name, rate_limit_enabled=False, rate_limit_max_connections=1) as (server, port):
            for i in range(4):
                send_line(port, f"nolimit-{i}\r\n".encode())
            self.assertTrue(session_closed(server, 4, self.log))
        self.assertEqual(events_of(self.log, "rate_limited"), [])
        self.assertEqual(server.rate_limiter.stored_timestamps(), 0)


class ConcurrencyTest(ServerTestCase):
    def test_many_simultaneous_clients(self):
        results = []
        lock = threading.Lock()
        with running_server(self.tmp.name, rate_limit_max_connections=1000, repeat_threshold=1000) as (server, port):

            def client(n):
                _, reply = send_line(port, f"parallel-{n}\r\n".encode())
                with lock:
                    results.append(b"Access denied" in reply)

            threads = [threading.Thread(target=client, args=(n,)) for n in range(30)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)
            self.assertTrue(session_closed(server, 30, self.log))
        self.assertEqual(results.count(True), 30)
        names = sorted(e["username"] for e in events_of(self.log, "username_attempt"))
        self.assertEqual(names, sorted(f"parallel-{n}" for n in range(30)))
        read_events(self.log)  # every line is valid JSON

    def test_capacity_limit(self):
        with running_server(self.tmp.name, max_concurrent_connections=2, connection_timeout=3,
                            rate_limit_max_connections=100) as (server, port):
            holders = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(2)]
            try:
                for s in holders:
                    s.recv(1024)  # both handlers are now busy waiting for usernames
                with socket.create_connection(("127.0.0.1", port), timeout=5) as extra:
                    self.assertEqual(helpers.recv_until_closed(extra), b"")
                self.assertTrue(wait_for(lambda: len(events_of(self.log, "capacity_rejected")) == 1))
            finally:
                for s in holders:
                    s.close()
            self.assertTrue(session_closed(server, 2, self.log))
            _, reply = send_line(port, b"after-capacity\r\n")  # slots were released
            self.assertIn(b"Access denied", reply)


class ShutdownTest(ServerTestCase):
    def test_graceful_shutdown_with_open_connection(self):
        cfg = build_config(None, {"port": 0, "log_file": str(self.log), "connection_timeout": 30})
        server = HoneypotServer(cfg, console=helpers._quiet)
        _, port = server.start_in_background()
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            self.assertIn(b"login:", sock.recv(1024))
            self.assertTrue(wait_for(lambda: server.active_connections() == 1))
            start = time.monotonic()
            server.stop()
            self.assertLess(time.monotonic() - start, 5)  # did not wait for the 30s timeout
            self.assertEqual(helpers.recv_until_closed(sock), b"")
        finally:
            sock.close()
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=2).close()
        closed = events_of(self.log, "connection_closed")
        self.assertEqual(closed[0]["details"]["reason"], "server_shutdown")
        stopped = events_of(self.log, "server_stopped")
        self.assertEqual(len(stopped), 1)
        self.assertEqual(stopped[0]["details"]["stats"]["connections"], 1)

    def test_stop_is_idempotent_and_safe_before_serving(self):
        cfg = build_config(None, {"port": 0, "log_file": str(self.log)})
        server = HoneypotServer(cfg, console=helpers._quiet)
        server.start()  # bound, but serve_forever never called
        server.stop()
        server.stop()
        self.assertEqual(len(events_of(self.log, "server_stopped")), 1)

    def test_port_in_use_raises_oserror(self):
        with running_server(self.tmp.name) as (_, port):
            cfg = build_config(None, {"port": port, "log_file": str(Path(self.tmp.name) / "b.jsonl")})
            other = HoneypotServer(cfg, console=helpers._quiet)
            try:
                with self.assertRaises(OSError):
                    other.start()
            finally:
                other.events.close()

    def test_constructor_validates_config(self):
        cfg = build_config(None, {"log_file": str(self.log)})
        cfg.host = "0.0.0.0"  # tampered after validation
        with self.assertRaises(ConfigError):
            HoneypotServer(cfg, console=helpers._quiet)


if __name__ == "__main__":
    unittest.main()
