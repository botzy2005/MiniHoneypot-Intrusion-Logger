"""End-to-end tests that run the real command line in a subprocess."""

import os
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import helpers
from helpers import events_of, free_port, send_line


def _env():
    env = dict(os.environ)
    env["PYTHONPATH"] = str(helpers.SRC) + os.pathsep + env.get("PYTHONPATH", "")
    env["NO_COLOR"] = "1"
    return env


def _run(*args, timeout=30):
    return subprocess.run([sys.executable, "-m", "minihoneypot", *args], capture_output=True, text=True,
                          env=_env(), timeout=timeout, cwd=helpers.ROOT)


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = Path(self.tmp.name) / "events.jsonl"

    def test_help_and_version(self):
        self.assertEqual(_run("--help").returncode, 0)
        result = _run("--version")
        self.assertEqual(result.returncode, 0)
        self.assertIn("1.0.0", result.stdout)

    def test_refuses_public_bind_by_default(self):
        result = _run("serve", "--host", "0.0.0.0", "--log-file", str(self.log))
        self.assertEqual(result.returncode, 2)
        self.assertIn("Refusing to bind", result.stderr)
        self.assertFalse(self.log.exists())

    def test_invalid_port(self):
        result = _run("serve", "--port", "99999", "--log-file", str(self.log))
        self.assertEqual(result.returncode, 2)

    def test_non_finite_cli_values_rejected(self):
        cases = [("--timeout", "nan"), ("--timeout", "inf"), ("--timeout", "-inf"),
                 ("--rate-window", "nan"), ("--rate-window", "inf"), ("--rate-window", "-inf"),
                 ("--repeat-window", "nan"), ("--repeat-window", "inf"), ("--repeat-window", "-inf")]
        for flag, value in cases:
            with self.subTest(flag=flag, value=value):
                # "--flag=value" so argparse passes "-inf" through as a value.
                result = _run("serve", f"{flag}={value}", "--log-file", str(self.log))
                self.assertEqual(result.returncode, 2)
                self.assertIn("must be a finite number", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(self.log.exists())

    def test_non_finite_config_file_rejected(self):
        config = Path(self.tmp.name) / "config.json"
        config.write_text('{"repeat_alert_cooldown_seconds": NaN}', encoding="utf-8")
        result = _run("serve", "--config", str(config), "--log-file", str(self.log))
        self.assertEqual(result.returncode, 2)
        self.assertIn("repeat_alert_cooldown_seconds must be a finite number", result.stderr)

    def test_report_missing_log(self):
        self.assertEqual(_run("report", "--log-file", str(self.log)).returncode, 1)

    @unittest.skipIf(os.name == "nt", "POSIX signals; Windows uses Ctrl+C in a console")
    def test_serve_then_sigint_stops_cleanly(self):
        port = free_port()
        proc = subprocess.Popen(
            [sys.executable, "-m", "minihoneypot", "serve", "--port", str(port), "--log-file", str(self.log)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=_env(), cwd=helpers.ROOT,
        )
        try:
            self.assertTrue(helpers.wait_for(lambda: self._port_open(port), timeout=10))
            _, reply = send_line(port, b"cli-user\r\n")
            self.assertIn(b"Access denied", reply)
            proc.send_signal(signal.SIGINT)
            out, err = proc.communicate(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        self.assertEqual(proc.returncode, 0, err)
        self.assertIn("MINIHONEYPOT - INTRUSION LOGGER", out)
        self.assertIn("Status:       RUNNING", out)
        self.assertIn("Incoming connection received", out)
        self.assertIn("Username attempt recorded", out)
        self.assertIn("Status: STOPPED", out)
        self.assertNotIn("Traceback", out + err)
        self.assertEqual(events_of(self.log, "username_attempt")[0]["username"], "cli-user")
        self.assertEqual(len(events_of(self.log, "server_stopped")), 1)

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_sigterm_also_stops_cleanly(self):
        port = free_port()
        proc = subprocess.Popen(
            [sys.executable, "-m", "minihoneypot", "serve", "--port", str(port), "--log-file", str(self.log)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=_env(), cwd=helpers.ROOT,
        )
        try:
            self.assertTrue(helpers.wait_for(lambda: self._port_open(port), timeout=10))
            proc.send_signal(signal.SIGTERM)
            out, err = proc.communicate(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        self.assertEqual(proc.returncode, 0, err)
        self.assertIn("Status: STOPPED", out)

    @unittest.skipUnless(os.name == "nt", "Windows console signals")
    def test_windows_ctrl_break_stops_cleanly(self):
        """Windows counterpart of the SIGINT/SIGTERM tests, with a client still connected."""
        port = free_port()
        proc = subprocess.Popen(
            [sys.executable, "-m", "minihoneypot", "serve", "--port", str(port), "--timeout", "60",
             "--log-file", str(self.log)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=_env(), cwd=helpers.ROOT,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        )
        try:
            self.assertTrue(helpers.wait_for(lambda: self._port_open(port), timeout=10))
            with socket.create_connection(("127.0.0.1", port), timeout=5) as idle:
                idle.recv(1024)
                proc.send_signal(signal.CTRL_BREAK_EVENT)
                out, err = proc.communicate(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        self.assertEqual(proc.returncode, 0, err)
        self.assertIn("Status: STOPPED", out)
        self.assertNotIn("Traceback", out + err)
        reasons = [e["details"]["reason"] for e in events_of(self.log, "connection_closed")]
        self.assertIn("server_shutdown", reasons)

    def test_port_already_in_use_message(self):
        with socket.socket() as blocker:
            blocker.bind(("127.0.0.1", 0))
            blocker.listen(1)
            port = blocker.getsockname()[1]
            result = _run("serve", "--port", str(port), "--log-file", str(self.log))
        self.assertEqual(result.returncode, 1)
        self.assertIn("Could not listen", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    @staticmethod
    def _port_open(port):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2) as s:
                s.close()
            return True
        except OSError:
            return False


if __name__ == "__main__":
    unittest.main()
