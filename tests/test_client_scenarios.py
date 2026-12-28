"""Run every tools/test_client.py scenario against an in-process server."""

import argparse
import contextlib
import io
import tempfile
import threading
import time
import unittest
from pathlib import Path

import helpers
from helpers import events_of, running_server

tc = helpers.load_test_client()


def _opts(**kw):
    base = dict(burst=6, oversize=3000, idle_wait=5.0, shutdown_wait=10.0, io_timeout=5.0)
    base.update(kw)
    return argparse.Namespace(**base)


class ClientScenarioTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = Path(self.tmp.name) / "events.jsonl"

    def _run(self, name, server_overrides=None, **opt_overrides):
        overrides = {"rate_limit_max_connections": 200, "connection_timeout": 1.0}
        overrides.update(server_overrides or {})
        with running_server(self.tmp.name, **overrides) as (_, port):
            client = tc.Client("127.0.0.1", port, 5.0)
            with contextlib.redirect_stdout(io.StringIO()):
                return tc.SCENARIOS[name][0](client, _opts(**opt_overrides))

    def test_each_non_interactive_scenario_passes(self):
        for name in tc.ALL_ORDER:
            with self.subTest(scenario=name):
                result = self._run(name)
                self.assertEqual(result.status, "PASS", result.details)

    def test_same_source_burst_trips_rate_limiter(self):
        result = self._run("same-source", {"rate_limit_max_connections": 3}, burst=6)
        self.assertEqual(result.status, "PASS")
        self.assertIn("answered normally: 3, refused by rate limiter: 3", result.details)

    def test_skip_reported_when_rate_limited(self):
        with running_server(self.tmp.name, rate_limit_max_connections=1) as (_, port):
            client = tc.Client("127.0.0.1", port, 5.0)
            client.attempt(b"first\r\n")
            result = tc.scenario_normal(client, _opts())
        self.assertEqual(result.status, "SKIP")

    def test_shutdown_scenario(self):
        with running_server(self.tmp.name, connection_timeout=30) as (server, port):
            client = tc.Client("127.0.0.1", port, 5.0)
            holder = {}

            def run():
                with contextlib.redirect_stdout(io.StringIO()):
                    holder["result"] = tc.scenario_shutdown(client, _opts())

            t = threading.Thread(target=run)
            t.start()
            self.assertTrue(helpers.wait_for(lambda: server.active_connections() == 1))
            time.sleep(0.1)
            server.stop()  # what Ctrl+C does in the real CLI
            t.join(15)
        self.assertEqual(holder["result"].status, "PASS", holder["result"].details)
        self.assertEqual(events_of(self.log, "connection_closed")[0]["details"]["reason"], "server_shutdown")

    def test_shutdown_scenario_skips_when_rate_limited(self):
        # Regression: a rate-limited close used to be reported as a shutdown.
        with running_server(self.tmp.name, rate_limit_max_connections=1) as (_, port):
            client = tc.Client("127.0.0.1", port, 5.0)
            client.attempt(b"first\r\n")
            with contextlib.redirect_stdout(io.StringIO()):
                result = tc.scenario_shutdown(client, _opts(shutdown_wait=2.0))
        self.assertEqual(result.status, "SKIP", result.details)

    def test_connection_refused_is_a_failure(self):
        port = helpers.free_port()  # nothing listening
        client = tc.Client("127.0.0.1", port, 2.0)
        result = tc.scenario_normal(client, _opts())
        self.assertEqual(result.status, "FAIL")

    def test_main_list_and_exit_code(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(tc.main(["--list"]), 0)
        self.assertIn("same-source", out.getvalue())
        port = helpers.free_port()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(tc.main(["--port", str(port), "--scenario", "normal"]), 1)


if __name__ == "__main__":
    unittest.main()
