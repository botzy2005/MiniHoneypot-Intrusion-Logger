import json
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

import helpers
from minihoneypot import logger as ev


class EventLoggerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "sub" / "events.jsonl"

    def test_creates_directory_and_writes_jsonl(self):
        with ev.EventLogger(self.path) as log:
            log.log_event(ev.EVENT_CONNECTION_OPENED, src_ip="127.0.0.1", src_port=50000, dst_port=2222)
        events = helpers.read_events(self.path)
        self.assertEqual(len(events), 1)
        e = events[0]
        self.assertEqual(e["event_type"], "connection_opened")
        self.assertEqual(e["schema_version"], ev.SCHEMA_VERSION)
        self.assertEqual((e["src_ip"], e["src_port"], e["dst_port"]), ("127.0.0.1", 50000, 2222))

    def test_timestamp_is_utc(self):
        with ev.EventLogger(self.path) as log:
            event = log.log_event(ev.EVENT_SERVER_STARTED)
        self.assertTrue(event["timestamp"].endswith("Z"))
        parsed = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
        self.assertEqual(parsed.utcoffset(), timezone.utc.utcoffset(None))

    def test_unknown_fields_and_secrets_are_dropped(self):
        with ev.EventLogger(self.path) as log:
            log.log_event(
                ev.EVENT_USERNAME_ATTEMPT,
                username="lab-admin",
                password="not-a-real-password",
                api_key="nope",
                details={"password": "x", "nested": {"token": "y", "ok": 1}},
            )
        raw = self.path.read_text(encoding="utf-8")
        self.assertNotIn("not-a-real-password", raw)
        self.assertNotIn('"password"', raw)
        self.assertNotIn('"token"', raw)
        self.assertNotIn("api_key", raw)
        self.assertEqual(json.loads(raw)["details"], {"nested": {"ok": 1}})

    def test_output_is_ascii_one_line_per_event(self):
        with ev.EventLogger(self.path) as log:
            log.log_event(ev.EVENT_USERNAME_ATTEMPT, username="a\nb\u00e9", message="line1\nline2")
        raw = self.path.read_bytes()
        self.assertEqual(raw.count(b"\n"), 1)
        raw.decode("ascii")  # raises if not pure ASCII

    def test_concurrent_writes_do_not_interleave(self):
        log = ev.EventLogger(self.path)

        def worker(n):
            for i in range(100):
                log.log_event(ev.EVENT_CONNECTION_OPENED, src_ip=f"10.0.0.{n}", src_port=i)

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        log.close()
        events = helpers.read_events(self.path)  # json.loads on every line
        self.assertEqual(len(events), 800)

    def test_rotation(self):
        log = ev.EventLogger(self.path, max_bytes=2000, backup_count=2)
        for i in range(100):
            log.log_event(ev.EVENT_CONNECTION_OPENED, src_ip="127.0.0.1", src_port=i)
        log.close()
        self.assertTrue(self.path.exists())
        self.assertTrue(self.path.with_name("events.jsonl.1").exists())
        self.assertTrue(self.path.with_name("events.jsonl.2").exists())
        self.assertFalse(self.path.with_name("events.jsonl.3").exists())
        self.assertLess(self.path.stat().st_size, 2000 + 400)

    def test_write_after_close_is_ignored(self):
        log = ev.EventLogger(self.path)
        log.close()
        log.log_event(ev.EVENT_SERVER_STOPPED)  # must not raise
        log.close()  # idempotent


if __name__ == "__main__":
    unittest.main()
