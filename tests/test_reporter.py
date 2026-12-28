import argparse
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import helpers
from minihoneypot import reporter


def _event(event_type, ts, ip=None, **extra):
    e = {"schema_version": 1, "event_id": "x", "timestamp": ts, "event_type": event_type}
    if ip:
        e.update({"src_ip": ip, "src_port": 40000, "dst_port": 2222})
    e.update(extra)
    return e


def synthetic_events():
    """Deterministic synthetic log: one busy IP, two quiet ones (TEST-NET ranges)."""
    events = []
    busy = "203.0.113.7"
    for i in range(6):
        ts = f"2026-01-01T10:0{i}:00.000Z"
        events.append(_event("connection_opened", ts, busy))
        events.append(_event("username_attempt", ts, busy, username=["root", "admin", "oracle", "root", "pi", "root"][i],
                             input_flags=["oversized_input", "truncated"] if i == 5 else []))
    events.append(_event("repeated_activity", "2026-01-01T10:04:00.000Z", busy))
    events.append(_event("rate_limited", "2026-01-01T10:05:30.000Z", busy))
    events.append(_event("connection_opened", "2026-01-01T11:00:00.000Z", "198.51.100.20"))
    events.append(_event("username_attempt", "2026-01-01T11:00:00.000Z", "198.51.100.20", username="admin", input_flags=[]))
    events.append(_event("connection_opened", "2026-01-01T12:30:00.000Z", "192.0.2.55"))
    events.append(_event("username_attempt", "2026-01-01T12:30:00.000Z", "192.0.2.55", username="", input_flags=["empty"]))
    events.append(_event("connection_timeout", "2026-01-01T12:31:00.000Z", "192.0.2.55"))
    return events


class AnalyzeTest(unittest.TestCase):
    def setUp(self):
        self.report = reporter.analyze(synthetic_events(), top=5, bucket="hour", repeat_threshold=5)

    def test_summary(self):
        s = self.report["summary"]
        self.assertEqual(s["total_connection_attempts"], 8)
        self.assertEqual(s["unique_source_ips"], 3)
        self.assertEqual(s["username_attempts"], 8)
        self.assertEqual(s["empty_usernames"], 1)
        self.assertEqual(s["repeated_activity_alerts"], 1)
        self.assertEqual(s["rate_limited_connections"], 1)
        self.assertEqual(s["timeouts"], 1)
        self.assertEqual(s["first_seen"], "2026-01-01T10:00:00Z")
        self.assertEqual(s["last_seen"], "2026-01-01T12:30:00Z")

    def test_top_ips_and_usernames(self):
        self.assertEqual(self.report["top_source_ips"][0], {"ip": "203.0.113.7", "connections": 6})
        self.assertEqual(self.report["top_usernames"][0], {"username": "root", "attempts": 3})
        self.assertEqual(self.report["top_usernames"][1], {"username": "admin", "attempts": 2})

    def test_repeated_usernames_and_connections(self):
        repeated = {r["username"]: r for r in self.report["repeated_usernames"]}
        self.assertEqual(set(repeated), {"root", "admin"})
        self.assertEqual(repeated["admin"]["distinct_ips"], 2)
        self.assertEqual([r["ip"] for r in self.report["repeated_connections"]], ["203.0.113.7"])

    def test_activity_by_time(self):
        self.assertEqual(self.report["activity_by_time"]["counts"],
                         {"2026-01-01 10:00": 6, "2026-01-01 11:00": 1, "2026-01-01 12:00": 1})
        by_day = reporter.analyze(synthetic_events(), bucket="day")
        self.assertEqual(by_day["activity_by_time"]["counts"], {"2026-01-01": 8})

    def test_suspicious_wording_is_careful(self):
        items = self.report["suspicious_activity"]
        self.assertEqual(items[0]["ip"], "203.0.113.7")
        self.assertEqual(items[0]["attention"], "high")
        self.assertTrue(items[0]["summary"].startswith("Suspicious activity requiring investigation"))
        flagged = {i["ip"] for i in items}
        self.assertNotIn("198.51.100.20", flagged)  # one normal connection is not suspicious
        for fmt in ("text", "markdown", "json"):
            out = reporter.render(self.report, fmt).lower()
            # "malicious" may only appear in the disclaimer that says repeats do NOT prove it.
            self.assertEqual(out.count("malicious"), out.count("do not prove malicious intent"), fmt)

    def test_empty_log(self):
        report = reporter.analyze([])
        self.assertEqual(report["summary"]["total_connection_attempts"], 0)
        self.assertIn("No suspicious activity", reporter.render_text(report))

    def test_bad_bucket(self):
        with self.assertRaises(ValueError):
            reporter.analyze([], bucket="week")


class LoadAndRenderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = Path(self.tmp.name) / "events.jsonl"

    def test_malformed_lines_are_skipped(self):
        lines = [json.dumps(e) for e in synthetic_events()]
        lines[3:3] = ["{not json", "[1,2,3]", '{"no_event_type": true}', "", "\x00\x01garbage"]
        self.log.write_text("\n".join(lines) + "\n{\"truncated", encoding="utf-8")
        loaded = reporter.load_events([self.log])
        self.assertEqual(len(loaded.events), len(synthetic_events()))
        self.assertEqual(loaded.malformed_lines, 5)

    def test_hostile_values_are_escaped(self):
        events = [
            _event("connection_opened", "2026-01-01T10:00:00Z", "127.0.0.1"),
            _event("username_attempt", "2026-01-01T10:00:00Z", "127.0.0.1",
                   username="\x1b[31m|evil*`<script>", input_flags=[]),
            _event("connection_opened", "not-a-time", "127.0.0.1"),
        ]
        report = reporter.analyze(events)
        self.assertNotIn("\x1b", reporter.render_text(report))
        md = reporter.render_markdown(report)
        self.assertNotIn("<script>", md)
        self.assertIn("\\|evil", md)

    def _run_cli(self, *argv):
        parser = argparse.ArgumentParser()
        reporter.add_report_arguments(parser)
        args = parser.parse_args(list(argv))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = reporter.run_report(args)
        return code, out.getvalue(), err.getvalue()

    def test_cli_writes_markdown_and_json(self):
        self.log.write_text("\n".join(json.dumps(e) for e in synthetic_events()), encoding="utf-8")
        md_path = Path(self.tmp.name) / "reports" / "r.md"
        code, out, _ = self._run_cli("--log-file", str(self.log), "--output", str(md_path), "--quiet")
        self.assertEqual(code, 0)
        self.assertEqual(out, "")
        self.assertTrue(md_path.read_text(encoding="utf-8").startswith("# MiniHoneypot Activity Report"))

        json_path = Path(self.tmp.name) / "r.json"
        code, _, _ = self._run_cli("--log-file", str(self.log), "--output", str(json_path), "--quiet")
        self.assertEqual(json.loads(json_path.read_text(encoding="utf-8"))["summary"]["unique_source_ips"], 3)

    def test_cli_text_to_stdout(self):
        self.log.write_text("\n".join(json.dumps(e) for e in synthetic_events()), encoding="utf-8")
        code, out, _ = self._run_cli("--log-file", str(self.log), "--bucket", "minute", "--top", "3")
        self.assertEqual(code, 0)
        self.assertIn("MINIHONEYPOT - ACTIVITY REPORT", out)
        self.assertIn("2026-01-01 10:05", out)

    def test_cli_wildcard_includes_rotated_logs(self):
        events = [json.dumps(e) for e in synthetic_events()]
        self.log.write_text("\n".join(events[:5]) + "\n", encoding="utf-8")
        self.log.with_name("events.jsonl.1").write_text("\n".join(events[5:]) + "\n", encoding="utf-8")
        out_path = Path(self.tmp.name) / "r.json"
        code, _, _ = self._run_cli("--log-file", str(Path(self.tmp.name) / "events.jsonl*"),
                                   "--output", str(out_path), "--quiet")
        self.assertEqual(code, 0)
        report = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["total_connection_attempts"], 8)
        self.assertEqual(len(report["sources"]), 2)

    def test_cli_counts_malformed_lines_when_streaming(self):
        self.log.write_text("{bad\n" + json.dumps(synthetic_events()[0]) + "\n", encoding="utf-8")
        out_path = Path(self.tmp.name) / "r.json"
        self._run_cli("--log-file", str(self.log), "--output", str(out_path), "--quiet")
        self.assertEqual(json.loads(out_path.read_text(encoding="utf-8"))["summary"]["malformed_log_lines_skipped"], 1)

    def test_cli_wildcard_matching_nothing(self):
        code, _, err = self._run_cli("--log-file", str(Path(self.tmp.name) / "nothing*.jsonl"))
        self.assertEqual(code, 1)

    def test_cli_missing_log(self):
        code, _, err = self._run_cli("--log-file", str(Path(self.tmp.name) / "missing.jsonl"))
        self.assertEqual(code, 1)
        self.assertIn("not found", err)

    def test_sample_events_file_is_valid(self):
        sample = helpers.ROOT / "examples" / "sample_events.jsonl"
        loaded = reporter.load_events([sample])
        self.assertEqual(loaded.malformed_lines, 0)
        self.assertGreater(len(loaded.events), 0)
        report = reporter.analyze(loaded.events)
        self.assertGreater(report["summary"]["total_connection_attempts"], 0)


if __name__ == "__main__":
    unittest.main()
