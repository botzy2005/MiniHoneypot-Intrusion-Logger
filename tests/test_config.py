import json
import math
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (adds src/ to sys.path)
from minihoneypot.config import ConfigError, HoneypotConfig, build_config


class ConfigDefaultsTest(unittest.TestCase):
    def test_defaults_are_safe(self):
        cfg = build_config()
        self.assertEqual(cfg.host, "127.0.0.1")
        self.assertTrue(cfg.is_loopback)
        self.assertFalse(cfg.allow_public_bind)
        self.assertEqual(cfg.port, 2222)
        self.assertTrue(cfg.rate_limit_enabled)
        self.assertGreater(cfg.connection_timeout, 0)
        self.assertNotIn("password", cfg.banner.lower())

    def test_public_bind_refused_without_opt_in(self):
        for host in ("0.0.0.0", "192.168.56.10", "::"):
            with self.subTest(host=host), self.assertRaises(ConfigError) as ctx:
                build_config(None, {"host": host})
            self.assertIn("--allow-public", str(ctx.exception))

    def test_public_bind_allowed_with_opt_in(self):
        cfg = build_config(None, {"host": "0.0.0.0", "allow_public_bind": True})
        self.assertFalse(cfg.is_loopback)

    def test_ipv6_loopback_allowed(self):
        self.assertTrue(build_config(None, {"host": "::1"}).is_loopback)

    def test_hostname_rejected(self):
        with self.assertRaises(ConfigError):
            build_config(None, {"host": "localhost"})

    def test_invalid_values(self):
        bad = [
            {"port": 70000},
            {"port": -1},
            {"connection_timeout": 0},
            {"max_input_bytes": 0},
            {"max_input_bytes": 10**9},
            {"rate_limit_max_connections": -5},
            {"repeat_threshold": 0},
            {"log_file": "   "},
            {"banner": "x" * 5000},
        ]
        for override in bad:
            with self.subTest(override=override), self.assertRaises(ConfigError):
                build_config(None, override)

    def test_non_finite_floats_rejected(self):
        fields = ["connection_timeout", "rate_limit_window_seconds", "repeat_window_seconds",
                  "repeat_alert_cooldown_seconds"]
        for name in fields:
            for value in (math.nan, math.inf, -math.inf):
                with self.subTest(field=name, value=value), self.assertRaises(ConfigError) as ctx:
                    build_config(None, {name: value})
                self.assertIn(name, str(ctx.exception))
                self.assertIn("finite", str(ctx.exception))

    def test_direct_dataclass_validation_rejects_nan(self):
        with self.assertRaises(ConfigError):
            HoneypotConfig(repeat_alert_cooldown_seconds=math.nan).validate()

    def test_per_ip_limits_are_capped(self):
        for name in ("rate_limit_max_connections", "repeat_threshold"):
            with self.subTest(field=name), self.assertRaises(ConfigError):
                build_config(None, {name: 1001})
            self.assertEqual(getattr(build_config(None, {name: 1000}), name), 1000)

    def test_finite_edge_values_still_accepted(self):
        cfg = build_config(None, {"connection_timeout": 0.5, "rate_limit_window_seconds": 1e6,
                                  "repeat_window_seconds": 0.001, "repeat_alert_cooldown_seconds": 0})
        self.assertEqual(cfg.repeat_alert_cooldown_seconds, 0.0)

    def test_none_overrides_ignored(self):
        cfg = build_config(None, {"port": None, "host": None})
        self.assertEqual(cfg.port, HoneypotConfig().port)


class ConfigFileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _write(self, content: str) -> str:
        path = Path(self.tmp.name) / "config.json"
        path.write_text(content, encoding="utf-8")
        return str(path)

    def test_file_then_cli_override(self):
        path = self._write(json.dumps({"port": 2323, "repeat_threshold": 3}))
        cfg = build_config(path, {"port": 2424})
        self.assertEqual(cfg.port, 2424)
        self.assertEqual(cfg.repeat_threshold, 3)

    def test_unknown_key_rejected(self):
        with self.assertRaises(ConfigError):
            build_config(self._write(json.dumps({"prot": 22})))

    def test_wrong_type_rejected(self):
        for content in ({"port": "abc"}, {"rate_limit_enabled": "yes"}, {"port": 22.5}, {"banner": 5}):
            with self.subTest(content=content), self.assertRaises(ConfigError):
                build_config(self._write(json.dumps(content)))

    def test_non_finite_json_literals_rejected(self):
        # Python's json module accepts these non-standard literals.
        fields = ["connection_timeout", "rate_limit_window_seconds", "repeat_window_seconds",
                  "repeat_alert_cooldown_seconds"]
        for name in fields:
            for literal in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(field=name, literal=literal), self.assertRaises(ConfigError) as ctx:
                    build_config(self._write('{"%s": %s}' % (name, literal)))
                self.assertIn("finite", str(ctx.exception))

    def test_non_finite_json_for_integer_field(self):
        for literal in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(literal=literal), self.assertRaises(ConfigError):
                build_config(self._write('{"port": %s}' % literal))

    def test_invalid_json(self):
        with self.assertRaises(ConfigError):
            build_config(self._write("{not json"))

    def test_missing_file(self):
        with self.assertRaises(ConfigError):
            build_config(str(Path(self.tmp.name) / "nope.json"))

    def test_example_config_is_valid(self):
        example = helpers.ROOT / "examples" / "config.example.json"
        cfg = build_config(str(example))
        self.assertTrue(cfg.is_loopback)


if __name__ == "__main__":
    unittest.main()
