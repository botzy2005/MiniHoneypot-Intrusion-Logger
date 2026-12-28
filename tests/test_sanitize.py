import unittest

import helpers  # noqa: F401
from minihoneypot.sanitize import (
    FLAG_EMPTY,
    FLAG_EXTRA_DATA,
    FLAG_INVALID_CHARS,
    FLAG_NON_UTF8,
    FLAG_OVERSIZED,
    FLAG_TELNET,
    FLAG_TRUNCATED,
    safe_for_terminal,
    sanitize_username,
    strip_telnet_negotiation,
)


class SanitizeUsernameTest(unittest.TestCase):
    def test_plain_username_unchanged(self):
        result = sanitize_username(b"testuser01", 64)
        self.assertEqual(result.value, "testuser01")
        self.assertEqual(result.flags, [])

    def test_surrounding_whitespace_stripped(self):
        self.assertEqual(sanitize_username(b"  lab-admin \t", 64).value, "lab-admin")

    def test_empty_and_whitespace(self):
        for raw in (b"", b"   ", b"\t\t"):
            with self.subTest(raw=raw):
                result = sanitize_username(raw, 64)
                self.assertEqual(result.value, "")
                self.assertIn(FLAG_EMPTY, result.flags)

    def test_second_token_discarded_so_passwords_are_never_stored(self):
        for raw in (b"demo-user not-a-real-password", b"demo-user:not-a-real-password", b"demo-user\tsecret"):
            with self.subTest(raw=raw):
                result = sanitize_username(raw, 64)
                self.assertEqual(result.value, "demo-user")
                self.assertIn(FLAG_EXTRA_DATA, result.flags)
                self.assertNotIn("password", result.value)
                self.assertNotIn("secret", result.value)

    def test_control_characters_removed(self):
        result = sanitize_username(b"us\x00er\x07\x08x", 64)
        self.assertEqual(result.value, "userx")
        self.assertIn(FLAG_INVALID_CHARS, result.flags)

    def test_ansi_escape_sequences_fully_removed(self):
        result = sanitize_username(b"\x1b[31mred-user\x1b[0m", 64)
        self.assertEqual(result.value, "red-user")
        self.assertIn(FLAG_INVALID_CHARS, result.flags)
        osc = sanitize_username(b"\x1b]0;window-title\x07root", 64)
        self.assertEqual(osc.value, "root")

    def test_invalid_utf8_never_raises(self):
        result = sanitize_username(b"\x80\x81bad-bytes", 64)
        self.assertEqual(result.value, "bad-bytes")
        self.assertIn(FLAG_NON_UTF8, result.flags)

    def test_non_ascii_removed(self):
        result = sanitize_username("t\u00e9st\u202euser".encode("utf-8"), 64)
        self.assertEqual(result.value, "tstuser")
        self.assertIn(FLAG_INVALID_CHARS, result.flags)

    def test_truncated_to_max_length(self):
        result = sanitize_username(b"A" * 500, 64, oversized=True)
        self.assertEqual(len(result.value), 64)
        self.assertIn(FLAG_TRUNCATED, result.flags)
        self.assertIn(FLAG_OVERSIZED, result.flags)

    def test_output_is_always_printable_ascii(self):
        samples = [bytes(range(256)), b"\xff" * 10, b"\x1b[2J\x1b[H", b"$(whoami);rm -rf /"]
        for raw in samples:
            with self.subTest(raw=raw[:16]):
                value = sanitize_username(raw, 64).value
                self.assertTrue(all(0x21 <= ord(c) <= 0x7E for c in value), value)
                self.assertLessEqual(len(value), 64)


class TelnetTest(unittest.TestCase):
    def test_strips_option_negotiation(self):
        data, removed = strip_telnet_negotiation(b"\xff\xfb\x01\xff\xfd\x03oracle")
        self.assertEqual(data, b"oracle")
        self.assertTrue(removed)

    def test_strips_subnegotiation(self):
        data, _ = strip_telnet_negotiation(b"\xff\xfa\x18\x00xterm\xff\xf0guest")
        self.assertEqual(data, b"guest")

    def test_dangling_and_unterminated(self):
        self.assertEqual(strip_telnet_negotiation(b"user\xff")[0], b"user")
        self.assertEqual(strip_telnet_negotiation(b"user\xff\xfa\x18never-ends")[0], b"user")

    def test_flag_set(self):
        self.assertIn(FLAG_TELNET, sanitize_username(b"\xff\xfb\x01root", 64).flags)


class SafeForTerminalTest(unittest.TestCase):
    def test_replaces_control_and_limits_length(self):
        self.assertEqual(safe_for_terminal("a\x1bb\nc"), "a?b?c")
        self.assertEqual(len(safe_for_terminal("x" * 1000, 50)), 50)


if __name__ == "__main__":
    unittest.main()
