"""Input sanitization for untrusted client data.

Everything a client sends is hostile until proven otherwise. Before a
username reaches the log file or the terminal we:

* strip Telnet negotiation bytes (``IAC`` sequences),
* decode leniently (bad UTF-8 never raises),
* keep only the first token, so for ``root mypassword`` or ``root:secret``
  the part after the separator (which may be a password) is discarded,
* allow only printable ASCII (no control characters or ANSI escape codes
  that could corrupt a terminal or a log viewer),
* cap the length.

The result also carries *flags* describing what was changed, which are
useful signals for an analyst (e.g. a client sending binary data).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List

# Telnet "Interpret As Command" byte and the commands that take an option.
_IAC = 0xFF
_SB, _SE = 0xFA, 0xF0
_OPTION_COMMANDS = {0xFB, 0xFC, 0xFD, 0xFE}  # WILL, WONT, DO, DONT

# Printable ASCII excluding space: 0x21 '!' .. 0x7E '~'.
_ALLOWED_CHAR = re.compile(r"[\x21-\x7e]")
# ANSI/VT escape sequences (colour codes, cursor moves, OSC title changes).
_ANSI_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])")
# Separators after which anything may be a secret, so it is discarded.
_TOKEN_SPLIT = re.compile(r"[\s:]+")

FLAG_EMPTY = "empty"
FLAG_TRUNCATED = "truncated"
FLAG_INVALID_CHARS = "invalid_characters_removed"
FLAG_EXTRA_DATA = "extra_data_discarded"
FLAG_OVERSIZED = "oversized_input"
FLAG_NON_UTF8 = "non_utf8_bytes"
FLAG_TELNET = "telnet_negotiation_removed"


@dataclass
class SanitizedUsername:
    value: str
    flags: List[str] = field(default_factory=list)
    original_length: int = 0

    @property
    def is_empty(self) -> bool:
        return not self.value


def strip_telnet_negotiation(data: bytes) -> "tuple[bytes, bool]":
    """Remove Telnet IAC command sequences from ``data``.

    Returns the cleaned bytes and whether anything was removed.
    """
    out = bytearray()
    i, n, removed = 0, len(data), False
    while i < n:
        byte = data[i]
        if byte != _IAC:
            out.append(byte)
            i += 1
            continue
        removed = True
        if i + 1 >= n:  # dangling IAC at the end
            break
        cmd = data[i + 1]
        if cmd == _IAC:  # escaped 0xFF data byte: drop it (not printable ASCII anyway)
            i += 2
        elif cmd in _OPTION_COMMANDS:
            i += 3
        elif cmd == _SB:  # sub-negotiation: skip until IAC SE
            end = data.find(bytes([_IAC, _SE]), i + 2)
            i = n if end == -1 else end + 2
        else:
            i += 2
    return bytes(out), removed


def sanitize_username(raw: bytes, max_length: int, oversized: bool = False) -> SanitizedUsername:
    """Turn raw client bytes into a safe, short, log-friendly username."""
    flags: List[str] = []
    if oversized:
        flags.append(FLAG_OVERSIZED)

    data, had_telnet = strip_telnet_negotiation(raw)
    if had_telnet:
        flags.append(FLAG_TELNET)

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("utf-8", errors="replace")
        flags.append(FLAG_NON_UTF8)

    original_length = len(text.strip())
    without_escapes = _ANSI_ESCAPE.sub("", text)
    escapes_removed = without_escapes != text
    text = without_escapes.strip()

    tokens = [t for t in _TOKEN_SPLIT.split(text) if t]
    first = tokens[0] if tokens else ""
    if len(tokens) > 1 or (first and first != text):
        flags.append(FLAG_EXTRA_DATA)

    cleaned = "".join(ch for ch in first if _ALLOWED_CHAR.fullmatch(ch))
    if len(cleaned) != len(first) or escapes_removed:
        flags.append(FLAG_INVALID_CHARS)

    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length]
        flags.append(FLAG_TRUNCATED)

    if not cleaned:
        flags.append(FLAG_EMPTY)

    return SanitizedUsername(value=cleaned, flags=flags, original_length=original_length)


def safe_for_terminal(text: str, max_length: int = 200) -> str:
    """Make arbitrary text safe to print (used for error messages)."""
    cleaned = "".join(ch if 0x20 <= ord(ch) < 0x7F else "?" for ch in str(text))
    return cleaned[:max_length]
