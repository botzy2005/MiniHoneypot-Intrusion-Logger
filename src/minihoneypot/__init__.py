"""MiniHoneypot - an educational, low-interaction TCP honeypot.

The package simulates a login prompt without ever asking for a password,
logs only the sanitized first token of the username line, writes
structured JSON Lines events and flags repeated connection activity for a
human to investigate.
"""

__all__ = ["__version__"]

__version__ = "1.0.0"
