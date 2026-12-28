"""Configuration for MiniHoneypot.

Settings come from three layers, later layers overriding earlier ones:

1. Safe built-in defaults (:class:`HoneypotConfig`).
2. An optional JSON config file (``--config path/to/config.json``).
3. Command-line flags.

Every value is validated before the server starts, so a typo in a config
file produces a clear error message instead of a crash at runtime.
"""

from __future__ import annotations

import ipaddress
import json
import math
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any, Dict, Mapping, Optional

DEFAULT_BANNER = (
    "MiniHoneypot Secure Gateway (simulated service)\r\n"
    "Authorized access only. All activity is monitored.\r\n"
    "\r\n"
    "login: "
)


#: Upper limit for per-IP counters (rate limit and repeat threshold).
MAX_PER_IP_LIMIT = 1000


class ConfigError(ValueError):
    """Raised when a configuration value is missing or invalid."""


@dataclass
class HoneypotConfig:
    """All tunable settings, with safe defaults.

    The defaults are deliberately conservative: the service listens on the
    loopback interface only, inputs are short, and idle clients are
    disconnected quickly.
    """

    # --- Network -----------------------------------------------------------
    host: str = "127.0.0.1"
    port: int = 2222
    #: Binding to a non-loopback address requires this explicit opt-in.
    allow_public_bind: bool = False

    # --- Simulated service -------------------------------------------------
    banner: str = DEFAULT_BANNER
    denied_message: str = "\r\nAccess denied.\r\n"

    # --- Input safety ------------------------------------------------------
    #: Maximum raw bytes read from a client before we stop reading.
    max_input_bytes: int = 512
    #: Maximum length of a stored (sanitized) username.
    max_username_length: int = 64
    #: Seconds a client may stay idle before being disconnected.
    connection_timeout: float = 10.0

    # --- Capacity ----------------------------------------------------------
    #: Simultaneous client connections the server will handle.
    max_concurrent_connections: int = 50

    # --- Rate limiting (per source IP, sliding window) ---------------------
    rate_limit_enabled: bool = True
    rate_limit_max_connections: int = 30
    rate_limit_window_seconds: float = 60.0

    # --- Repeated-activity detection (per source IP, sliding window) -------
    repeat_threshold: int = 5
    repeat_window_seconds: float = 60.0
    #: After warning about an IP, wait this long before warning again.
    repeat_alert_cooldown_seconds: float = 60.0

    # --- Logging -------------------------------------------------------------
    log_file: str = "logs/events.jsonl"
    #: Rotate the log once it exceeds this many bytes (0 disables rotation).
    max_log_bytes: int = 10 * 1024 * 1024
    #: Number of rotated files to keep (events.jsonl.1, .2, ...).
    log_backup_count: int = 3

    # ----------------------------------------------------------------------
    def validate(self) -> "HoneypotConfig":
        """Check every value and raise :class:`ConfigError` on problems."""
        try:
            ip = ipaddress.ip_address(self.host)
        except ValueError as exc:
            raise ConfigError(
                f"host must be a literal IPv4/IPv6 address, got {self.host!r}"
            ) from exc

        if not ip.is_loopback and not self.allow_public_bind:
            raise ConfigError(
                f"Refusing to bind to non-loopback address {self.host}. "
                "Exposing a honeypot to a network is a deliberate decision: "
                "re-run with --allow-public (or set allow_public_bind=true) "
                "only on an isolated lab network you control."
            )

        # Port 0 asks the operating system for any free port (used by tests).
        if not (0 <= int(self.port) <= 65535):
            raise ConfigError(f"port must be 0-65535, got {self.port}")

        _require_positive("max_input_bytes", self.max_input_bytes, maximum=65536)
        _require_positive("max_username_length", self.max_username_length, maximum=1024)
        _require_positive("connection_timeout", self.connection_timeout, maximum=3600)
        _require_positive("max_concurrent_connections", self.max_concurrent_connections, maximum=10000)
        # These two also size the detectors' per-IP memory, so they are
        # capped to keep the documented memory upper bound meaningful.
        _require_positive("rate_limit_max_connections", self.rate_limit_max_connections, maximum=MAX_PER_IP_LIMIT)
        _require_positive("rate_limit_window_seconds", self.rate_limit_window_seconds)
        _require_positive("repeat_threshold", self.repeat_threshold, maximum=MAX_PER_IP_LIMIT)
        _require_positive("repeat_window_seconds", self.repeat_window_seconds)
        _require_finite("repeat_alert_cooldown_seconds", self.repeat_alert_cooldown_seconds)
        if self.repeat_alert_cooldown_seconds < 0:
            raise ConfigError("repeat_alert_cooldown_seconds must be >= 0")
        if self.max_log_bytes < 0:
            raise ConfigError("max_log_bytes must be >= 0 (0 disables rotation)")
        if self.log_backup_count < 0:
            raise ConfigError("log_backup_count must be >= 0")
        if not str(self.log_file).strip():
            raise ConfigError("log_file must not be empty")
        if len(self.banner.encode("utf-8")) > 4096:
            raise ConfigError("banner must be 4096 bytes or fewer")
        return self

    @property
    def is_loopback(self) -> bool:
        return ipaddress.ip_address(self.host).is_loopback

    @property
    def log_path(self) -> Path:
        return Path(self.log_file)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _require_finite(name: str, value: Any) -> None:
    """Reject non-numbers, NaN, +Infinity and -Infinity.

    NaN is especially dangerous because every comparison with it is
    False, so it would slip past ``value <= 0`` style range checks.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{name} must be a number, got {value!r}")
    if not math.isfinite(value):
        raise ConfigError(f"{name} must be a finite number, got {value!r}")


def _require_positive(name: str, value: Any, maximum: Optional[float] = None) -> None:
    _require_finite(name, value)
    if value <= 0:
        raise ConfigError(f"{name} must be greater than 0, got {value}")
    if maximum is not None and value > maximum:
        raise ConfigError(f"{name} must be at most {maximum}, got {value}")


_FIELD_TYPES = {f.name: f.type for f in fields(HoneypotConfig)}


def _coerce(name: str, value: Any) -> Any:
    """Convert JSON values to the field's declared type with clear errors."""
    declared = _FIELD_TYPES[name]
    try:
        if declared in ("bool", bool):
            if isinstance(value, bool):
                return value
            raise TypeError
        if declared in ("int", int):
            if isinstance(value, bool):
                raise TypeError
            if isinstance(value, float) and not value.is_integer():
                raise TypeError
            return int(value)
        if declared in ("float", float):
            if isinstance(value, bool):
                raise TypeError
            return float(value)
        if declared in ("str", str):
            if not isinstance(value, str):
                raise TypeError
            return value
    except (TypeError, ValueError, OverflowError) as exc:
        raise ConfigError(f"{name} has the wrong type: {value!r}") from exc
    return value


def build_config(
    file_path: Optional[str] = None,
    overrides: Optional[Mapping[str, Any]] = None,
) -> HoneypotConfig:
    """Create a validated config from defaults, a JSON file and overrides.

    ``overrides`` entries whose value is ``None`` are ignored so that
    unset command-line flags do not clobber file settings.
    """
    values: Dict[str, Any] = {}

    if file_path:
        path = Path(file_path)
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ConfigError(f"config file not found: {path}") from exc
        except json.JSONDecodeError as exc:
            raise ConfigError(f"config file is not valid JSON: {exc}") from exc
        if not isinstance(raw, dict):
            raise ConfigError("config file must contain a JSON object")
        unknown = sorted(set(raw) - set(_FIELD_TYPES))
        if unknown:
            raise ConfigError(f"unknown config keys: {', '.join(unknown)}")
        values.update(raw)

    for key, value in (overrides or {}).items():
        if value is None:
            continue
        if key not in _FIELD_TYPES:
            raise ConfigError(f"unknown config key: {key}")
        values[key] = value

    coerced = {key: _coerce(key, value) for key, value in values.items()}
    return HoneypotConfig(**coerced).validate()
