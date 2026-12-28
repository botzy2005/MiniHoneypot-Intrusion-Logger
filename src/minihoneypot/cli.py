"""Command-line entry point.

    minihoneypot serve  [options]   start the honeypot
    minihoneypot report [options]   analyse a JSON Lines event log

Without installing the package you can run the same thing with
``python -m minihoneypot`` (with ``src`` on ``PYTHONPATH``).
"""

from __future__ import annotations

import argparse
import signal
import sys
from typing import List, Optional

from . import __version__
from .config import ConfigError, build_config
from .logger import setup_console
from .reporter import add_report_arguments, run_report
from .server import HoneypotServer

HEADER_TITLE = "MINIHONEYPOT - INTRUSION LOGGER"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="minihoneypot",
        description="Educational low-interaction TCP honeypot. Never prompts for a password; logs only the sanitized first username token.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="{serve,report}")

    serve = sub.add_parser("serve", help="start the honeypot listener")
    serve.add_argument("--config", help="path to a JSON config file")
    serve.add_argument("--host", help="IP address to bind (default 127.0.0.1)")
    serve.add_argument("--port", type=int, help="TCP port to listen on (default 2222)")
    serve.add_argument("--allow-public", dest="allow_public_bind", action="store_true", default=None,
                       help="permit binding to a non-loopback address (lab networks only)")
    serve.add_argument("--log-file", help="JSON Lines event log path (default logs/events.jsonl)")
    serve.add_argument("--timeout", dest="connection_timeout", type=float,
                       help="seconds a client may stay idle (default 10)")
    serve.add_argument("--max-input-bytes", type=int, help="max bytes read per client (default 512)")
    serve.add_argument("--max-username-length", type=int, help="max stored username length (default 64)")
    serve.add_argument("--max-connections", dest="max_concurrent_connections", type=int,
                       help="max simultaneous clients (default 50)")
    serve.add_argument("--rate-limit", dest="rate_limit_max_connections", type=int,
                       help="max connections per IP per window, 1-1000 (default 30)")
    serve.add_argument("--rate-window", dest="rate_limit_window_seconds", type=float,
                       help="rate-limit window in seconds (default 60)")
    serve.add_argument("--no-rate-limit", dest="rate_limit_enabled", action="store_false", default=None,
                       help="disable rate limiting (detection still runs)")
    serve.add_argument("--repeat-threshold", type=int,
                       help="connections per IP within the window that trigger a warning, 1-1000 (default 5)")
    serve.add_argument("--repeat-window", dest="repeat_window_seconds", type=float,
                       help="repeated-activity window in seconds (default 60)")
    serve.add_argument("-v", "--verbose", action="store_true", help="also show debug messages")
    serve.add_argument("--no-color", action="store_true", help="disable coloured output")

    report = sub.add_parser("report", help="generate an activity report from an event log")
    add_report_arguments(report)
    return parser


def _print_header(host: str, port: int, cfg) -> None:  # type: ignore[no-untyped-def]
    line = "-" * 44
    rl = (f"{cfg.rate_limit_max_connections} conn / {cfg.rate_limit_window_seconds:g}s per IP"
          if cfg.rate_limit_enabled else "disabled")
    print(HEADER_TITLE)
    print(line)
    print("Status:       RUNNING")
    print(f"Host:         {host}{'' if cfg.is_loopback else '   (NON-LOOPBACK - exposed to the network)'}")
    print(f"Port:         {port}")
    print(f"Event log:    {cfg.log_file}")
    print(f"Rate limit:   {rl}")
    print(f"Repeat alert: {cfg.repeat_threshold} conn / {cfg.repeat_window_seconds:g}s per IP")
    print(f"Timeout:      {cfg.connection_timeout:g}s   Max input: {cfg.max_input_bytes} bytes")
    print("Passwords:    not requested; only the first username token is logged")
    print(line)
    print("Press Ctrl+C to stop.\n", flush=True)


def _install_signal_handlers() -> None:
    """Turn SIGTERM (Linux) / SIGBREAK (Windows) into a graceful stop."""

    def _raise_interrupt(signum, frame):  # type: ignore[no-untyped-def]
        raise KeyboardInterrupt

    for name in ("SIGTERM", "SIGBREAK"):
        sig = getattr(signal, name, None)
        if sig is not None:
            try:
                signal.signal(sig, _raise_interrupt)
            except (ValueError, OSError):  # not in main thread / unsupported
                pass


def run_serve(args: argparse.Namespace) -> int:
    console = setup_console(verbose=args.verbose, use_colour=False if args.no_color else None)
    overrides = {
        key: getattr(args, key)
        for key in (
            "host", "port", "allow_public_bind", "log_file", "connection_timeout", "max_input_bytes",
            "max_username_length", "max_concurrent_connections", "rate_limit_max_connections",
            "rate_limit_window_seconds", "rate_limit_enabled", "repeat_threshold", "repeat_window_seconds",
        )
    }
    try:
        cfg = build_config(args.config, overrides)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    server = HoneypotServer(cfg, console=console)
    try:
        host, port = server.start()
    except OSError as exc:
        server.events.close()
        print(f"Could not listen on {cfg.host}:{cfg.port}: {exc.strerror or exc}", file=sys.stderr)
        print("Is another program using that port? Try --port with a different number.", file=sys.stderr)
        return 1

    _print_header(host, port, cfg)
    if not cfg.is_loopback:
        console.warning("Listening on a non-loopback address. Only do this on an isolated lab network.")
    _install_signal_handlers()
    code = 0
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()
        console.info("Shutdown requested")
    finally:
        try:
            server.stop()
        except KeyboardInterrupt:  # a second Ctrl+C while shutting down
            console.warning("Forced exit before shutdown completed")
            server.events.close()
            code = 130
    if code == 0:
        stats = server.snapshot_stats()
        console.info(
            "Server stopped cleanly. connections=%d usernames=%d alerts=%d rate_limited=%d timeouts=%d",
            stats["connections"], stats["username_attempts"], stats["repeated_activity_alerts"],
            stats["rate_limited"], stats["timeouts"],
        )
        print("Status: STOPPED")
    return code


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "serve":
        return run_serve(args)
    if args.command == "report":
        return run_report(args)
    parser.print_help()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
