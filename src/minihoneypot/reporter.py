"""Activity reports built from the JSON Lines event log.

The reporter is read-only and offline: it never touches the network or
the running server, so it is safe to run on a copy of a log on another
machine. Malformed lines are counted and skipped, never fatal.

Wording matters in security reporting. An IP that connects many times is
described as showing *suspicious activity requiring investigation* -
never as "malicious" - because shared NAT addresses, health checks,
misconfigured scripts and researchers' scanners produce the same pattern.
"""

from __future__ import annotations

import argparse
import glob
import json
import sys
import textwrap
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from . import logger as ev
from .sanitize import (
    FLAG_INVALID_CHARS,
    FLAG_NON_UTF8,
    FLAG_OVERSIZED,
    FLAG_TELNET,
    FLAG_TRUNCATED,
    safe_for_terminal,
)

MALFORMED_INPUT_FLAGS = {FLAG_INVALID_CHARS, FLAG_OVERSIZED, FLAG_NON_UTF8, FLAG_TRUNCATED, FLAG_TELNET}
BUCKET_FORMATS = {"minute": "%Y-%m-%d %H:%M", "hour": "%Y-%m-%d %H:00", "day": "%Y-%m-%d"}
DISCLAIMER = (
    "Indicators below describe suspicious activity that requires investigation. "
    "Repeated connections alone do not prove malicious intent: shared/NAT addresses, "
    "monitoring probes, misconfigured clients and security research can look identical."
)


@dataclass
class LoadResult:
    events: List[Dict[str, Any]] = field(default_factory=list)
    lines_read: int = 0
    malformed_lines: int = 0
    files: List[str] = field(default_factory=list)


def iter_jsonl(path: Path) -> Iterator[Tuple[Optional[Dict[str, Any]], str]]:
    """Yield (event or None, raw_line) for each non-blank line."""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                yield None, line
                continue
            if isinstance(obj, dict) and isinstance(obj.get("event_type"), str):
                yield obj, line
            else:
                yield None, line


def stream_events(paths: Sequence[Path], stats: LoadResult) -> Iterator[Dict[str, Any]]:
    """Yield valid events one at a time (constant memory per line).

    ``stats`` is updated as lines are read, so large logs can be analysed
    without loading every event into a list first.
    """
    for path in paths:
        stats.files.append(str(path))
        for event, _ in iter_jsonl(path):
            stats.lines_read += 1
            if event is None:
                stats.malformed_lines += 1
            else:
                yield event


def expand_paths(patterns: Sequence[str]) -> List[Path]:
    """Expand wildcards ourselves: Windows shells pass ``*`` through literally."""
    paths: List[Path] = []
    for pattern in patterns:
        if any(ch in pattern for ch in "*?["):
            matches = sorted(Path(p) for p in glob.glob(pattern))
            paths.extend(m for m in matches if m.is_file())
        else:
            paths.append(Path(pattern))
    return paths


def load_events(paths: Sequence[Path]) -> LoadResult:
    result = LoadResult()
    for path in paths:
        result.files.append(str(path))
        for event, _ in iter_jsonl(path):
            result.lines_read += 1
            if event is None:
                result.malformed_lines += 1
            else:
                result.events.append(event)
    return result


def parse_timestamp(value: Any) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        ts = datetime.fromisoformat(text)
    except ValueError:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def _iso(ts: Optional[datetime]) -> Optional[str]:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ") if ts else None


def analyze(
    events: Iterable[Dict[str, Any]],
    top: int = 10,
    bucket: str = "hour",
    repeat_threshold: int = 5,
    malformed_lines: int = 0,
) -> Dict[str, Any]:
    """Compute every report section. Returns a JSON-serialisable dict."""
    if bucket not in BUCKET_FORMATS:
        raise ValueError(f"bucket must be one of {sorted(BUCKET_FORMATS)}")

    counts: Counter = Counter()
    conns_by_ip: Counter = Counter()
    usernames: Counter = Counter()
    username_ips: Dict[str, set] = defaultdict(set)
    ip_usernames: Dict[str, set] = defaultdict(set)
    ip_first: Dict[str, datetime] = {}
    ip_last: Dict[str, datetime] = {}
    ip_alerts: Counter = Counter()
    ip_rate_limited: Counter = Counter()
    ip_malformed: Counter = Counter()
    ip_timeouts: Counter = Counter()
    timeline: Counter = Counter()
    input_flags: Counter = Counter()
    empty_usernames = 0
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None

    for e in events:
        etype = e.get("event_type")
        counts[etype] += 1
        ip = e.get("src_ip") if isinstance(e.get("src_ip"), str) else None
        ts = parse_timestamp(e.get("timestamp"))

        if etype == ev.EVENT_CONNECTION_OPENED and ip:
            conns_by_ip[ip] += 1
            if ts:
                first_seen = ts if first_seen is None or ts < first_seen else first_seen
                last_seen = ts if last_seen is None or ts > last_seen else last_seen
                ip_first[ip] = ts if ip not in ip_first or ts < ip_first[ip] else ip_first[ip]
                ip_last[ip] = ts if ip not in ip_last or ts > ip_last[ip] else ip_last[ip]
                timeline[ts.strftime(BUCKET_FORMATS[bucket])] += 1
        elif etype == ev.EVENT_USERNAME_ATTEMPT:
            name = e.get("username")
            flags = e.get("input_flags") if isinstance(e.get("input_flags"), list) else []
            for flag in flags:
                if isinstance(flag, str):
                    input_flags[flag] += 1
            if ip and MALFORMED_INPUT_FLAGS.intersection(flags):
                ip_malformed[ip] += 1
            if isinstance(name, str) and name:
                usernames[name] += 1
                if ip:
                    username_ips[name].add(ip)
                    ip_usernames[ip].add(name)
            else:
                empty_usernames += 1
        elif etype == ev.EVENT_REPEATED_ACTIVITY and ip:
            ip_alerts[ip] += 1
        elif etype == ev.EVENT_RATE_LIMITED and ip:
            ip_rate_limited[ip] += 1
        elif etype == ev.EVENT_CONNECTION_TIMEOUT and ip:
            ip_timeouts[ip] += 1

    repeated_connections = [
        {
            "ip": ip,
            "connections": n,
            "first_seen": _iso(ip_first.get(ip)),
            "last_seen": _iso(ip_last.get(ip)),
            "distinct_usernames": len(ip_usernames.get(ip, ())),
        }
        for ip, n in conns_by_ip.most_common()
        if n >= repeat_threshold
    ]

    repeated_usernames = [
        {"username": name, "attempts": n, "distinct_ips": len(username_ips[name])}
        for name, n in usernames.most_common()
        if n > 1
    ][:top]

    suspicious = []
    for ip in sorted(set(conns_by_ip) | set(ip_alerts) | set(ip_rate_limited) | set(ip_malformed)):
        indicators = []
        if ip_alerts[ip]:
            indicators.append(f"{ip_alerts[ip]} repeated-activity alert(s) raised by the live detector")
        if conns_by_ip[ip] >= repeat_threshold:
            indicators.append(f"{conns_by_ip[ip]} connections in total (report threshold {repeat_threshold})")
        if ip_rate_limited[ip]:
            indicators.append(f"{ip_rate_limited[ip]} connection(s) refused by the rate limiter")
        distinct = len(ip_usernames.get(ip, ()))
        if distinct >= 3:
            indicators.append(f"{distinct} different usernames tried (possible username enumeration)")
        if ip_malformed[ip]:
            indicators.append(f"{ip_malformed[ip]} malformed or oversized input(s)")
        if not indicators:
            continue
        score = len(indicators)
        suspicious.append(
            {
                "ip": ip,
                "attention": "high" if score >= 3 else "medium" if score == 2 else "low",
                "indicators": indicators,
                "connections": conns_by_ip[ip],
                "timeouts": ip_timeouts[ip],
                "first_seen": _iso(ip_first.get(ip)),
                "last_seen": _iso(ip_last.get(ip)),
                "summary": f"Suspicious activity requiring investigation from {ip}: " + "; ".join(indicators) + ".",
            }
        )
    order = {"high": 0, "medium": 1, "low": 2}
    suspicious.sort(key=lambda s: (order[s["attention"]], -s["connections"], s["ip"]))

    return {
        "generated_at": _iso(datetime.now(timezone.utc)),
        "summary": {
            "total_connection_attempts": counts[ev.EVENT_CONNECTION_OPENED],
            "unique_source_ips": len(conns_by_ip),
            "username_attempts": counts[ev.EVENT_USERNAME_ATTEMPT],
            "empty_usernames": empty_usernames,
            "repeated_activity_alerts": counts[ev.EVENT_REPEATED_ACTIVITY],
            "rate_limited_connections": counts[ev.EVENT_RATE_LIMITED],
            "capacity_rejections": counts[ev.EVENT_CAPACITY_REJECTED],
            "timeouts": counts[ev.EVENT_CONNECTION_TIMEOUT],
            "connection_errors": counts[ev.EVENT_CONNECTION_ERROR],
            "server_starts": counts[ev.EVENT_SERVER_STARTED],
            "first_seen": _iso(first_seen),
            "last_seen": _iso(last_seen),
            "malformed_log_lines_skipped": malformed_lines,
        },
        "top_source_ips": [{"ip": ip, "connections": n} for ip, n in conns_by_ip.most_common(top)],
        "top_usernames": [{"username": u, "attempts": n} for u, n in usernames.most_common(top)],
        "repeated_usernames": repeated_usernames,
        "repeated_connections": repeated_connections,
        "input_flags": dict(input_flags.most_common()),
        "activity_by_time": {"bucket": bucket, "counts": dict(sorted(timeline.items()))},
        "suspicious_activity": suspicious,
        "disclaimer": DISCLAIMER,
        "parameters": {"top": top, "bucket": bucket, "repeat_threshold": repeat_threshold},
    }


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def _t(value: Any) -> str:
    """Terminal-safe string (log files are untrusted input too)."""
    return safe_for_terminal("-" if value is None else value, 80)


def _table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> List[str]:
    cells = [[_t(c) for c in row] for row in rows]
    widths = [len(h) for h in headers]
    for row in cells:
        for i, c in enumerate(row):
            widths[i] = max(widths[i], len(c))
    fmt = "  ".join("{:<%d}" % w for w in widths)
    out = ["  " + fmt.format(*headers), "  " + fmt.format(*("-" * w for w in widths))]
    out += ["  " + fmt.format(*row) for row in cells]
    return [line.rstrip() for line in out]


def render_text(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines: List[str] = []
    rule = "=" * 64
    lines += [rule, "MINIHONEYPOT - ACTIVITY REPORT", rule, f"Generated: {report['generated_at']}", ""]

    lines.append("SUMMARY")
    for label, key in (
        ("Total connection attempts", "total_connection_attempts"),
        ("Unique source IPs", "unique_source_ips"),
        ("Username attempts", "username_attempts"),
        ("Empty usernames", "empty_usernames"),
        ("Repeated-activity alerts", "repeated_activity_alerts"),
        ("Rate-limited connections", "rate_limited_connections"),
        ("Capacity rejections", "capacity_rejections"),
        ("Timeouts", "timeouts"),
        ("Connection errors", "connection_errors"),
        ("First seen (UTC)", "first_seen"),
        ("Last seen (UTC)", "last_seen"),
        ("Malformed log lines skipped", "malformed_log_lines_skipped"),
    ):
        lines.append(f"  {label:<30} {_t(s[key])}")
    lines.append("")

    def section(title: str, headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> None:
        lines.append(title)
        lines.extend(_table(headers, rows) if rows else ["  (none)"])
        lines.append("")

    section("MOST FREQUENT SOURCE IPs", ["IP address", "Connections"],
            [(r["ip"], r["connections"]) for r in report["top_source_ips"]])
    section("MOST FREQUENTLY ATTEMPTED USERNAMES", ["Username", "Attempts"],
            [(r["username"], r["attempts"]) for r in report["top_usernames"]])
    section("REPEATED USERNAMES", ["Username", "Attempts", "Distinct IPs"],
            [(r["username"], r["attempts"], r["distinct_ips"]) for r in report["repeated_usernames"]])
    section(f"REPEATED CONNECTION ATTEMPTS (>= {report['parameters']['repeat_threshold']} per IP)",
            ["IP address", "Connections", "Usernames", "First seen", "Last seen"],
            [(r["ip"], r["connections"], r["distinct_usernames"], r["first_seen"], r["last_seen"])
             for r in report["repeated_connections"]])

    timeline = report["activity_by_time"]["counts"]
    lines.append(f"ACTIVITY BY TIME (per {report['activity_by_time']['bucket']}, UTC)")
    if timeline:
        peak = max(timeline.values())
        for label, n in timeline.items():
            bar = "#" * max(1, round(30 * n / peak))
            lines.append(f"  {label:<17} {n:>6}  {bar}")
    else:
        lines.append("  (none)")
    lines.append("")

    if report["input_flags"]:
        section("INPUT ANOMALIES", ["Flag", "Count"], list(report["input_flags"].items()))

    lines.append("SUSPICIOUS ACTIVITY SUMMARY")
    lines.extend(textwrap.wrap(DISCLAIMER, width=76, initial_indent="  ", subsequent_indent="  "))
    if report["suspicious_activity"]:
        for item in report["suspicious_activity"]:
            lines.append("")
            lines.append(f"  [{item['attention'].upper()}] {_t(item['ip'])}  "
                         f"({item['connections']} connections, {_t(item['first_seen'])} -> {_t(item['last_seen'])})")
            for ind in item["indicators"]:
                lines.append(f"     - {_t(ind)}")
    else:
        lines.append("  No suspicious activity indicators found.")
    lines.append("")
    return "\n".join(lines)


def _md(value: Any) -> str:
    text = safe_for_terminal("-" if value is None else value, 120)
    for ch in "\\`*_[]|#":
        text = text.replace(ch, "\\" + ch)
    return text.replace("<", "&lt;").replace(">", "&gt;")


def render_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    out = ["# MiniHoneypot Activity Report", "", f"_Generated: {report['generated_at']}_", "", "## Summary", "",
           "| Metric | Value |", "|---|---|"]
    for key, value in s.items():
        out.append(f"| {key.replace('_', ' ').capitalize()} | {_md(value)} |")
    out.append("")

    def table(title: str, headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> None:
        out.extend([f"## {title}", ""])
        if not rows:
            out.extend(["_None._", ""])
            return
        out.append("| " + " | ".join(headers) + " |")
        out.append("|" + "---|" * len(headers))
        out.extend("| " + " | ".join(_md(c) for c in row) + " |" for row in rows)
        out.append("")

    table("Most frequent source IPs", ["IP address", "Connections"],
          [(r["ip"], r["connections"]) for r in report["top_source_ips"]])
    table("Most frequently attempted usernames", ["Username", "Attempts"],
          [(r["username"], r["attempts"]) for r in report["top_usernames"]])
    table("Repeated usernames", ["Username", "Attempts", "Distinct IPs"],
          [(r["username"], r["attempts"], r["distinct_ips"]) for r in report["repeated_usernames"]])
    table("Repeated connection attempts", ["IP address", "Connections", "Usernames", "First seen", "Last seen"],
          [(r["ip"], r["connections"], r["distinct_usernames"], r["first_seen"], r["last_seen"])
           for r in report["repeated_connections"]])
    table(f"Activity by time (per {report['activity_by_time']['bucket']}, UTC)", ["Time bucket", "Connections"],
          list(report["activity_by_time"]["counts"].items()))
    if report["input_flags"]:
        table("Input anomalies", ["Flag", "Count"], list(report["input_flags"].items()))

    out.extend(["## Suspicious activity summary", "", f"> {DISCLAIMER}", ""])
    if report["suspicious_activity"]:
        for item in report["suspicious_activity"]:
            out.append(f"### {_md(item['ip'])} - attention: {item['attention']}")
            out.append("")
            out.extend(f"- {_md(ind)}" for ind in item["indicators"])
            out.append("")
    else:
        out.extend(["No suspicious activity indicators found.", ""])
    return "\n".join(out)


def render(report: Dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, indent=2, ensure_ascii=True) + "\n"
    if fmt == "markdown":
        return render_markdown(report)
    return render_text(report)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def add_report_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--log-file", nargs="+", default=["logs/events.jsonl"],
                        help="one or more JSON Lines files; wildcards such as 'logs/events.jsonl*' "
                             "include rotated logs (default logs/events.jsonl)")
    parser.add_argument("--format", choices=["text", "markdown", "json"],
                        help="output format (default: from --output extension, else text)")
    parser.add_argument("--output", help="also write the report to this file, e.g. reports/report.md")
    parser.add_argument("--top", type=int, default=10, help="rows in top-N tables (default 10)")
    parser.add_argument("--bucket", choices=sorted(BUCKET_FORMATS), default="hour",
                        help="time grouping for the activity timeline (default hour)")
    parser.add_argument("--threshold", type=int, default=5,
                        help="connections per IP counted as repeated (default 5)")
    parser.add_argument("--quiet", action="store_true", help="do not print the report to the terminal")


def run_report(args: argparse.Namespace) -> int:
    if args.top < 1 or args.threshold < 1:
        print("--top and --threshold must be at least 1", file=sys.stderr)
        return 2
    paths = expand_paths(args.log_file)
    missing = [str(p) for p in paths if not p.is_file()]
    if not paths or missing:
        missing = missing or list(args.log_file)
        print(f"Event log not found: {', '.join(missing)}", file=sys.stderr)
        print("Start the server and generate some traffic first, or pass --log-file.", file=sys.stderr)
        return 1

    fmt = args.format
    if fmt is None:
        suffix = Path(args.output).suffix.lower() if args.output else ""
        fmt = {".md": "markdown", ".json": "json"}.get(suffix, "text")

    stats = LoadResult()
    report = analyze(stream_events(paths, stats), top=args.top, bucket=args.bucket,
                     repeat_threshold=args.threshold)
    report["summary"]["malformed_log_lines_skipped"] = stats.malformed_lines
    report["sources"] = stats.files
    rendered = render(report, fmt)

    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(rendered)
    if not args.quiet:
        # Text is always readable in a terminal; other formats print as-is.
        print(rendered)
    if args.output:
        print(f"Report written to {args.output}", file=sys.stderr)
    return 0
