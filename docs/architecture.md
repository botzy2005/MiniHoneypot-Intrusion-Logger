# Architecture

This document explains how MiniHoneypot is put together and why each design decision was made.

## Goals that shaped the design

1. **Safe by default.** A beginner who runs `minihoneypot serve` must not accidentally expose a service to the internet or collect secrets.
2. **Readable.** Each module has one job and can be understood on its own.
3. **No dependencies.** The standard library only, so it installs the same way on Windows 11 and Kali Linux.
4. **Testable.** Time sources, ports and log paths can be injected, so tests run against real sockets without waiting minutes or fighting over ports.

## Module overview

| Module | Responsibility | Key types |
|---|---|---|
| `config.py` | Defaults, JSON config loading, type coercion, validation | `HoneypotConfig`, `build_config`, `ConfigError` |
| `server.py` | Listening socket, per-client protocol, capacity, shutdown | `HoneypotServer`, `_ThreadingServer` |
| `sanitize.py` | Turn untrusted bytes into a safe username plus flags | `sanitize_username`, `SanitizedUsername` |
| `detector.py` | Sliding-window counting per IP | `RateLimiter`, `RepeatedActivityDetector` |
| `logger.py` | JSON Lines writer, field allow-list, rotation, terminal formatting | `EventLogger`, `setup_console` |
| `reporter.py` | Offline analysis of the event log and rendering | `analyze`, `render_text/markdown`, `run_report` |
| `cli.py` | `serve` and `report` commands, header, signal handling | `main` |
| `tools/test_client.py` | Independent synthetic traffic generator | `Client`, `SCENARIOS` |

Dependencies only point one way: `cli → server → (detector, sanitize, logger, config)` and `cli → reporter → (logger constants, sanitize)`. The reporter never imports the server, so it can analyse a copied log on another machine.

## Component diagram

```mermaid
flowchart TB
    subgraph Package[minihoneypot package]
        CLI[cli.py] --> SRV[server.py]
        CLI --> REP[reporter.py]
        SRV --> CFG[config.py]
        SRV --> DET[detector.py]
        SRV --> SAN[sanitize.py]
        SRV --> LOG[logger.py]
        REP --> SAN
        REP --> LOG
    end
    TC[tools/test_client.py] -. TCP only .-> SRV
    LOG --> FILE[(events.jsonl)]
    FILE --> REP
```

## Threading model

`socketserver.ThreadingTCPServer` runs an accept loop on one thread and starts a **daemon thread per client**. Three things keep this safe:

- **Capacity semaphore.** `process_request` tries a non-blocking acquire on a `BoundedSemaphore(max_concurrent_connections)` *before* a thread is created. If no slot is free, the connection is closed immediately and a `capacity_rejected` event is logged. The slot is released in `process_request_thread`'s `finally`, so it is returned even if a handler fails.
- **Timeouts everywhere.** Each `recv` gets the *remaining* time of a total deadline (`connection_timeout`), so a slow-drip client cannot keep a slot by sending one byte every few seconds.
- **Shared state behind locks.** The event logger, rate limiter, detector, statistics and session table each have their own lock. Locks are held only for short in-memory operations or a single line write, never during network I/O, and no code path takes two of these locks at once, so they cannot deadlock each other.

## Per-connection protocol

```mermaid
stateDiagram-v2
    [*] --> Opened: accept
    Opened --> Refused: rate limit exceeded
    Opened --> Banner: allowed
    Banner --> Reading
    Reading --> Logged: line received / oversized / client closed with data
    Reading --> TimedOut: deadline passed
    Reading --> Closed: client closed with no data
    Logged --> Denied: send "Access denied."
    Refused --> Closed
    Denied --> Closed
    TimedOut --> Closed
    Closed --> [*]: connection_closed (reason, duration)
```

Every connection produces exactly one `connection_opened` and one `connection_closed` event that share a `session_id`. `connection_closed` is written from a `finally` block, so it appears even after errors.

### Why detection runs before rate limiting

Connections refused by the rate limiter are still repeated activity, and often the most interesting kind. Recording them in the detector first means the warning fires even when the rate limiter is blocking everything.

### Why refused connections still count against the rate limit

If refused attempts did not count, a client hammering the port would be let back in as soon as its oldest allowed connection left the window. Counting every attempt keeps a persistent client blocked until it actually slows down.

## Sliding windows and the memory upper bound

Both `RateLimiter` and `RepeatedActivityDetector` share `_SlidingWindowCounter`: a dictionary of `deque`s holding timestamps per IP. On each event, timestamps older than `now - window` are popped from the left, so the deque length is the count in the window.

**Saturated counts.** Each component only needs a yes/no answer ("is the count above N?"), so each deque has `maxlen = capacity` and keeps the *most recent* `capacity` timestamps:

- rate limiter: `capacity = rate_limit_max_connections + 1`, enough to tell "at the limit" from "over the limit";
- detector: `capacity = repeat_threshold`.

This gives exactly the same decisions as an unbounded counter. Every forgotten timestamp is older than every kept one. If any kept timestamp has expired, all forgotten ones have too, so the count is exact. If none has expired, the true count is at least `capacity`, which is all the decision needs. Refused attempts are still recorded, so a client that keeps hammering stays blocked, and the detector's threshold and cooldown behave as before. A randomised test compares both components against an unbounded reference counter over 20,000 events.

When rate limiting is disabled, `RateLimiter.check()` stores nothing at all.

**Upper bound.** At most `max_tracked_ips` (10,000) IPs × `capacity` timestamps per component, plus at most 10,000 cooldown entries in the detector. With defaults that is 310,000 + 50,000 timestamps (about 20 MiB + 10 MiB measured on 64-bit CPython 3.13). Both per-IP settings are capped at 1,000 by configuration validation. `max_stored_timestamps` exposes the bound in code, and tests drive 100,000 events from one IP to confirm it.

Because counts are saturated, `connections_in_window` in `rate_limited` and `repeated_activity` events is a lower bound when the event also has `"count_is_lower_bound": true`. Exact totals are always available from the event log, which the reporter counts independently.

**LRU eviction.** The IP table is an `OrderedDict` ordered by when each IP was last seen: every event moves its IP to the end with `move_to_end()`. Because the clock is monotonic, the front is always the least recently seen IP, and expired IPs (whose newest timestamp has left the window) form a contiguous run at the front. When a new IP arrives and the table is full:

1. expired IPs are popped from the front until the first active one (`purge()` stops there instead of scanning the whole table);
2. if the table is still full, every tracked IP is active, and the least recently seen one is removed with `popitem(last=False)`.

Each IP is removed at most once after it was inserted, so this is amortised O(1) per event. It removes exactly the IPs the earlier scan-based version removed, so decisions are unchanged. A test replays 20,000 random events per case through both algorithms with small tables, forcing constant eviction, and requires identical results. The detector's alert-cooldown table uses the same scheme, ordered by alert time.

Measured on 64-bit CPython 3.13, with the table full of active IPs, admitting a new IP costs about 1–2 µs at 1,000, 5,000 or 10,000 tracked IPs. The earlier full scan cost about 0.16 ms, 1.0 ms and 1.3 ms respectively. An evicted active IP's count starts again from zero, which is the trade-off of a bounded table. The clock is injectable (`time.monotonic` by default), so tests use a fake clock and run instantly. Using a monotonic clock means changes to the system time cannot skew the windows.

The detector also keeps a per-IP **cooldown**, so a sustained burst produces one warning per cooldown period instead of one per connection (alert fatigue is a real problem in security operations).

## Event schema (JSON Lines)

Each line is one JSON object, ASCII-only (`ensure_ascii=True`), so the file is byte-identical on Windows and Linux.

| Field | Type | Present in | Notes |
|---|---|---|---|
| `schema_version` | int | all | Currently `1` |
| `event_id` | string | all | Random 12-hex-character ID |
| `timestamp` | string | all | UTC, ISO 8601, millisecond precision, `Z` suffix |
| `event_type` | string | all | See below |
| `session_id` | string | connection events | Links all events of one connection |
| `src_ip`, `src_port` | string, int | connection events | IPv4-mapped IPv6 is shown as plain IPv4 |
| `dst_port` | int | most | The honeypot port that was hit |
| `username` | string | `username_attempt` | Sanitized; `""` when empty |
| `input_flags` | list | `username_attempt` | e.g. `empty`, `truncated`, `oversized_input`, `invalid_characters_removed`, `non_utf8_bytes`, `telnet_negotiation_removed`, `extra_data_discarded` |
| `message` | string | some | Human-readable description |
| `details` | object | some | Event-specific numbers (counts, reason, duration) |

Event types: `server_started`, `server_stopped`, `connection_opened`, `username_attempt`, `repeated_activity`, `rate_limited`, `capacity_rejected`, `connection_timeout`, `connection_error`, `connection_closed`.

The logger accepts **only** the fields above (an allow-list), and recursively removes any key named `password`, `passwd`, `pass`, `secret`, `token`, `api_key` or `apikey`. A coding mistake therefore cannot add a password field to the log.

### Password handling

These statements are kept consistent with the README and *docs/security.md*.

- The application **does not prompt for passwords**.
- Client input is **received temporarily in memory**: at most `max_input_bytes` of the first line, discarded when the connection closes and never written to disk in raw form.
- Only the **sanitized first username token** is intended to be logged (`sanitize_username` keeps the first token, printable ASCII only, capped at `max_username_length`).
- **Data after the first separator** (space, tab or `:`) is **discarded**, as is every line after the first.
- A person could still **enter a real password as the username itself**. It cannot be told apart from a username, so it would be logged.
- Logs must therefore still be **treated as potentially sensitive**.

### Rotation

When the file exceeds `max_log_bytes`, it is renamed `events.jsonl.1` (older files shift to `.2`, `.3`, …, up to `log_backup_count`) and a new file is started. If the rename fails, for example because another Windows program has the file open, the logger keeps appending instead of losing events.

## Reporting pipeline

`reporter.py` streams the log line by line (`stream_events`), skipping and counting malformed lines, and feeds `analyze()`, which keeps only counters and sets. Rendering is separate from analysis: `analyze()` returns a plain dictionary, and `render_text`, `render_markdown` and JSON are interchangeable views of it. This makes the analysis easy to unit-test and the output easy to extend.

Suspicious-activity indicators per IP:

| Indicator | Source |
|---|---|
| Live repeated-activity alerts | `repeated_activity` events |
| Total connections ≥ `--threshold` | `connection_opened` count |
| Rate-limited connections | `rate_limited` events |
| ≥ 3 distinct usernames | `username_attempt` events (possible enumeration) |
| Malformed or oversized input | `input_flags` |

The *attention level* is simply the number of distinct indicators (1 = low, 2 = medium, 3+ = high). It ranks what to look at first and is **not** a verdict.

## Cross-platform notes

| Concern | Handling |
|---|---|
| Port reuse | `SO_REUSEADDR` on POSIX for quick restarts; `SO_EXCLUSIVEADDRUSE` on Windows, where `SO_REUSEADDR` would allow port hijacking |
| Stopping | Ctrl+C everywhere; SIGTERM (Linux) and SIGBREAK / Ctrl+Break (Windows) are turned into the same graceful stop |
| Colours | ANSI colours are enabled through the Windows console API when available; `--no-color` or `NO_COLOR=1` turns them off |
| Line endings | The log is written with `newline="\n"` on every OS |
| Paths | `pathlib` everywhere; the reporter expands `*` itself because PowerShell passes it through to programs literally |
| Encoding | Terminal output is pure ASCII, so legacy Windows code pages never raise `UnicodeEncodeError` |
