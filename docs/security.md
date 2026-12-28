# Security notes

MiniHoneypot is a **defensive, educational** tool. This page explains the threat model, the controls that implement each mandatory requirement and how to operate the honeypot responsibly.

## Threat model

| Asset | Threat | Control |
|---|---|---|
| The host running the honeypot | Remote code execution through crafted input | Input is never executed, evaluated or used as a path. It is only measured, sanitized and stored as a string |
| Host CPU, RAM and threads | Connection floods, huge inputs, slow-drip clients, high-volume traffic from one IP | Concurrent-client cap, per-IP rate limit, byte limit, per-line deadline, detector memory with a hard upper bound (see below) |
| Host disk | Log flooding | Size-based log rotation with a fixed number of backups |
| The operator's terminal | ANSI escape or control-character injection | Usernames restricted to printable ASCII; the reporter re-escapes everything it prints |
| Log integrity | Fake log lines injected through newlines | One JSON object per line with `ensure_ascii`; embedded newlines are escaped by the JSON encoder |
| Third parties' secrets | Accidentally storing passwords | No password prompt; only the sanitized first username token is logged; field allow-list and recursive secret-key scrubbing. Residual risk: a password typed *as* the username is logged (see *Password handling*) |
| The local network | Accidental exposure | Loopback-only default; explicit `--allow-public` opt-in with a terminal warning |

## Mandatory requirements and how they are met

| Requirement | Implementation | Verified by |
|---|---|---|
| Default to `127.0.0.1` | `HoneypotConfig.host` default | `test_config.ConfigDefaultsTest.test_defaults_are_safe` |
| Never expose publicly by default | `validate()` refuses non-loopback hosts without `allow_public_bind` | `test_public_bind_refused_without_opt_in`, `test_cli.test_refuses_public_bind_by_default` |
| Never collect or save passwords | No password prompt; first-token rule discards text after the first separator and further lines; `FORBIDDEN_KEYS` scrub. A password typed as the username cannot be detected (see below) | `test_never_asks_for_password`, `test_password_after_username_is_never_logged`, `test_unknown_fields_and_secrets_are_dropped` |
| Never execute client commands | No `eval`/`exec`/`subprocess`/shell in the package | `test_commands_are_never_executed` |
| Sanitize usernames | `sanitize.sanitize_username` | `test_sanitize.py` |
| Limit input length | `max_input_bytes` (read) and `max_username_length` (stored) | `test_oversized_input_is_truncated` |
| Apply connection timeouts | Socket timeouts plus a total-line deadline | `test_idle_client_is_disconnected`, `test_slow_drip_client_cannot_extend_deadline` |
| Basic rate limiting | `detector.RateLimiter` | `test_detector.RateLimiterTest`, `test_rate_limit_refuses_excess_connections` |
| Malformed input cannot crash the server | Lenient decoding; every handler error is caught and logged; server checked as alive afterwards | `test_binary_and_escape_sequences`, test-client `invalid-input` and `oversized` scenarios |
| No credentials or personal data in logs | Allow-listed fields only; synthetic test data | `test_logger.py` |
| Not a real SSH service | Plain-text banner; no SSH protocol, no authentication backend | Code review: `server.py` |

## Password handling

These statements are kept consistent across the README, this file and *docs/architecture.md*.

- **No password prompt.** The honeypot shows `login:` and then always answers `Access denied.` It never asks for a password.
- **Input is received temporarily in memory.** The network stack delivers whatever the client types. MiniHoneypot reads at most `max_input_bytes` (512 by default) of the first line into memory. The raw bytes are discarded when the connection closes and are never written to disk. Python does not securely wipe memory, so they can remain in the process's memory until it is reused.
- **Only the sanitized first username token is intended to be logged.**
- **Data after the first separator is discarded.** Text after the first space, tab or `:` is dropped, and so is every line after the first. `demo-user:secret` and `demo-user secret` are both logged as `demo-user`.
- **Accidental passwords.** A person could enter a real password *as* the username itself, for example by typing it on the `login:` line by mistake. The honeypot cannot tell this apart from a username, so it is logged.
- **Therefore logs must still be treated as potentially sensitive.**

## What is logged

Logged: UTC timestamp, source IP and port, destination port, the sanitized first username token, input-anomaly flags, byte counts, durations and close reasons.

Not logged: raw input bytes, anything after the first separator, any line after the first, and client software details. There is no password field.

## Memory upper bound

The live detectors keep per-IP timestamps in sliding windows. Since this review fix, each IP stores only as many timestamps as its decision needs (a *saturated* count). Decisions are identical to an unbounded counter.

| Component | Per IP | IPs tracked | Upper bound (defaults) | Measured (64-bit CPython 3.13) |
|---|---|---|---|---|
| Rate limiter (enabled) | `rate_limit_max_connections + 1` = 31 | 10,000 | 310,000 timestamps | about 20 MiB |
| Rate limiter (disabled) | 0 | 0 | nothing stored | – |
| Repeated-activity detector | `repeat_threshold` = 5, plus one cooldown entry | 10,000 | 50,000 timestamps + 10,000 entries | about 10 MiB |

Both per-IP settings are capped at 1,000 by configuration validation, so the absolute worst case is 10,000 × 1,001 rate-limiter timestamps (about 318 MiB measured), plus 10,000 × 1,000 detector timestamps. Reaching it would need 10,000 distinct source IPs each completing 1,000 TCP connections within one window. Automated tests send 100,000 events from a single IP and confirm that storage stays at 31 and 5 timestamps.

An IP address can be **personal data** under laws such as the GDPR or India's DPDP Act. Keep logs only as long as you need them, store them securely and never commit real logs to a public repository. `.gitignore` excludes `logs/`, `reports/` and every `*.jsonl` file except the synthetic sample.

## Responsible operation

1. **Start on loopback.** Everything in this project works on `127.0.0.1`.
2. **Use an isolated lab before any network exposure.** For example, a host-only VirtualBox or VMware network between a Kali VM and a Windows VM. Bind to that interface only: `minihoneypot serve --host 192.168.56.10 --allow-public`.
3. **Never run as root or Administrator.** Use a port above 1024. To present port 22 in a lab, forward it with the firewall (for example `iptables ... REDIRECT --to-ports 2222`) rather than elevating the honeypot.
4. **Only monitor networks you own or are authorized to monitor.** Logging other people's traffic can be illegal without permission.
5. **Interpret carefully.** Repeated connections are *suspicious activity requiring investigation*, not proof of an attack. Check for NAT, VPN exit nodes, monitoring systems and known research scanners before drawing conclusions.
6. **Don't hack back.** A honeypot is for observation. Never use collected data to attack a source IP.

## Known residual risks

- A person could still type a real password *as* the username (see *Password handling*). The first-token rule and length cap limit what is kept but cannot prevent this. Treat logs as potentially sensitive.
- Event details `connections_in_window` are saturated counts (a lower bound when `count_is_lower_bound` is `true`). Exact totals come from the event log via the reporter.
- Each detector tracks at most 10,000 IPs. With more distinct IPs active at once, the least recently seen IP is forgotten in O(1) and its count starts again from zero. A source would need over 10,000 distinct real IPs completing TCP connections to exploit this.
- Python's `socketserver` is reliable but not hardened for hostile internet traffic. Internet exposure is out of scope for this project.
- State is in memory; restarting the server resets rate limits.

## Reporting a vulnerability

If you find a security issue in this project, please open a private security advisory on the GitHub repository instead of a public issue.
