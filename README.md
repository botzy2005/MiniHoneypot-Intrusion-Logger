# MiniHoneypot: Intrusion Logger

**A decoy login service that records who connects, flags repeated activity and turns the evidence into an investigation report.**

MiniHoneypot is an educational, low-interaction TCP honeypot written in pure Python. It shows a fake login prompt, logs the username each client tries, rate-limits persistent sources and never executes anything it receives. It listens on `127.0.0.1` by default, so the whole detection workflow can be studied safely on one machine.

[Results](#testing-and-results) · [Architecture](#architecture) · [Installation](#installation) · [Usage](#usage) · [Security](#security-considerations) · [Limitations](#known-limitations) · [Wazuh integration](#works-with-the-wazuh-lab)

## At a glance

| Measure | Result |
| :-- | :-- |
| **Automated tests** | 123 passed, 2 skipped (POSIX-only) on Windows 11 with Python 3.13 |
| **Live demo** | 8 of 8 client scenarios passed over real TCP on loopback |
| **Detection in the captured demo** | 37 connections, 1 repeated-activity alert, 7 connections refused by the rate limiter |
| **Code checks** | `ruff` clean, `bandit` reported no issues |
| **Runtime dependencies** | None beyond the Python standard library |
| **Deployment status** | Verified on loopback only. **Not deployed** to the internet, which is out of scope |

![Repeated-activity warning raised while a burst of connections arrives](docs/screenshots/repeated-activity-warning.png)

*Real server console during a test-client burst. The fifth connection within 60 seconds raises the warning. All traffic is synthetic and local.*

> **Educational project.** MiniHoneypot is a controlled learning tool, not a production SSH server. It **never prompts for a password** and logs only the sanitized first token of the username line. Logs should still be treated as potentially sensitive (see [Password handling](#password-handling)).

<details>
<summary><b>Full contents</b></summary>

- [At a glance](#at-a-glance)
- [Project overview](#project-overview)
- [Problem statement](#problem-statement)
- [Key features](#key-features)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [Testing and results](#testing-and-results)
- [Installation](#installation)
- [Usage](#usage): [server](#starting-the-server), [test client](#running-the-test-client), [reports](#generating-reports), [configuration](#configuration)
- [Sample output](#sample-output)
- [Works with the Wazuh lab](#works-with-the-wazuh-lab)
- [Cybersecurity concepts explained](#cybersecurity-concepts-explained)
- [Security considerations](#security-considerations)
- [Known limitations](#known-limitations)
- [Future improvements](#future-improvements)
- [Documentation](#documentation)
- [Project structure](#project-structure)
- [License](#license)

</details>

## Project overview

A **honeypot** is a decoy service. No real user should ever connect to it, so every connection is a signal worth looking at. MiniHoneypot:

1. listens on a TCP port and shows a fake login banner;
2. records the source IP, source port, destination port and a UTC timestamp for each connection;
3. accepts one username, sanitizes it and logs it, then replies `Access denied.` and disconnects;
4. watches for the same IP connecting again and again, and rate-limits it;
5. writes every event as one JSON object per line (JSON Lines);
6. produces activity reports for investigation.

## Problem statement

Internet-facing services are probed constantly by scanners and automated login attempts. Defenders need to answer simple questions quickly. Who is connecting? How often? Which account names are they guessing? Is one source being unusually persistent?

Production intrusion-detection systems answer these at scale, but they are hard to learn from. MiniHoneypot shows the same ideas in about 2,000 lines of readable, commented and tested Python: network monitoring, event logging, rate limiting, repeated-activity detection and basic investigation reporting.

## Key features

| Area | What it does |
| :-- | :-- |
| **TCP listener** | Multi-threaded `socketserver` listener, configurable host and port, IPv4 and IPv6 |
| **Safe defaults** | Binds to `127.0.0.1`. A non-loopback address is refused unless you add `--allow-public` |
| **Simulated login** | Configurable banner. Reads **one** username line and then always denies access |
| **No password prompt** | Never asks for a password. Only the sanitized first token of the username line is logged; text after the first space, tab or `:` is discarded, so `root:secret` is logged as `root` |
| **Input safety** | Byte limit, total-line deadline (stops slow "drip-feed" clients), Telnet/ANSI/control-character stripping, length cap |
| **Event logging** | Thread-safe JSON Lines with UTC timestamps, session IDs, an allow-list of fields and size-based rotation |
| **Detection** | Sliding-window detector raises one WARNING per IP per cooldown when connections reach a threshold |
| **Rate limiting** | Per-IP sliding window. Excess connections are refused before the banner is shown |
| **Capacity limit** | Caps simultaneous clients so a connection flood cannot create unlimited threads |
| **Graceful shutdown** | Ctrl+C or SIGTERM stops accepting, closes live sessions, flushes logs and writes a summary event |
| **Reporting** | Totals, unique IPs, top IPs and usernames, repeated usernames and connections, activity over time, input anomalies, suspicious-activity summaries. Output as text, Markdown or JSON |
| **Test client** | Separate standalone script with 9 synthetic scenarios |
| **Tests** | 125 automated tests (123 run on Windows, 2 are POSIX-signal only): unit, integration (real sockets) and end-to-end CLI |

## Architecture

![Architecture: client, listener, handler, detector, rate limiter, sanitiser, logger, reporter](docs/images/architecture.svg)

Connection lifecycle:

```mermaid
sequenceDiagram
    participant C as Client
    participant H as Handler
    participant E as Event log
    C->>H: TCP connect
    H->>E: connection_opened (UTC time, src IP:port, dst port)
    H->>H: detector.record(ip)  → repeated_activity WARNING?
    H->>H: rate_limiter.check(ip)
    alt over the rate limit
        H->>C: "Too many connection attempts"
        H->>E: rate_limited
    else allowed
        H->>C: fake login banner
        C->>H: one line (≤ max_input_bytes, before the deadline)
        H->>E: username_attempt (sanitized, with flags)
        H->>C: "Access denied."
    end
    H->>E: connection_closed (reason, duration)
```

More detail is in [docs/architecture.md](docs/architecture.md).

## Technology stack

| Area | Used |
| :-- | :-- |
| **Language** | Python 3.9+, standard library only (`socket`, `socketserver`, `threading`, `json`, `argparse`, `logging`, `dataclasses`) |
| **Networking** | TCP sockets, IPv4 and IPv6 |
| **Data** | JSON for configuration, JSON Lines for events |
| **Testing** | `unittest`, with `pytest` optional |
| **Code checks** | `ruff` for linting, `bandit` for static security scanning |
| **Version control** | Git and GitHub |
| **Runtime dependencies** | None from third parties |

## Testing and results

| Check | Environment | Result |
| :-- | :-- | :-- |
| Test suite (`pytest`) | Windows 11, Python 3.13 | 125 collected: 123 passed, 2 skipped |
| Live demo (`tools/demo.py`) | Same, real TCP on loopback | 8 of 8 scenarios passed, server exit code 0 |
| Lint (`ruff`) | Same | Clean |
| Static security scan (`bandit`) | Same | No issues |

An earlier build of 124 tests also ran on Linux with Python 3.9, 3.11, 3.12 and 3.13. The current version has not been re-run there.

![Test client sending malformed input and a burst of connections](docs/screenshots/test-client.png)

*The test client sends control characters, ANSI codes, invalid UTF-8 and shell syntax, then a 15-connection burst. The server handles each one safely.*

**Bugs that testing found, now fixed**

- **Slow shutdown on Windows.** `socket.shutdown()` does not wake a blocked `recv` there, so stopping could hang until the idle timeout. A short re-check poll fixes it, and a regression test covers it.
- **Resets logged as server errors.** Clients that reset the connection are now recorded as closed by the client, with a `connection_reset` flag.

### Running the automated tests

```bash
python -m unittest discover -s tests -v      # Windows: py -m unittest discover -s tests -v
```

Optional: `pip install -r requirements-dev.txt`, then `python -m pytest -q`. Full results: [docs/TESTING.md](docs/TESTING.md).

No installation is needed. The tests add `src/` to the import path themselves. The suite starts real servers on free loopback ports and covers configuration, sanitization, detection, rate limiting, logging, reporting, every test-client scenario, concurrency, capacity limits, timeouts, graceful shutdown and the CLI. The two POSIX-signal CLI tests are skipped on Windows; a Windows-only Ctrl+Break test covers the same shutdown path there.

## Installation

Requirements: **Python 3.9 or newer** and Git. The current version is tested on **Windows 11 with Python 3.13**. An earlier build was tested on Linux with Python 3.9, 3.11, 3.12 and 3.13; the later Windows shutdown changes have not been re-run there. See [docs/TESTING.md](docs/TESTING.md).

**Kali Linux / Linux**

```bash
git clone https://github.com/botzy2005/MiniHoneypot-Intrusion-Logger.git
cd MiniHoneypot-Intrusion-Logger
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
minihoneypot --version
```

**Windows 11 (PowerShell)**

```powershell
git clone https://github.com/botzy2005/MiniHoneypot-Intrusion-Logger.git
cd MiniHoneypot-Intrusion-Logger
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .
minihoneypot --version
```

> If PowerShell blocks the activation script, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.

**No install at all.** The package has no dependencies, so you can also run it straight from the source tree:

```bash
# Linux
PYTHONPATH=src python3 -m minihoneypot --help
```
```powershell
# Windows PowerShell
$env:PYTHONPATH = "src"; py -m minihoneypot --help
```

See [docs/setup-guide.md](docs/setup-guide.md) for a step-by-step walkthrough and troubleshooting.

## Usage

To see everything at once, run the full demonstration. It starts the server, runs eight client scenarios, stops cleanly and writes a report:

```bash
python tools/demo.py --out reports/demo      # after installing
```

On Windows, `.\scripts\demo.ps1` does the same and creates the virtual environment first if it is missing.

### Starting the server

```bash
minihoneypot serve                       # 127.0.0.1:2222 with defaults
minihoneypot serve --port 2323 -v        # different port, show debug lines
minihoneypot serve --repeat-threshold 3 --rate-limit 10
```

Try it by hand from a second terminal:

```bash
nc 127.0.0.1 2222          # Kali / Linux
telnet 127.0.0.1 2222      # Windows (enable "Telnet Client" in Windows Features)
```

Press **Ctrl+C** to stop. The server closes open sessions, flushes the log and prints a summary.

### Running the test client

`tools/test_client.py` is a standalone script that uses only the standard library. It sends **synthetic** usernames to a honeypot you are running.

```bash
python tools/test_client.py --list                 # show scenarios
python tools/test_client.py --scenario all         # every non-interactive scenario
python tools/test_client.py -s oversized -s empty  # pick scenarios
python tools/test_client.py --scenario shutdown    # then press Ctrl+C in the server window
```

| Scenario | Checks |
| :-- | :-- |
| `normal` | Banner shown, username accepted, access denied |
| `multiple` | Several connections with different usernames |
| `repeated-usernames` | The same username tried repeatedly |
| `same-source` | A burst from one IP triggers the repeated-activity warning and then the rate limiter |
| `invalid-input` | Control characters, ANSI escape codes, invalid UTF-8, Telnet bytes, shell syntax, `user:secret` |
| `empty` | Empty and whitespace-only usernames |
| `oversized` | A 5,000-byte line against a 512-byte limit, followed by a check that the server is still alive |
| `timeout` | Connects and sends nothing, then confirms the server disconnects it |
| `shutdown` | Interactive: holds a connection open while you stop the server, then confirms a clean close |

Each scenario reports **PASS**, **FAIL** or **SKIP**. SKIP means the rate limiter refused the connection before the behaviour under test could run. That is expected if you run the suite repeatedly within one minute.

### Generating reports

```bash
minihoneypot report                                         # text report of logs/events.jsonl
minihoneypot report --output reports/report.md              # also save Markdown
minihoneypot report --format json --output reports/report.json --quiet
minihoneypot report --log-file "logs/events.jsonl*"         # include rotated logs
minihoneypot report --bucket minute --top 5 --threshold 10  # finer timeline, shorter tables
```

The report contains a summary, the most frequent source IPs and usernames, repeated usernames, repeated connection attempts, activity grouped by minute/hour/day, input anomalies and suspicious-activity summaries. The `reports/` folder is git-ignored.

Try it on the bundled sample log:

```bash
minihoneypot report --log-file examples/sample_events.jsonl
```

### Configuration

Settings are applied in three layers, later ones winning:
**built-in defaults → JSON config file (`--config`) → command-line flags.**
Every value is validated at startup, and errors are reported clearly instead of crashing.

| Setting (JSON key) | CLI flag | Default | Meaning |
| :-- | :-- | :-- | :-- |
| `host` | `--host` | `127.0.0.1` | IP address to bind |
| `port` | `--port` | `2222` | TCP port (`0` = let the OS choose) |
| `allow_public_bind` | `--allow-public` | `false` | Required to bind to a non-loopback address |
| `connection_timeout` | `--timeout` | `10` | Seconds allowed to send a username |
| `max_input_bytes` | `--max-input-bytes` | `512` | Bytes read per client |
| `max_username_length` | `--max-username-length` | `64` | Stored username length |
| `max_concurrent_connections` | `--max-connections` | `50` | Simultaneous clients |
| `rate_limit_enabled` | `--no-rate-limit` | `true` | Turn rate limiting off |
| `rate_limit_max_connections` | `--rate-limit` | `30` | Connections per IP per window |
| `rate_limit_window_seconds` | `--rate-window` | `60` | Rate-limit window |
| `repeat_threshold` | `--repeat-threshold` | `5` | Connections per IP that trigger a warning |
| `repeat_window_seconds` | `--repeat-window` | `60` | Detection window |
| `repeat_alert_cooldown_seconds` | – | `60` | Minimum gap between warnings for one IP |
| `log_file` | `--log-file` | `logs/events.jsonl` | Event log path (relative to the current folder) |
| `max_log_bytes` / `log_backup_count` | – | `10 MiB` / `3` | Log rotation |
| `banner` / `denied_message` | – | see `config.py` | Text shown to clients |

Example: `minihoneypot serve --config examples/config.example.json --port 2323`

## Sample output

![Rate limiter refusing connections, then a clean shutdown](docs/screenshots/rate-limit-and-clean-stop.png)

*Rate limiting and graceful shutdown on Windows 11: 64 connections, 2 alerts, 11 refused, exit code 0.*

![Report section listing input anomalies and a suspicious-activity summary](docs/screenshots/report.png)

*Report generated from the same 64-connection run.*

A complete Windows run (server console, client transcript and generated report) is in [`examples/demo-run/`](examples/demo-run/). Reproduce it with `python tools/demo.py --out reports/demo`.

The excerpts below were captured from a real local run on Linux: the server started with default settings and `python tools/test_client.py --scenario all`. All data is synthetic and every connection comes from `127.0.0.1`. The resulting event log is included as [`examples/sample_events.jsonl`](examples/sample_events.jsonl).

<details>
<summary><b>Server, client, event and report excerpts</b></summary>

**Server terminal (excerpt)**

```text
MINIHONEYPOT - INTRUSION LOGGER
--------------------------------------------
Status:       RUNNING
Host:         127.0.0.1
Port:         2222
Event log:    examples/sample_events.jsonl
Rate limit:   30 conn / 60s per IP
Repeat alert: 5 conn / 60s per IP
Timeout:      10s   Max input: 512 bytes
Passwords:    not requested; only the first username token is logged
--------------------------------------------
Press Ctrl+C to stop.

09:09:27Z [INFO] Incoming connection received from 127.0.0.1:52890 (session 29601f1027fb)
09:09:27Z [INFO] Username attempt recorded from 127.0.0.1: 'testuser01'
09:09:27Z [INFO] Incoming connection received from 127.0.0.1:52898 (session 8b7ae5bad4c4)
09:09:37Z [INFO] Connection from 127.0.0.1 timed out waiting for a username
...
09:09:37Z [WARNING] Repeated connection activity detected from 127.0.0.1 (at least 5 connections in 60s)
...
09:09:37Z [WARNING] Malformed or oversized input from 127.0.0.1 handled safely ['oversized_input', 'truncated']
...
09:09:37Z [WARNING] Rate limit exceeded by 127.0.0.1 - connection refused

09:09:37Z [INFO] Shutdown requested
09:09:37Z [INFO] Server stopped cleanly. connections=37 usernames=29 alerts=1 rate_limited=7 timeouts=1
Status: STOPPED
```

**Test client (final lines)**

```text
[RUN ] same-source: a rapid burst of connections from one IP
       15 rapid connections from this machine
       answered normally: 8, refused by rate limiter: 7
       the server console should show a repeated-activity WARNING
[PASS] same-source

Summary: 8 passed, 0 skipped, 0 failed (8 scenarios)
```

**One event (JSON Lines)**

```json
{"schema_version":1,"event_id":"6547b039efbf","timestamp":"2026-12-17T09:09:27.318Z","event_type":"username_attempt","session_id":"29601f1027fb","src_ip":"127.0.0.1","src_port":52890,"dst_port":2222,"username":"testuser01","input_flags":[],"details":{"raw_input_bytes":10}}
```

**Report (excerpt of `minihoneypot report --log-file examples/sample_events.jsonl --top 5`)**

```text
SUMMARY
  Total connection attempts      37
  Unique source IPs              1
  Username attempts              29
  Empty usernames                2
  Repeated-activity alerts       1
  Rate-limited connections       7
  Timeouts                       1

MOST FREQUENTLY ATTEMPTED USERNAMES
  Username        Attempts
  --------------  --------
  lab-admin       5
  testuser01      2
  liveness-check  2
  demo_guest      1
  svc-backup      1

SUSPICIOUS ACTIVITY SUMMARY
  Indicators below describe suspicious activity that requires investigation.
  Repeated connections alone do not prove malicious intent: shared/NAT
  addresses, monitoring probes, misconfigured clients and security research
  can look identical.

  [HIGH] 127.0.0.1  (37 connections, 2026-12-17T09:09:27Z -> 2026-12-17T09:09:37Z)
     - 1 repeated-activity alert(s) raised by the live detector
     - 37 connections in total (report threshold 5)
     - 7 connection(s) refused by the rate limiter
     - 21 different usernames tried (possible username enumeration)
     - 5 malformed or oversized input(s)
```

</details>

## Works with the Wazuh lab

The [Wazuh SIEM Detection Lab](https://github.com/botzy2005/Wazuh-SIEM-Detection-Lab) is the next step for these logs. Its adapter converts MiniHoneypot events into a format that custom Wazuh rules can match.

```mermaid
flowchart LR
    A["MiniHoneypot<br/>events.jsonl"] --> B["Adapter<br/>drops password-like fields"] --> C["Custom Wazuh rules<br/>offline engine"] --> D["Alert with level<br/>and MITRE technique"]
```

| Honeypot activity | Wazuh rule | Level | Tested offline with |
| :-- | :-- | :-- | :-- |
| Any connection | 100100 | 3 | Real MiniHoneypot events |
| Username attempt | 100101 | 6 | Real MiniHoneypot events |
| Privileged or default username | 100102 | 10 | Synthetic events |
| 8 or more attempts in 2 minutes | 100103 | 12 | Real MiniHoneypot events |
| Later SSH login from the same address | 100104 | 14 | Synthetic events |

These are **offline simulation** results. The integration has not been confirmed on a running Wazuh manager.

## Cybersecurity concepts explained

- **Honeypot.** A decoy with no legitimate users, so its logs are almost pure signal. *Low-interaction* means it only imitates the surface of a service (a banner and a prompt), which keeps the risk to the host small.
- **Source IP and port vs destination port.** The source IP identifies the connecting machine, or the NAT or VPN in front of it. The source port is a temporary port chosen by the client. The destination port is the service that was targeted. Together with a UTC timestamp they make each event traceable.
- **Why UTC?** Logs from different machines and time zones only line up if they use one clock. UTC is the standard for incident timelines.
- **Username enumeration.** Attackers guess common account names (`admin`, `root`, `oracle`). Seeing which names are tried reveals what kind of system they think you are.
- **Sliding-window detection.** "How many times did this IP connect in the last 60 seconds?" The window slides with time, so old activity ages out automatically.
- **Rate limiting.** Detection *observes*; rate limiting *enforces*. Capping connections per IP limits brute-force speed and resource use.
- **Input validation and sanitization.** Everything from the network is hostile. Size limits stop memory abuse, deadlines stop slow-drip clients, and stripping control and escape characters stops **log injection** (fake log lines) and **terminal injection** (escape codes that change your terminal).
- **Suspicious vs malicious.** Repeated connections are an *indicator*, not proof. Shared NAT addresses, monitoring probes and misconfigured scripts look the same. Reports therefore say *suspicious activity requiring investigation*.
- **Structured logging (JSON Lines).** One self-describing JSON object per line is easy for both people and tools (`jq`, Python, a SIEM) to search. A crash can damage at most the last line.

## Security considerations

- Binds to **loopback only** by default. Any other address requires `--allow-public`, and the terminal then shows a warning.
- **Password handling.** See the next section. In short: no password prompt, only the first username token is logged, and logs are still potentially sensitive.
- Client input is **never executed or interpreted**: there is no shell, `eval` or file access driven by input. A test confirms that command-injection payloads have no effect.
- Usernames are limited to printable ASCII and capped in length. Reports escape values again before display (Markdown and terminal).
- Per-recv timeouts plus a total-line deadline, a byte limit, a concurrent-client cap, a per-IP rate limit, bounded detector memory and log rotation all protect the host's resources. Detector memory has a hard upper bound: with default settings at most 310,000 rate-limiter timestamps and 50,000 detector timestamps (about 20 MiB and 10 MiB measured on 64-bit CPython 3.13). See [docs/architecture.md](docs/architecture.md#sliding-windows-and-the-memory-upper-bound).
- On Windows the listener uses `SO_EXCLUSIVEADDRUSE` so another program cannot hijack the port.
- Runtime logs, reports, local configs and virtual environments are excluded by `.gitignore`.

### Password handling

- MiniHoneypot **does not prompt for passwords**. It shows a `login:` prompt and then always replies `Access denied.`
- Whatever a client sends is **received into memory temporarily**: at most `max_input_bytes` (512 by default) of the first line. It is discarded when the connection closes and is never written to disk in raw form.
- Only the **sanitized first token** of that line is intended to be logged, as the username.
- Anything after the first separator (space, tab or `:`) is **discarded**, and so is every line after the first. `demo-user:secret` is logged as `demo-user`.
- A person could still **type a real password as the username itself**, for example by mistake on the `login:` line. That text would be logged like any other username.
- Logs must therefore be **treated as potentially sensitive**: restrict access to them, keep them only as long as needed and never commit real logs.

Read [docs/security.md](docs/security.md) before exposing the honeypot to any network. Only deploy it on networks you own or are authorized to monitor, and check local laws on logging network traffic.

## Known limitations

- It is a **simulation**, not a protocol implementation. Real SSH clients expect an SSH handshake and will report a protocol error. Use `nc` or `telnet` to see the banner.
- Rate limiting and detection state live **in memory** and reset when the server restarts.
- To keep memory bounded, the live detectors store *saturated* counts: `connections_in_window` in `rate_limited` and `repeated_activity` events is a lower bound once `count_is_lower_bound` is `true`. Decisions are unaffected, and the reporter computes exact totals from the log.
- Each detector tracks at most 10,000 IPs. If more are active at once, the least recently seen IP is forgotten and its count starts again from zero. Choosing which IP to forget is O(1), measured at about 1–2 µs per new IP at any table size.
- IP addresses can be spoofed only in limited ways over TCP, but NAT, VPNs and proxies mean an IP is not a person.
- One thread per client suits a learning lab, but it is not designed for internet-scale traffic.
- Reports are generated offline from the log. There is no live dashboard or alert delivery.
- Telnet option negotiation is stripped, not answered, so some Telnet clients may show extra characters.

## Future improvements

- Emulate the opening of real protocols (an SSH version string, an HTTP basic-auth page)
- Optional GeoIP and ASN enrichment in reports (offline database)
- Native SIEM output. An adapter already exists in [Wazuh-SIEM-Detection-Lab](https://github.com/botzy2005/Wazuh-SIEM-Detection-Lab), tested offline only
- Persistent detector state and allow-lists for known scanners
- An `asyncio` server for higher concurrency
- Docker image and a GitHub Actions CI matrix (Windows, Ubuntu, several Python versions)

## Documentation

| Document | Covers |
| :-- | :-- |
| [Architecture](docs/architecture.md) | Modules, threading, event schema, memory bounds |
| [Setup guide](docs/setup-guide.md) | Step-by-step installation and troubleshooting |
| [Security notes](docs/security.md) | Threat model, password handling, residual risks |
| [Testing](docs/TESTING.md) | Test results, captured demo and bugs found |

## Project structure

```text
MiniHoneypot-Intrusion-Logger/
├── src/minihoneypot/
│   ├── __init__.py      # version
│   ├── __main__.py      # python -m minihoneypot
│   ├── cli.py           # serve / report commands, terminal header, signals
│   ├── config.py        # defaults, JSON config file, validation
│   ├── server.py        # TCP listener and per-client handling
│   ├── sanitize.py      # input cleaning (Telnet, ANSI, control chars, length)
│   ├── logger.py        # JSON Lines event logger and terminal formatter
│   ├── detector.py      # sliding-window detector and rate limiter
│   └── reporter.py      # analysis + text / Markdown / JSON reports
├── tools/               # test_client.py (synthetic traffic), demo.py (one-command demo)
├── scripts/             # Windows setup, run, demo and test scripts
├── tests/               # 125 automated tests
├── docs/                # architecture, setup, security, testing, screenshots
├── examples/            # config, sample event log, captured demo run
├── logs/  reports/      # runtime output (git-ignored)
├── pyproject.toml  requirements.txt  LICENSE  .gitignore
```

## License

[MIT](LICENSE). Use it to learn, adapt it and build on it.
