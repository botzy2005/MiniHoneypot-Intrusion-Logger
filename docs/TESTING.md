# Testing

## Results

| Check | Environment | Result |
|---|---|---|
| Test suite (`pytest`) | Windows 11, Python 3.13 | 123 passed, 2 skipped, 77 subtests |
| Lint (`ruff check src tests tools`) | same | clean |
| Static security scan (`bandit`) | same | 0 issues |
| Live demo (`tools/demo.py`) | same, real TCP on loopback | 8 of 8 scenarios passed, server exit code 0 |

The two skipped tests send POSIX signals, which Windows does not support. A Windows-only Ctrl+Break test covers the same shutdown path. An earlier build of 124 tests ran on Linux with Python 3.9, 3.11, 3.12 and 3.13; the current version has not been re-run there.

## Run it yourself

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install -e . -r requirements-dev.txt
.\.venv\Scripts\python -m pytest -q
.\.venv\Scripts\python tools\demo.py --out reports\demo
```

`scripts\test.ps1` runs the suite, lint and the security scan together. With no packages installed, `py -m unittest discover -s tests` works too.

## Captured demo run

[`examples/demo-run/`](../examples/demo-run/) holds one unedited run, apart from the log-file path, which is replaced with `<output folder>`.

| Counter | Value |
|---|---|
| Connections | 37 |
| Username attempts | 29 |
| Repeated-activity alerts | 1 |
| Refused by the rate limiter | 7 |
| Timeouts | 1 |

![Test client sending malformed input and a burst](screenshots/test-client.png)

*Test client: malformed input is handled safely, then a 15-connection burst.*

![Generated report](screenshots/report.png)

*Report generated from a separate 64-connection run.*

## Two Windows bugs worth knowing about

- **Slow shutdown.** On Windows, `socket.shutdown()` does not wake a blocked `recv`, so stopping could hang until the idle timeout. A short re-check poll fixes it, and a regression test holds it to well under the timeout.
- **Abrupt resets.** Clients that reset the connection were logged as server errors. They are now recorded as closed by the client, with a `connection_reset` flag.
