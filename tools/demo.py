"""One-command demonstration: real server, real TCP clients, real report.

Starts the honeypot in its own process on a free loopback port, runs every
non-interactive test-client scenario against it over real sockets, stops it
gracefully, and writes the event log, transcript and reports to ``--out``.

    python tools/demo.py --out reports/demo
"""

from __future__ import annotations

import argparse
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_until_listening(log: Path, proc: subprocess.Popen, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early with code {proc.returncode}")
        if log.exists() and "server_started" in log.read_text(encoding="utf-8"):
            return
        time.sleep(0.1)
    raise RuntimeError("server did not start in time")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=ROOT / "reports" / "demo")
    args = parser.parse_args()
    out: Path = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    log = out / "events.jsonl"
    log.unlink(missing_ok=True)

    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONIOENCODING="utf-8", NO_COLOR="1")
    port = _free_port()
    base = [sys.executable, "-m", "minihoneypot"]
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    with open(out / "server-console.txt", "w", encoding="utf-8") as console:
        server = subprocess.Popen(
            [*base, "serve", "--port", str(port), "--log-file", str(log), "--timeout", "3", "--no-color"],
            stdout=console, stderr=subprocess.STDOUT, env=env, creationflags=flags,
        )
        try:
            _wait_until_listening(log, server)
            client = subprocess.run(
                [sys.executable, str(ROOT / "tools" / "test_client.py"), "--port", str(port),
                 "--scenario", "all", "--idle-wait", "8"],
                capture_output=True, text=True, encoding="utf-8", env=env, timeout=90, check=False,
            )
            server.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
            stop_code = server.wait(timeout=15)
        finally:
            if server.poll() is None:
                server.kill()
                server.wait()
    (out / "client-output.txt").write_text(client.stdout + client.stderr, encoding="utf-8")
    print(client.stdout)

    report = subprocess.run([*base, "report", "--log-file", str(log), "--output", str(out / "report.md")],
                            capture_output=True, text=True, encoding="utf-8", env=env, timeout=30, check=False)
    print(f"client exit={client.returncode}  server exit={stop_code}  report exit={report.returncode}")
    print(f"Artifacts written to {out}")
    return 0 if (client.returncode, stop_code, report.returncode) == (0, 0, 0) else 1


if __name__ == "__main__":
    sys.exit(main())
