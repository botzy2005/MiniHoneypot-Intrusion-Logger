# Setup guide

Step-by-step instructions for **Windows 11** and **Kali Linux**. Allow about ten minutes.

## 1. Check Python

You need Python **3.9 or newer**.

| | Kali Linux | Windows 11 (PowerShell) |
|---|---|---|
| Check | `python3 --version` | `py --version` |
| Install if missing | `sudo apt update && sudo apt install python3 python3-venv` | Install from python.org and tick **"Add python.exe to PATH"** |

On Windows the `py` launcher is the most reliable way to start Python. The commands below use `python` inside an activated virtual environment, which works on both systems.

## 2. Get the code

```bash
git clone https://github.com/botzy2005/MiniHoneypot-Intrusion-Logger.git
cd MiniHoneypot-Intrusion-Logger
```

(Or download the ZIP from GitHub and extract it.)

## 3. Create a virtual environment and install

A virtual environment keeps this project's Python packages separate from the rest of your system.

**Kali Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

**Windows 11**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .
```

`pip install -e .` installs MiniHoneypot in *editable* mode, so changes to the source are picked up immediately. It downloads **no** third-party runtime packages (pip may fetch `setuptools` to build the package).

Check it worked:

```bash
minihoneypot --version
# minihoneypot 1.0.0
```

### Running without installing

Because there are no dependencies, you can skip step 3 and point Python at the `src` folder:

```bash
PYTHONPATH=src python3 -m minihoneypot --version              # Kali
```
```powershell
$env:PYTHONPATH = "src"; py -m minihoneypot --version         # Windows
```

## 4. Run the automated tests

```bash
python -m unittest discover -s tests -v
```

All tests should report `OK`. The suite takes about 25–30 seconds because some tests wait for real socket timeouts and some drive 100,000 events through the detectors. On Windows, two tests that send POSIX signals are reported as *skipped*, and a Windows-only Ctrl+Break test runs instead.

### Windows shortcuts

```powershell
.\scripts\setup.ps1   # create .venv and install
.\scripts\demo.ps1    # server + 8 client scenarios + report
.\scripts\test.ps1    # tests, lint, security scan
.\scripts\run.ps1     # start the honeypot (Ctrl+C stops it)
```

If Windows blocks scripts from a downloaded ZIP, unblock them once: `Get-ChildItem scripts\*.ps1 | Unblock-File`.

## 5. Start the honeypot

Terminal 1:

```bash
minihoneypot serve
```

You should see the `MINIHONEYPOT - INTRUSION LOGGER` header with `Status: RUNNING`.

## 6. Generate traffic

Terminal 2 (activate the virtual environment again first):

```bash
python tools/test_client.py --scenario all
```

The server terminal shows connections, usernames, a repeated-activity **WARNING** and, near the end, rate-limit refusals.

To connect by hand:

- **Kali:** `nc 127.0.0.1 2222`, type a made-up username and press Enter.
- **Windows:** enable *Telnet Client* (Settings → System → Optional features → More Windows features), then `telnet 127.0.0.1 2222`.

To test graceful shutdown, run `python tools/test_client.py --scenario shutdown` and press **Ctrl+C** in terminal 1 while it waits.

## 7. Produce a report

```bash
minihoneypot report
minihoneypot report --output reports/report.md
```

Open `reports/report.md` in any Markdown viewer (VS Code, GitHub).

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Could not listen on 127.0.0.1:2222` | Another program uses the port. Run `minihoneypot serve --port 2323` and `test_client.py --port 2323` |
| `Refusing to bind to non-loopback address` | Intentional. See *docs/security.md* before using `--allow-public` |
| `minihoneypot: command not found` / not recognized | The virtual environment is not active. Run `source .venv/bin/activate` (Kali) or `.\.venv\Scripts\Activate.ps1` (Windows) |
| PowerShell: *running scripts is disabled* | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| Test client shows **SKIP** | The per-IP rate limit (30 per 60 s) was reached. Wait a minute or start the server with `--rate-limit 100` |
| `Event log not found` when reporting | Run `report` from the project folder, or pass `--log-file path/to/events.jsonl` |
| Strange characters in the Windows console | Use Windows Terminal, or add `--no-color` |
| Ports below 1024 fail on Kali | They need root. Keep a high port such as 2222 instead of running as root |

## Uninstall

Delete the project folder. Everything, including the virtual environment, logs and reports, lives inside it.
