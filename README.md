# Sentinel: Artifact Integrity Monitoring

Sentinel is a Windows file integrity and tamper-detection tool. Register a trusted folder, build a signed baseline of file paths, sizes, modification times, and SHA-256 hashes, then verify the folder later to detect modified, deleted, added, and moved files. The baseline is protected with HMAC-SHA256 signatures and every scan is recorded in a hash-chained audit log. Results are delivered through a console CLI, a local Vue 3 dashboard backed by FastAPI, JSON and HTML reports, and webhook alerts. A GitHub Action integrates Sentinel into CI/CD pipelines.

Built by a three-person team under SENTINEL_GLOBAL_RULES.md. Python 3.11+, FastAPI, Vue 3 + Vite, JavaScript.

## Repository Structure

```
sentinel-project/
|-- src/sentinel/            Python package (shared engine, API, reporting, config)
|-- frontend/                Vue 3 + Vite dashboard
|-- tests/                   Unit and integration tests (pytest)
|-- docs/                    Architecture, API contract, CLI usage, threat model, security analysis
|-- .github/workflows/       GitHub Action for CI integrity checks
|-- ci/                      CI ignore rules
|-- pyproject.toml           Package metadata and console script entry point
|-- requirements.txt         Python dependencies
|-- .gitignore
|-- .sentinelignore
`-- README.md
```

## Prerequisites

- Python 3.11 or newer
- Node.js and npm (for the frontend dashboard)
- Git (optional, for version control)

## Installation

### 1. Clone or open the project

Open the folder containing this README in your terminal.

### 2. Install Python dependencies

```powershell
pip install -r requirements.txt
pip install -e .
```

The editable install registers the `sentinel` console command. You can also run without installing:

```powershell
PYTHONPATH=src python -m sentinel --help
```

### 3. Install frontend dependencies

```powershell
cd frontend
npm install
cd ..
```

## Configuration

### Generate an HMAC key

Sentinel requires `SENTINEL_HMAC_KEY`, a Base64-encoded secret key (minimum 16 raw bytes, 32 bytes recommended). Store it outside the monitored folder and never commit it to Git.

PowerShell:

```powershell
$env:SENTINEL_HMAC_KEY = python -c "import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())"
```

bash / zsh:

```bash
export SENTINEL_HMAC_KEY="$(python3 -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')"
```

### Optional: state directory

Sentinel keeps a separate baseline, audit log and scan history for every monitored folder, under `~/.sentinel/roots/<folder id>/`. The command line and the dashboard use the same location, so a folder initialised in one is usable in the other. The dashboard's **Tracked Folders** tab lists them. Change the base location with:

```powershell
$env:SENTINEL_STATE_DIR = "C:/SentinelState"
```

Passing `--state-dir PATH` to a CLI command uses that exact folder instead (one custom state folder; the dashboard does not know about it).

## Running the Backend (FastAPI)

```powershell
python -m sentinel.api.main
```

or with uvicorn:

```powershell
uvicorn sentinel.api.main:app --reload --port 8000
```

The API binds to `127.0.0.1:8000` by default. Endpoints are under `/api/v1`:

- `GET /api/v1/health` — health check
- `POST /api/v1/scans` — body `{ "root_path": "..." }`, starts a verify scan
- `GET /api/v1/scans` — list recent scans
- `GET /api/v1/scans/{scan_id}` — one scan result
- `POST /api/v1/accept` — body `{ "scan_id": "...", "confirm": true }`

## Running the Frontend (Vue 3 Dashboard)

```powershell
cd frontend
npm run dev
```

Open http://localhost:5173. The dashboard calls the FastAPI backend at `http://localhost:8000` by default. Override with the `VITE_API_BASE` environment variable if needed.

To build for production:

```powershell
cd frontend
npm run build
```

## Using the CLI

```powershell
# Initialize a signed baseline for a folder
sentinel init C:/Projects/MyApp

# Verify the folder against the baseline (export JSON and HTML reports)
sentinel verify C:/Projects/MyApp --json-out ./scan-result.json --html-out ./scan-report.html

# Approve legitimate changes as the new baseline
sentinel accept C:/Projects/MyApp --yes
```

Exit codes:

- `0` — clean or successful operation
- `1` — changes detected
- `2` — invalid arguments, missing key, baseline invalid, or filesystem error

## Running Tests

```powershell
python -m pytest
```

All tests must pass before considering a change complete. Frontend tests are not required; the frontend is verified by `npm run build`.

## End-to-End Test Flow (use a temp folder, never your real project)

```powershell
# 1. Create a temp test folder
New-Item -ItemType Directory -Path "C:\temp\sentinel-test"
Set-Location "C:\temp\sentinel-test"

# 2. Add a file
New-Item -ItemType File -Path "hello.txt" -Value "initial content"

# 3. Initialize the baseline
sentinel init .

# 4. Verify (expect CLEAN, exit 0)
sentinel verify .

# 5. Modify the file
Add-Content -Path "hello.txt" -Value "tampered content"

# 6. Verify again (expect CHANGED / MODIFIED, exit 1)
sentinel verify .

# 7. Accept the change as the new baseline
sentinel accept . --yes

# 8. Verify again (expect CLEAN against the new baseline, exit 0)
sentinel verify .
```

## Dashboard Test Flow

1. Start the backend (`python -m sentinel.api.main`).
2. Start the frontend (`cd frontend && npm run dev`).
3. Open http://localhost:5173.
4. Enter a folder path in the Dashboard view.
5. Click Verify. You should see a status badge (CLEAN/CHANGED/ERROR/BASELINE_INVALID), summary counts, and a change table.
6. Make a change to a file in the monitored folder, then click Verify again.
7. Click Accept Changes and confirm in the dialog to approve the change.
8. Switch to History to view scan records and details.

## .sentinelignore Rules

Create a `.sentinelignore` file in the monitored root. One pattern per line. Blank lines and `#` comments are ignored. Example:

```
node_modules/
__pycache__/
*.pyc
.env
*.log
dist/
build/
```

## Large Folders, Default Ignores and Jobs

**Default ignores.** To keep scans fast and quiet, Sentinel skips `.git` internals,
`node_modules/`, `.venv/`, `venv/`, `__pycache__/` and `.pytest_cache/` unless told
otherwise. `.git/hooks/` and `.git/config` stay monitored (and rate HIGH), because
attackers use them to run code. To scan a skipped folder anyway, add a negation line
to `.sentinelignore` (for example `!node_modules/`), or pass `--no-default-ignores`
(CLI) or set `SENTINEL_NO_DEFAULT_IGNORES=1` (backend and CLI).
If you baselined a folder before this feature existed, re-baseline it once: files that
are now skipped will otherwise show as DELETED.

**Size warning.** Before a baseline is created, Sentinel counts the files and bytes it
would hash (no file contents are read). Above 20,000 files or 2 GiB (override with
`SENTINEL_WARN_FILES` and `SENTINEL_WARN_BYTES`) it warns, names the biggest folders and
suggests `.sentinelignore` lines. The dashboard asks for confirmation; the CLI asks when
run interactively (`sentinel init -y` skips the question).

**Jobs.** In the dashboard, baselines and scans run as background jobs. The Jobs tab
shows live progress (files, bytes, current file), and a running job can be cancelled; a
cancelled job writes nothing. Jobs live in memory only: the results (baseline, audit log,
history) are still saved per folder as before.

## Alerts (Discord and Slack)

Sentinel can post a short message to a Discord or Slack channel when a scan finds
changes, a rejected (tampered) baseline, or errors. Open the **Alerts** tab, paste an
incoming-webhook URL, and press **Send test message**.

- The message names the folder, shows the counts and the first changed file names, and marks
  HIGH-severity changes. It never contains file contents.
- It is sent for scans started from the dashboard, the command line and the automatic checks,
  once per distinct set of changes. A clean scan resets this, and a failed delivery is retried
  at the next scan. Each send or failure is written to that folder's audit log
  (`ALERT_SENT` / `ALERT_FAILED`, without the URL).
- **Automatic checks:** in the Alerts tab, choose how often (1 minute up to every 24 hours) Sentinel
  re-verifies every tracked folder. For an always-on guard choose **every 24 hours**. These run as jobs
  and re-hash every file. The time of the last check is saved, so restarting the backend does not reset
  the schedule, and an overdue check runs shortly after the backend starts. A tracked folder whose
  baseline file was deleted, or which no longer exists, is reported too. Checks only run while the
  backend is open (to start it at every Windows sign-in, see "Run the backend at sign-in" below).
- **The webhook URL is a secret.** It is stored in `alerts.json` in the state folder (outside your
  projects and outside this repository) and only ever shown masked. You can set
  `SENTINEL_DISCORD_WEBHOOK` / `SENTINEL_SLACK_WEBHOOK` instead, which take priority.
  Only `https` URLs on `discord.com` or `hooks.slack.com` are accepted.
- Alerts are off for runs that use `--state-dir` explicitly, and during tests
  (`SENTINEL_DISABLE_ALERTS=1`).

### Remote Repositories

Sentinel can monitor a Git repository on a remote host (GitHub, GitLab, ...), not only local folders.

```
sentinel init   https://github.com/owner/repo --branch main
sentinel verify https://github.com/owner/repo --branch main
sentinel accept https://github.com/owner/repo --branch main
```

The dashboard does the same from **Tracked Folders > Remote repository URL**.

How it works: Sentinel keeps a local copy of the branch under `<state dir>/remotes/`. Before each verify it fetches the branch and resets the copy to the remote head, then compares files against the signed baseline, so files changed, added or deleted on the remote are reported like any other change (alerts, history and the daily check apply too). If the baseline commit is no longer an ancestor of the branch head, the branch history was rewritten (for example a force-push) and the scan reports `HISTORY_REWRITTEN`. Accepting changes (or re-baselining) records the new commit.

* Only `https://` URLs are accepted. Git must be installed and on `PATH`.
* **Private GitHub repositories:** create a read-only fine-grained token (Contents: read) and set `SENTINEL_GITHUB_TOKEN` before starting the backend or CLI. The token is read only from the environment, sent only to github.com through git's environment (never on a command line), removed from error messages and never stored.
* The repository's own `.sentinelignore` is **not** used for remotes, so a commit cannot hide files from monitoring. `.git/` is skipped.
* Git hooks, credential helpers and LFS filters are disabled for these operations. LFS files are monitored as their pointer files.
* Limits: large repositories are cloned without a size prompt; only one branch is watched per entry; checks run only while the backend is open (or when you run the CLI).

## Protecting the Signing Key

Baselines are signed with an HMAC key, so anyone who can read the key can forge a baseline. Besides the `SENTINEL_HMAC_KEY` environment variable (still supported, for CI and scripts), Sentinel can keep the key **encrypted with Windows DPAPI** in `key.dpapi` inside the state folder:

```
sentinel keygen              # create a new random key and store it protected
sentinel keygen --from-env   # protect the key currently in SENTINEL_HMAC_KEY (existing baselines stay valid)
sentinel keygen --status     # show where the key comes from (never prints it)
```

The dashboard has the same actions on the **Security** tab. After `--from-env`, remove the environment variable so the plain-text copy is gone: `reg delete "HKCU\Environment" /v SENTINEL_HMAC_KEY /f`, then open a new terminal and restart the backend. Order of use: environment variable first, then the protected file.

* Only the same Windows user on the same computer can decrypt the file, with no password, so the CLI, dashboard and the daily check all work unattended. Copying `key.dpapi` to another machine or account is useless.
* Not protected: code running as your own signed-in Windows user, and the running backend's memory. A stronger design (public-key signatures, with the private key behind a password only for `init` and `accept`) is future work.
* `sentinel keygen --force` replaces the key, which makes every existing baseline fail verification until re-baselined.

## Run the backend at sign-in

Windows Task Scheduler can start the backend whenever you log in, so the daily check keeps running.
In a Command Prompt (adjust the path):

```
schtasks /create /tn "Sentinel Backend" /sc onlogon /tr "\"D:\Fast\IS project\Sentinel_Integrity_Monitor\run_backend.bat\""
```

Remove it with `schtasks /delete /tn "Sentinel Backend" /f`. `SENTINEL_HMAC_KEY` must be set for your
user (the setup guide uses `setx`), because the task starts in a fresh session.

## Documentation

- `docs/architecture.md` — full project architecture and data flow
- `docs/api-contract.md` — FastAPI endpoint reference
- `docs/cli-usage.md` — CLI flags and `.sentinelignore` syntax
- `docs/threat-model.md` — threat model and limitations
- `docs/security_analysis.md` — security findings, performance, and lessons
- `docs/samples/sample-baseline.json` — example signed baseline
- `docs/samples/sample-scan-result.json` — example scan result

## Out of Scope

Real-time monitoring, ACL tracking, GitHub API commit checks, built-in scheduler, and email alerts are not part of this project.
