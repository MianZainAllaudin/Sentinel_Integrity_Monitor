"""Monitor a remote Git repository by keeping a local mirror and tracking it like a folder.

How it works: the repository is cloned into ``<state base>/remotes/<id>/`` (the mirror).
That folder is then baselined and verified exactly like any local folder, so the signed
baseline, audit log, history, alerts, jobs and daily checks all apply unchanged. Before
each verify, the mirror is brought to the remote branch head (fetch + hard reset), so
the file-level diff shows what changed on the remote since the baseline. Additionally,
if the baseline commit is no longer an ancestor of the branch head, the history was
rewritten (force-push) and that is reported too.

Security notes:
* Only ``https://`` URLs are accepted (no ``ssh``, ``ext::`` or local paths); git is run
  with ``GIT_ALLOW_PROTOCOL=https``, hooks, credential helpers, LFS filters and fsmonitor
  disabled, and prompts turned off.
* A GitHub token is read only from ``SENTINEL_GITHUB_TOKEN``, handed to git through its
  environment (never the command line), sent only to ``github.com``, and scrubbed from
  every error message. It is never stored.
* The repository's own ``.sentinelignore`` is NOT honoured for a mirror: a malicious
  commit could otherwise hide files from monitoring. Local rules live in the state folder
  (``ignore.rules``) instead.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

REMOTE_FILENAME = "remote.json"
IGNORE_FILENAME = "ignore.rules"
MIRRORS_DIRNAME = "remotes"
TOKEN_ENV = "SENTINEL_GITHUB_TOKEN"
ALLOW_FILE_ENV = "SENTINEL_ALLOW_FILE_REMOTES"  # tests only: permits file:// URLs
DEFAULT_BRANCH_LABEL = "(default)"
CLONE_TIMEOUT = 900
FETCH_TIMEOUT = 300
LOCAL_TIMEOUT = 60
_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")


class RemoteError(Exception):
    """A remote-repository problem with a stable code and a safe-to-show message."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


# ---- validation ---------------------------------------------------------------------

def _file_remotes_allowed() -> bool:
    return os.getenv(ALLOW_FILE_ENV, "").strip() == "1"


def looks_like_url(text: str) -> bool:
    return str(text).strip().lower().startswith(("https://", "http://", "ssh://", "git@", "git://", "file://"))


def validate_remote_url(url: str) -> str:
    """Return the cleaned repository URL or raise RemoteError(INVALID_REMOTE_URL)."""
    text = (url or "").strip().rstrip("/")
    if not text or len(text) > 300 or re.search(r"[\s\x00-\x1f\x7f\\]", text):
        raise RemoteError("INVALID_REMOTE_URL", "Enter a repository URL such as https://github.com/owner/repo")
    try:
        parsed = urlparse(text)
        port = parsed.port
    except ValueError:
        raise RemoteError("INVALID_REMOTE_URL", "That is not a valid URL.") from None
    if parsed.scheme == "file" and _file_remotes_allowed():
        return text
    if parsed.scheme != "https":
        raise RemoteError("INVALID_REMOTE_URL", "Only https:// repository URLs are supported (ssh, git:// and local paths are not).")
    if not parsed.hostname or parsed.username or parsed.password or port not in (None, 443):
        raise RemoteError("INVALID_REMOTE_URL", "The URL must be https://host/owner/repo, without a login or custom port. Use SENTINEL_GITHUB_TOKEN for private repositories.")
    if len([p for p in parsed.path.split("/") if p]) < 2:
        raise RemoteError("INVALID_REMOTE_URL", "The URL must name a repository, for example https://github.com/owner/repo")
    return text


def validate_branch(branch: Optional[str]) -> str:
    """Return the branch name ('' means the repository's default branch)."""
    name = (branch or "").strip()
    if not name:
        return ""
    if not _BRANCH_RE.match(name) or ".." in name or name.endswith(("/", ".lock", ".")) or "//" in name:
        raise RemoteError("INVALID_BRANCH", "That is not a valid branch name.")
    return name


def remote_id(url: str, branch: str) -> str:
    return hashlib.sha256(f"{url.lower()}#{branch or DEFAULT_BRANCH_LABEL}".encode("utf-8")).hexdigest()[:12]


def mirror_dir(base: Path, url: str, branch: str) -> Path:
    return Path(base) / MIRRORS_DIRNAME / remote_id(url, branch)


# ---- git ------------------------------------------------------------------------------

def git_available() -> bool:
    return shutil.which("git") is not None


def _token_for(url: str) -> str:
    token = os.getenv(TOKEN_ENV, "").strip()
    try:
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""
    return token if token and host == "github.com" else ""


def _env(url: str) -> Dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "never"
    env["GIT_ALLOW_PROTOCOL"] = "file:https" if _file_remotes_allowed() else "https"
    env.pop("GIT_ASKPASS", None)
    token = _token_for(url)
    for key in [k for k in env if k.startswith("GIT_CONFIG_")]:
        env.pop(key)
    if token:
        header = "Authorization: Basic " + base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env.update({
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "http.https://github.com/.extraHeader",
            "GIT_CONFIG_VALUE_0": header,
        })
    return env


_SAFE_CONFIG = [
    "-c", "credential.helper=", "-c", f"core.hooksPath={os.devnull}", "-c", "core.fsmonitor=false",
    "-c", "core.symlinks=false", "-c", "core.longpaths=true", "-c", "core.autocrlf=false", "-c", "core.eol=lf",
    "-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false",
]


def _scrub(text: str, url: str) -> str:
    token = _token_for(url)
    if token:
        text = text.replace(token, "[token]")
        text = text.replace(base64.b64encode(f"x-access-token:{token}".encode()).decode(), "[token]")
    return re.sub(r"\s+", " ", text).strip()[:300]


def _git(args: list, url: str, cwd: Optional[Path] = None, timeout: int = LOCAL_TIMEOUT, ok_codes: tuple = (0,)) -> subprocess.CompletedProcess:
    try:
        proc = subprocess.run(
            ["git", *_SAFE_CONFIG, *args],
            cwd=str(cwd) if cwd else None, env=_env(url), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except FileNotFoundError:
        raise RemoteError("GIT_NOT_FOUND", "Git is not installed or not on PATH. Install Git for Windows and restart the backend.") from None
    except subprocess.TimeoutExpired:
        raise RemoteError("REMOTE_TIMEOUT", f"git {args[0]} took longer than {timeout} seconds.") from None
    if proc.returncode not in ok_codes:
        detail = _scrub(proc.stderr or proc.stdout or "", url)
        lowered = detail.lower()
        if any(s in lowered for s in ("authentication failed", "could not read username", "repository not found", "invalid username or password", "403", "401")):
            raise RemoteError(
                "REMOTE_AUTH_FAILED",
                "The repository was not found or needs a login. For a private GitHub repository set SENTINEL_GITHUB_TOKEN "
                "(a read-only token with Contents access, needs Git 2.31+) and restart the backend. " + detail,
            )
        raise RemoteError("REMOTE_GIT_FAILED", f"git {args[0]} failed: {detail}")
    return proc


# ---- state files ----------------------------------------------------------------------

def _write_json(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def load_remote(state_dir: Path) -> Optional[Dict[str, Any]]:
    """The remote description stored in a folder's state, or None for an ordinary folder."""
    try:
        data = json.loads((Path(state_dir) / REMOTE_FILENAME).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and data.get("url") else None
    except (OSError, ValueError):
        return None


def ensure_ignore_rules(state_dir: Path) -> Path:
    """Path of the local ignore rules for a mirror (created with '.git/' when missing)."""
    path = Path(state_dir) / IGNORE_FILENAME
    if not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("# Local rules for this mirror. The repository's own .sentinelignore is not used.\n.git/\n", encoding="utf-8")
    return path


def write_remote_files(state_dir: Path, url: str, branch: str, commit: str) -> None:
    """Create remote.json (keeping an existing baseline commit) and the local ignore rules."""
    state_dir = Path(state_dir)
    existing = load_remote(state_dir) or {}
    _write_json(state_dir / REMOTE_FILENAME, {
        "url": url, "branch": branch,
        "baseline_commit": existing.get("baseline_commit"),
        "latest_commit": commit,
    })
    ensure_ignore_rules(state_dir)


def record_baseline(state_dir: Path) -> None:
    """Mark the latest synced commit as the one the current baseline describes."""
    info = load_remote(state_dir)
    if info:
        info["baseline_commit"] = info.get("latest_commit")
        _write_json(Path(state_dir) / REMOTE_FILENAME, info)


def label(state_dir: Path) -> Optional[str]:
    """Human description of a remote folder for alert messages, or None for local folders."""
    info = load_remote(state_dir)
    if not info:
        return None
    old, new = (info.get("baseline_commit") or "")[:7], (info.get("latest_commit") or "")[:7]
    commits = f" {old} -> {new}" if old and new and old != new else (f" {new}" if new else "")
    return f"{info['url']} @ {info['branch']}{commits}"


# ---- mirror operations ----------------------------------------------------------------

def _head(mirror: Path, url: str) -> str:
    return _git(["rev-parse", "HEAD"], url, cwd=mirror).stdout.strip()


def _force_rmtree(path: Path) -> None:
    """Delete a directory tree; git marks object files read-only, which blocks Windows deletes."""
    def _retry(func, p, _exc):
        try:
            os.chmod(p, 0o700)
            func(p)
        except OSError:
            pass
    shutil.rmtree(path, onerror=_retry)


def ensure_mirror(base: Path, url: str, branch: str) -> Tuple[Path, str, str]:
    """Clone the repository into its mirror folder if needed. Returns (path, branch, commit)."""
    mirror = mirror_dir(base, url, branch)
    if not (mirror / ".git").is_dir():
        if mirror.exists():
            _force_rmtree(mirror)  # leftover of an interrupted clone
        mirror.parent.mkdir(parents=True, exist_ok=True)
        args = ["clone", "--no-tags", "--filter=blob:none", "--single-branch"]
        if branch:
            args += ["--branch", branch]
        try:
            _git([*args, "--", url, str(mirror)], url, timeout=CLONE_TIMEOUT)
        except RemoteError:
            _force_rmtree(mirror)
            raise
    actual = _git(["symbolic-ref", "--short", "-q", "HEAD"], url, cwd=mirror, ok_codes=(0, 1)).stdout.strip() or branch
    return mirror, actual, _head(mirror, url)


def sync_mirror(mirror: Path, state_dir: Path) -> Dict[str, Any]:
    """Bring the mirror to the remote branch head. Returns old/new commits and a rewrite flag.

    ``rewritten`` is True when the baseline commit is not an ancestor of the new head
    (history rewritten, for example by a force-push), None when that cannot be decided.
    """
    info = load_remote(state_dir)
    if not info:
        raise RemoteError("REMOTE_NOT_TRACKED", "This folder is not a tracked remote repository.")
    url, branch = info["url"], info["branch"]
    ref = f"refs/remotes/origin/{branch}"
    _git(["fetch", "--prune", "--no-tags", "origin", f"+refs/heads/{branch}:{ref}"], url, cwd=mirror, timeout=FETCH_TIMEOUT)
    new = _git(["rev-parse", f"{ref}^{{commit}}"], url, cwd=mirror).stdout.strip()
    old = info.get("baseline_commit")
    rewritten: Optional[bool] = False
    if old and old != new:
        code = _git(["merge-base", "--is-ancestor", old, new], url, cwd=mirror, ok_codes=(0, 1, 128)).returncode
        rewritten = {0: False, 1: True}.get(code)
    _git(["reset", "--hard", "-q", new], url, cwd=mirror, timeout=FETCH_TIMEOUT)
    _git(["clean", "-ffdxq"], url, cwd=mirror)
    info["latest_commit"] = new
    _write_json(Path(state_dir) / REMOTE_FILENAME, info)
    return {"old": old, "new": new, "rewritten": rewritten}
