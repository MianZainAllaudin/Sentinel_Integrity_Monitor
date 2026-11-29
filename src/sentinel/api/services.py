from pathlib import Path
from typing import Optional
from .. import history, tracking
from ..application import initialize, verify, accept
from ..core.estimate import assess_estimate, estimate_directory
from ..core.ignore_edit import IgnoreEditError, add_ignore_rules
from .. import alerts, jobs, remote
from ..security import keystore
from .poller import next_cycle_iso, poller
from ..config.settings import load_settings
from ..core.models import ScanResult
from ..security.audit_log import append_audit_event

_BAD_ROOT = {"success": False, "error": {"code": "INVALID_ROOT_PATH", "message": "root path is not a valid directory"}}
_NOT_TRACKED = {"success": False, "error": {"code": "FOLDER_NOT_TRACKED", "message": "This folder is not tracked yet. Click Init Baseline to start tracking it."}}


def _valid_dir(root_path: str) -> bool:
    root = Path(root_path)
    return root.exists() and root.is_dir()


def start_scan(root_path: str) -> dict:
    if not _valid_dir(root_path):
        return _BAD_ROOT
    root = Path(root_path)
    base = load_settings()
    if not tracking.is_tracked(base.state_dir, root):
        return _NOT_TRACKED
    # verify() saves the result to this folder's own history
    result = verify(root, tracking.settings_for_root(base, root))
    return {"success": True, "data": _result_to_dict(result)}


def init_baseline(root_path: str) -> dict:
    if not _valid_dir(root_path):
        return _BAD_ROOT
    root = Path(root_path)
    base = load_settings()
    result = initialize(root, tracking.settings_for_root(base, root))
    if result.success:
        tracking.track_folder(base.state_dir, root)
    return {"success": result.success, "data": {"message": result.message, "root_path": result.root_path}}


# ---- background jobs ------------------------------------------------------

def _error(code: str, message: str, **extra) -> dict:
    err = {"code": code, "message": message}
    err.update(extra)
    return {"success": False, "error": err}


def estimate_folder(root_path: str, subpath: str = "", max_dirs: int = 5) -> dict:
    if not _valid_dir(root_path):
        return _BAD_ROOT
    sub = subpath.replace("\\", "/").strip("/")
    if sub and (any(p in (".", "..") for p in sub.split("/")) or not (Path(root_path) / sub).is_dir()):
        return _error("INVALID_SUBPATH", "subpath is not a folder inside the root")
    base = load_settings()
    est = estimate_directory(
        Path(root_path), base.ignore_file, base.default_ignores, max_seconds=5,
        start_rel=sub, max_dirs=max(1, min(max_dirs, 200)),
    )
    return {"success": True, "data": {"estimate": est, "assessment": assess_estimate(est)}}


def add_ignore(root_path: str, folders: list) -> dict:
    if not _valid_dir(root_path):
        return _BAD_ROOT
    try:
        data = add_ignore_rules(Path(root_path), folders)
    except IgnoreEditError as exc:
        return _error("INVALID_SUBPATH", str(exc))
    except OSError as exc:
        return _error("IGNORE_WRITE_FAILED", f"Could not update .sentinelignore: {exc}")
    return {"success": True, "data": data}


def _run_job(job, kind: str, root: Path) -> dict:
    base = load_settings()
    settings = tracking.settings_for_root(base, root)
    job.set_phase(jobs.COUNTING, "Counting files")
    est = estimate_directory(root, settings.ignore_file, settings.default_ignores, cancel=job.cancelled)
    job.set_totals(est["files"], est["bytes"])
    job.set_phase(jobs.RUNNING, "Hashing files" if kind == "init" else "Verifying files")
    if kind == "init":
        result = initialize(root, settings, progress=job.on_progress, cancel=job.cancelled)
        if result.success:
            tracking.track_folder(base.state_dir, root)
        return {"message": result.message, "success": result.success}
    scan = verify(root, settings, progress=job.on_progress, cancel=job.cancelled)
    return {
        "message": f"Scan finished: {scan.status}",
        "success": True,
        "scan_id": scan.scan_id,
        "scan_status": str(getattr(scan.status, "value", scan.status)),
        "summary": scan.summary,
    }


def start_job(kind: str, root_path: str, confirm_large: bool = False) -> dict:
    if kind not in ("init", "verify"):
        return _error("INVALID_REQUEST", "kind must be 'init' or 'verify'")
    if not _valid_dir(root_path):
        return _BAD_ROOT
    root = Path(root_path)
    base = load_settings()
    if kind == "verify" and not tracking.is_tracked(base.state_dir, root):
        return _NOT_TRACKED
    running = jobs.manager.active_for(root)
    if running is not None:
        return _error("JOB_ALREADY_RUNNING", "A job is already running for this folder.", job_id=running.id)
    if kind == "init" and not confirm_large:
        est = estimate_directory(root, base.ignore_file, base.default_ignores, max_seconds=5, max_dirs=200)
        assessment = assess_estimate(est)
        if assessment["level"] == "warn":
            return _error(
                "LARGE_FOLDER",
                "This folder is large. Confirm to continue, or add rules to .sentinelignore first.",
                estimate=est, assessment=assessment,
            )
    job = jobs.manager.submit(kind, root, lambda j: _run_job(j, kind, root))
    return {"success": True, "data": job.to_dict()}


def _run_remote_init(job, url: str, branch: str) -> dict:
    base = load_settings()
    try:
        job.set_phase(jobs.RUNNING, "Cloning repository (can take a while for big repositories)")
        mirror, actual, commit = remote.ensure_mirror(base.state_dir, url, branch)
        state = tracking.state_dir_for(base.state_dir, mirror)
        state.mkdir(parents=True, exist_ok=True)
        remote.write_remote_files(state, url, actual, commit)
        settings = tracking.settings_for_root(base, mirror)
        job.set_phase(jobs.COUNTING, "Counting files")
        est = estimate_directory(mirror, settings.ignore_file, settings.default_ignores, cancel=job.cancelled)
        job.set_totals(est["files"], est["bytes"])
        job.set_phase(jobs.RUNNING, "Hashing files")
        result = initialize(mirror, settings, progress=job.on_progress, cancel=job.cancelled)
    except remote.RemoteError as exc:
        return {"message": f"{exc.code}: {exc.message}", "success": False}
    if result.success:
        tracking.track_folder(base.state_dir, mirror, remote={"url": url, "branch": actual})
    return {"message": result.message, "success": result.success}


def start_remote_job(url: str, branch: str = "") -> dict:
    try:
        url = remote.validate_remote_url(url)
        branch = remote.validate_branch(branch)
    except remote.RemoteError as exc:
        return _error(exc.code, exc.message)
    if not remote.git_available():
        return _error("GIT_NOT_FOUND", "Git is not installed or not on PATH. Install Git for Windows and restart the backend.")
    mirror = remote.mirror_dir(load_settings().state_dir, url, branch)
    running = jobs.manager.active_for(mirror)
    if running is not None:
        return _error("JOB_ALREADY_RUNNING", "A job is already running for this repository.", job_id=running.id)
    job = jobs.manager.submit("init", mirror, lambda j: _run_remote_init(j, url, branch))
    return {"success": True, "data": job.to_dict()}


def list_jobs() -> dict:
    return {"success": True, "data": {"jobs": jobs.manager.list()}}


def get_job(job_id: str) -> Optional[dict]:
    job = jobs.manager.get(job_id)
    return job.to_dict() if job else None


def cancel_job(job_id: str) -> Optional[dict]:
    job = jobs.manager.cancel(job_id)
    return job.to_dict() if job else None


def clear_jobs() -> dict:
    return {"success": True, "data": {"removed": jobs.manager.clear_finished()}}


# ---- alerts ----------------------------------------------------------------

def get_alert_settings() -> dict:
    base = load_settings().state_dir
    data = alerts.public_view(base)
    data["poll_running"] = poller.running
    data["last_cycle_at"] = poller.last_cycle_at
    data["next_cycle_at"] = next_cycle_iso(base)
    return {"success": True, "data": data}


def save_alert_settings(discord_url, slack_url, poll_minutes) -> dict:
    base = load_settings().state_dir
    try:
        alerts.save_config(base, discord_url, slack_url, poll_minutes)
    except ValueError as exc:
        return _error("INVALID_ALERT_SETTINGS", str(exc))
    except OSError as exc:
        return _error("ALERT_SETTINGS_WRITE_FAILED", f"Could not save alert settings: {exc}")
    return get_alert_settings()


def send_test(channel: str) -> dict:
    if channel not in ("discord", "slack"):
        return _error("INVALID_REQUEST", "channel must be 'discord' or 'slack'")
    outcome = alerts.send_test(load_settings().state_dir, channel)
    if not outcome["success"]:
        return _error(outcome["code"], outcome["message"])
    return {"success": True, "data": {"message": outcome["message"]}}


def check_now() -> dict:
    return {"success": True, "data": {"jobs_started": poller.run_cycle()}}


def _find_scan(base_state_dir: Path, scan_id: str):
    """Look a scan up across every tracked folder. Returns (entry, scan) or (None, None)."""
    for entry in tracking.list_tracked(base_state_dir):
        scan = history.get_scan(tracking.state_dir_for(base_state_dir, Path(entry["root_path"])), scan_id)
        if scan is not None:
            return entry, scan
    return None, None


def accept_changes(scan_id: str, confirm: bool) -> dict:
    if not confirm:
        return {"success": False, "error": {"code": "INVALID_REQUEST", "message": "confirmation required"}}
    base = load_settings()
    entry, scan = _find_scan(base.state_dir, scan_id)
    if scan is None:
        return {"success": False, "error": {"code": "SCAN_NOT_FOUND", "message": "unknown scan_id"}}
    if str(getattr(scan["status"], "value", scan["status"])) != "CHANGED":
        return {"success": False, "error": {"code": "ACCEPT_BLOCKED", "message": "only a CHANGED scan can be accepted"}}
    root = Path(scan["root_path"])
    result = accept(root, scan_id, tracking.settings_for_root(base, root))
    if not result.success:
        return {"success": False, "error": {"code": "ACCEPT_BLOCKED", "message": result.message}}
    return {"success": True, "data": {"message": result.message, "scan_id": result.scan_id}}


def _selected_entries(base_state_dir: Path, folder_id: Optional[str]) -> list:
    entries = tracking.list_tracked(base_state_dir)
    if folder_id:
        entries = [e for e in entries if e["id"] == folder_id]
    return entries


def list_scans(folder_id: Optional[str] = None) -> dict:
    base = load_settings()
    scans = []
    for entry in _selected_entries(base.state_dir, folder_id):
        sd = tracking.state_dir_for(base.state_dir, Path(entry["root_path"]))
        for item in history.list_scans(sd):
            item["folder_id"] = entry["id"]
            scans.append(item)
    scans.sort(key=lambda s: s.get("completed_at") or "", reverse=True)
    return {"success": True, "data": {"scans": scans}}


def get_scan_by_id(scan_id: str):
    _, scan = _find_scan(load_settings().state_dir, scan_id)
    return scan


def clear_scans(folder_id: Optional[str] = None) -> dict:
    base = load_settings()
    removed = 0
    for entry in _selected_entries(base.state_dir, folder_id):
        sd = tracking.state_dir_for(base.state_dir, Path(entry["root_path"]))
        count = history.clear_history(sd)
        removed += count
        try:  # clearing history is recorded in that folder's tamper-evident audit log
            append_audit_event(sd / "audit.jsonl", "HISTORY_CLEARED", None, {"records_removed": count})
        except Exception:
            pass
    return {"success": True, "data": {"removed": removed}}


def _remote_view(state_dir: Path):
    info = remote.load_remote(state_dir)
    if not info:
        return None
    return {k: info.get(k) for k in ("url", "branch", "baseline_commit", "latest_commit")}


def list_folders() -> dict:
    base = load_settings()
    folders = []
    for entry in tracking.list_tracked(base.state_dir):
        root = Path(entry["root_path"])
        sd = tracking.state_dir_for(base.state_dir, root)
        recent = history.list_scans(sd)
        folders.append({
            "id": entry["id"],
            "root_path": entry["root_path"],
            "added_at": entry.get("added_at"),
            "state_dir": str(sd),
            "root_exists": root.is_dir(),
            "has_baseline": (sd / "baseline.json").is_file(),
            "scan_count": len(recent),
            "last_scan": recent[0] if recent else None,
            "remote": _remote_view(sd),
        })
    return {"success": True, "data": {"folders": folders}}


def untrack(folder_id: str) -> dict:
    base = load_settings()
    if not tracking.untrack_folder(base.state_dir, folder_id):
        return {"success": False, "error": {"code": "FOLDER_NOT_FOUND", "message": "unknown folder id"}}
    return {"success": True, "data": {"id": folder_id}}


def get_status() -> dict:
    return {"success": True, "data": {"scanning": False}}


def _result_to_dict(result: ScanResult) -> dict:
    return {
        "schema_version": result.schema_version,
        "scan_id": result.scan_id,
        "root_path": result.root_path,
        "started_at": result.started_at,
        "completed_at": result.completed_at,
        "status": result.status,
        "summary": result.summary,
        "changes": [c.__dict__ if hasattr(c, "__dict__") else c for c in result.changes],
        "errors": [e.__dict__ if hasattr(e, "__dict__") else e for e in result.errors],
    }


# ---- signing key -----------------------------------------------------------

def key_status() -> dict:
    return {"success": True, "data": keystore.status(keystore.base_dir())}


def key_create(from_env: bool, overwrite: bool) -> dict:
    try:
        data = keystore.create_key(keystore.base_dir(), from_env=from_env, overwrite=overwrite)
    except keystore.KeyStoreError as exc:
        return _error(exc.code, exc.message)
    return {"success": True, "data": data}
