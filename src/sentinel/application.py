from pathlib import Path
from datetime import datetime, timezone
from typing import Optional
import uuid
import json
from .config.settings import AppSettings, OperationResult
from .core.models import ScanResult, ScanError, ChangeRecord, FileSnapshot, BaselineData, scan_result_to_dict
from . import remote as remote_mod
from .alerts import notify_scan
from .history import record_scan
from .core.scanner import scan_directory
from typing import Callable
from .core.diff import compare_snapshots
from .core.baseline import build_baseline
from .security.baseline_signer import sign_baseline, verify_baseline
from .security.audit_log import append_audit_event

def _audit(settings: AppSettings, event: str, scan_id, payload: dict) -> None:
    try:
        append_audit_event(
            settings.audit_log_path or (settings.state_dir / "audit.jsonl"),
            event, scan_id, payload,
        )
    except Exception:
        pass  # a broken audit log must not hide the original result
from .integrations.severity import apply_severity


def _alert(settings: AppSettings, result: ScanResult) -> None:
    try:
        for outcome in notify_scan(settings, result):
            _audit(
                settings, "ALERT_SENT" if outcome["success"] else "ALERT_FAILED", result.scan_id,
                {"channel": outcome["channel"], "code": outcome["code"]},
            )
    except Exception:
        pass  # alerting is best effort; it must never break a scan


def _sync_remote(root: Path, settings: AppSettings) -> list:
    """Bring a remote repository's mirror to the branch head; returns extra scan errors."""
    if remote_mod.load_remote(settings.state_dir) is None:
        return []
    try:
        res = remote_mod.sync_mirror(root, settings.state_dir)
    except remote_mod.RemoteError as exc:
        return [ScanError(code=exc.code, path=None, message=exc.message)]
    _audit(settings, "REMOTE_SYNC", None, {
        "old_commit": res["old"], "new_commit": res["new"], "history_rewritten": res["rewritten"],
    })
    if res["rewritten"]:
        return [ScanError(
            code="HISTORY_REWRITTEN", path=None,
            message=(f"The branch history was rewritten (force-push?): baseline commit {str(res['old'])[:10]} "
                     f"is not an ancestor of the new head {str(res['new'])[:10]}."),
        )]
    return []


def _record_history(settings: AppSettings, result: ScanResult) -> None:
    try:
        record_scan(settings.state_dir, scan_result_to_dict(result))
    except Exception:
        pass  # history is a convenience log; it must never break a scan


def _scan(root: Path, settings: AppSettings, progress=None, cancel=None):
    return scan_directory(
        root, settings.ignore_file, settings.hash_chunk_size,
        use_default_ignores=settings.default_ignores, progress=progress, cancel=cancel,
    )


def initialize(root: Path, settings: AppSettings, progress=None, cancel=None) -> OperationResult:
    if remote_mod.load_remote(settings.state_dir) is not None:
        try:
            remote_mod.sync_mirror(root, settings.state_dir)
        except remote_mod.RemoteError as exc:
            return OperationResult(
                operation="INIT", success=False, root_path=str(root),
                completed_at=datetime.now(timezone.utc).isoformat(), message=f"{exc.code}: {exc.message}",
            )
    snapshots, errors = _scan(root, settings, progress, cancel)
    baseline = build_baseline(root, snapshots)
    envelope = sign_baseline(baseline, settings.hmac_key)
    path = settings.baseline_path or (settings.state_dir / "baseline.json")
    path.write_text(json.dumps(envelope), encoding="utf-8")
    append_audit_event(
        settings.audit_log_path or (settings.state_dir / "audit.jsonl"),
        "INIT", None, {"status": "INITIALIZED"},
    )
    remote_mod.record_baseline(settings.state_dir)
    return OperationResult(
        operation="INIT",
        success=True,
        root_path=str(root),
        completed_at=datetime.now(timezone.utc).isoformat(),
        message="baseline created",
    )


def _load_verified_baseline(settings: AppSettings) -> Optional[BaselineData]:
    path = settings.baseline_path or (settings.state_dir / "baseline.json")
    if not path.exists():
        return None
    try:
        envelope = json.loads(path.read_text(encoding="utf-8"))
        return verify_baseline(envelope, settings.hmac_key)
    except Exception:
        return None


def _make_error_result(root: Path, status: str, message: str) -> ScanResult:
    now = datetime.now(timezone.utc).isoformat()
    sid = str(uuid.uuid4())
    return ScanResult(
        schema_version=1,
        scan_id=sid,
        root_path=str(root),
        started_at=now,
        completed_at=now,
        status=status,
        summary={"added": 0, "modified": 0, "deleted": 0, "moved": 0, "errors": 1},
        changes=[],
        errors=[ScanError(code=status, path=None, message=message)],
    )


def verify(root: Path, settings: AppSettings, progress=None, cancel=None) -> ScanResult:
    now = datetime.now(timezone.utc)
    started_at = now.isoformat()
    sid = str(uuid.uuid4())
    baseline = _load_verified_baseline(settings)
    if baseline is None:
        bad = _make_error_result(root, "BASELINE_INVALID", "baseline could not be verified")
        _audit(settings, "BASELINE_REJECTED", bad.scan_id, {"reason": "BASELINE_INVALID"})
        _record_history(settings, bad)
        _alert(settings, bad)
        return bad
    remote_errors = _sync_remote(root, settings)
    snapshots, errors = _scan(root, settings, progress, cancel)
    result = compare_snapshots(baseline, snapshots, list(errors) + remote_errors)
    result.scan_id = sid
    result.started_at = started_at
    result.completed_at = datetime.now(timezone.utc).isoformat()
    result = apply_severity(result)
    append_audit_event(
        settings.audit_log_path or (settings.state_dir / "audit.jsonl"),
        "VERIFY_COMPLETED", sid, {"status": result.status, "change_count": len(result.changes)},
    )
    _record_history(settings, result)
    _alert(settings, result)
    return result


def accept(root: Path, scan_id: str, settings: AppSettings) -> OperationResult:
    settings = settings
    baseline = _load_verified_baseline(settings)
    if baseline is None:
        _audit(settings, "ACCEPT_BLOCKED", scan_id, {"reason": "BASELINE_INVALID"})
        return OperationResult(
            operation="ACCEPT",
            success=False,
            root_path=str(root),
            completed_at=datetime.now(timezone.utc).isoformat(),
            message="baseline invalid, accept blocked",
            scan_id=scan_id,
        )
    snapshots, errors = _scan(root, settings)
    if errors:
        return OperationResult(
            operation="ACCEPT",
            success=False,
            root_path=str(root),
            completed_at=datetime.now(timezone.utc).isoformat(),
            message="filesystem errors, accept blocked",
            scan_id=scan_id,
        )
    new_baseline = build_baseline(root, snapshots)
    envelope = sign_baseline(new_baseline, settings.hmac_key)
    path = settings.baseline_path or (settings.state_dir / "baseline.json")
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(envelope), encoding="utf-8")
    tmp.replace(path)
    append_audit_event(
        settings.audit_log_path or (settings.state_dir / "audit.jsonl"),
        "ACCEPT", scan_id, {"status": "ACCEPTED"},
    )
    remote_mod.record_baseline(settings.state_dir)
    return OperationResult(
        operation="ACCEPT",
        success=True,
        root_path=str(root),
        completed_at=datetime.now(timezone.utc).isoformat(),
        message="baseline accepted",
        scan_id=scan_id,
    )
