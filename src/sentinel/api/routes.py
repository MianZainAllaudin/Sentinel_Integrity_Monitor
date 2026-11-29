from typing import Optional
from fastapi import APIRouter, HTTPException
from .fs_browse import BrowseError, list_directory
from .schemas import ScanStartRequest, ScanAcceptRequest, HealthResponse, JobStartRequest, EstimateRequest, IgnoreRulesRequest, AlertSettingsRequest, AlertTestRequest, RemoteRequest, KeyCreateRequest
from .services import (
    start_scan, accept_changes, get_status, init_baseline, list_scans as svc_list_scans,
    get_scan_by_id, clear_scans, list_folders, untrack,
    start_remote_job, key_status, key_create, get_alert_settings, save_alert_settings, send_test, check_now,
    estimate_folder, add_ignore, start_job, list_jobs, get_job, cancel_job, clear_jobs,
)

router = APIRouter(prefix="/api/v1")


@router.get("/health", response_model=HealthResponse)
def health():
    return HealthResponse(data={"status": "ok"})


@router.get("/status")
def status():
    return get_status()


@router.post("/scans")
def start_scan_endpoint(body: ScanStartRequest):
    result = start_scan(body.root_path)
    if not result.get("success", False):
        raise HTTPException(status_code=400, detail=result.get("error", {}))
    return result


@router.get("/scans")
def list_scans(folder_id: Optional[str] = None):
    return svc_list_scans(folder_id)


@router.delete("/scans")
def clear_scans_endpoint(folder_id: Optional[str] = None):
    return clear_scans(folder_id)


@router.get("/folders")
def folders():
    return list_folders()


@router.delete("/folders/{folder_id}")
def untrack_endpoint(folder_id: str):
    result = untrack(folder_id)
    if not result.get("success", False):
        raise HTTPException(status_code=404, detail=result.get("error", {}))
    return result


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str):
    scan = get_scan_by_id(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail={"code": "SCAN_NOT_FOUND", "message": "unknown scan_id"})
    return {"success": True, "data": scan}


@router.post("/baselines")
def init_endpoint(body: ScanStartRequest):
    result = init_baseline(body.root_path)
    if not result.get("success", False):
        raise HTTPException(status_code=400, detail=result.get("error", {"code": "INIT_FAILED", "message": "init failed"}))
    return result

@router.post("/accept")
def accept_endpoint(body: ScanAcceptRequest):
    result = accept_changes(body.scan_id, body.confirm)
    if not result.get("success", False):
        raise HTTPException(status_code=400, detail=result.get("error", {}))
    return result


@router.get("/fs/list")
def fs_list(path: Optional[str] = None):
    try:
        return {"success": True, "data": list_directory(path)}
    except BrowseError as exc:
        raise HTTPException(status_code=400, detail={"code": exc.code, "message": exc.message})


@router.post("/estimate")
def estimate_endpoint(body: EstimateRequest):
    result = estimate_folder(body.root_path, body.subpath, body.max_dirs)
    if not result.get("success", False):
        raise HTTPException(status_code=400, detail=result.get("error", {}))
    return result


@router.post("/jobs")
def start_job_endpoint(body: JobStartRequest):
    result = start_job(body.kind, body.root_path, body.confirm_large)
    if not result.get("success", False):
        err = result.get("error", {})
        code = err.get("code")
        status = 409 if code in ("LARGE_FOLDER", "JOB_ALREADY_RUNNING") else 400
        raise HTTPException(status_code=status, detail=err)
    return result


@router.get("/jobs")
def jobs_endpoint():
    return list_jobs()


@router.delete("/jobs")
def clear_jobs_endpoint():
    return clear_jobs()


@router.get("/jobs/{job_id}")
def job_endpoint(job_id: str):
    job = get_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail={"code": "JOB_NOT_FOUND", "message": "unknown job id"})
    return {"success": True, "data": job}


@router.post("/jobs/{job_id}/cancel")
def cancel_job_endpoint(job_id: str):
    job = cancel_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail={"code": "JOB_NOT_FOUND", "message": "unknown job id"})
    return {"success": True, "data": job}


@router.post("/ignore-rules")
def ignore_rules_endpoint(body: IgnoreRulesRequest):
    result = add_ignore(body.root_path, body.folders)
    if not result.get("success", False):
        raise HTTPException(status_code=400, detail=result.get("error", {}))
    return result


@router.get("/alerts")
def alerts_get():
    return get_alert_settings()


@router.put("/alerts")
def alerts_put(body: AlertSettingsRequest):
    result = save_alert_settings(body.discord_url, body.slack_url, body.poll_minutes)
    if not result.get("success", False):
        raise HTTPException(status_code=400, detail=result.get("error", {}))
    return result


@router.post("/alerts/test")
def alerts_test(body: AlertTestRequest):
    result = send_test(body.channel)
    if not result.get("success", False):
        raise HTTPException(status_code=400, detail=result.get("error", {}))
    return result


@router.post("/alerts/check-now")
def alerts_check_now():
    return check_now()


@router.post("/remotes")
def remotes_endpoint(body: RemoteRequest):
    result = start_remote_job(body.url, body.branch)
    if not result.get("success", False):
        err = result.get("error", {})
        raise HTTPException(status_code=409 if err.get("code") == "JOB_ALREADY_RUNNING" else 400, detail=err)
    return result


@router.get("/key")
def key_get():
    return key_status()


@router.post("/key")
def key_post(body: KeyCreateRequest):
    result = key_create(body.from_env, body.overwrite)
    if not result.get("success", False):
        err = result.get("error", {})
        raise HTTPException(status_code=409 if err.get("code") == "KEY_EXISTS" else 400, detail=err)
    return result
