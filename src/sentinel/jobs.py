"""In-memory background jobs (init / verify) with live progress for the dashboard.

Jobs are a progress view only. Results are still written to each folder's own state
(baseline, audit log, history), so nothing is lost when the server restarts.
"""

from __future__ import annotations

import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .core.scanner import ScanCancelled

QUEUED, COUNTING, RUNNING, DONE, FAILED, CANCELLED = (
    "QUEUED", "COUNTING", "RUNNING", "DONE", "FAILED", "CANCELLED",
)
ACTIVE = (QUEUED, COUNTING, RUNNING)
MAX_KEPT = 100


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def root_key(root: Path) -> str:
    key = Path(root).expanduser().resolve().as_posix()
    return key.lower() if os.name == "nt" else key


class Job:
    """One background operation. Update methods are called from the worker thread."""

    def __init__(self, kind: str, root_path: str) -> None:
        self.id = str(uuid.uuid4())
        self.kind = kind
        self.root_path = root_path
        self.status = QUEUED
        self.phase = "Waiting to start"
        self.files_total = 0
        self.files_done = 0
        self.bytes_total = 0
        self.bytes_done = 0
        self.current_path = ""
        self.created_at = _now()
        self.started_at: Optional[str] = None
        self.finished_at: Optional[str] = None
        self.message = ""
        self.result: Optional[Dict[str, Any]] = None
        self._cancel = threading.Event()
        self._lock = threading.Lock()

    # --- worker-side helpers -------------------------------------------------
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def set_phase(self, status: str, phase: str) -> None:
        with self._lock:
            self.status = status
            self.phase = phase

    def set_totals(self, files: int, size: int) -> None:
        with self._lock:
            self.files_total = files
            self.bytes_total = size

    def on_progress(self, files_done: int, bytes_done: int, rel_path: str) -> None:
        with self._lock:
            self.files_done = files_done
            self.bytes_done = bytes_done
            self.current_path = rel_path

    # --- reporting -----------------------------------------------------------
    def percent(self) -> Optional[int]:
        if self.status == DONE:
            return 100
        if self.status in (QUEUED, COUNTING):
            return 0 if self.status == QUEUED else None  # None = indeterminate
        if self.bytes_total > 0:
            return min(99, int(self.bytes_done * 100 / self.bytes_total))
        if self.files_total > 0:
            return min(99, int(self.files_done * 100 / self.files_total))
        return None

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "id": self.id,
                "kind": self.kind,
                "root_path": self.root_path,
                "status": self.status,
                "phase": self.phase,
                "percent": self.percent(),
                "files_done": self.files_done,
                "files_total": self.files_total,
                "bytes_done": self.bytes_done,
                "bytes_total": self.bytes_total,
                "current_path": self.current_path,
                "created_at": self.created_at,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "message": self.message,
                "result": self.result,
            }


class JobManager:
    def __init__(self, max_workers: int = 2) -> None:
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="sentinel-job")
        self._jobs: Dict[str, Job] = {}
        self._order: List[str] = []
        self._lock = threading.Lock()

    def active_for(self, root: Path) -> Optional[Job]:
        key = root_key(root)
        with self._lock:
            for job in self._jobs.values():
                if job.status in ACTIVE and root_key(Path(job.root_path)) == key:
                    return job
        return None

    def submit(self, kind: str, root: Path, runner: Callable[[Job], Dict[str, Any]]) -> Job:
        job = Job(kind, Path(root).expanduser().resolve().as_posix())
        with self._lock:
            self._jobs[job.id] = job
            self._order.append(job.id)
            self._trim()
        self._pool.submit(self._run, job, runner)
        return job

    def _trim(self) -> None:
        while len(self._order) > MAX_KEPT:
            for jid in self._order:
                if self._jobs[jid].status not in ACTIVE:
                    self._order.remove(jid)
                    del self._jobs[jid]
                    break
            else:
                return

    def _run(self, job: Job, runner: Callable[[Job], Dict[str, Any]]) -> None:
        if job.cancelled():
            self._finish(job, CANCELLED, "Cancelled before it started.")
            return
        job.started_at = _now()
        try:
            result = runner(job)
            job.result = result
            self._finish(job, DONE, result.get("message", "Finished."))
        except ScanCancelled:
            self._finish(job, CANCELLED, "Cancelled. Nothing was written.")
        except Exception as exc:  # a failed job must never take the server down
            self._finish(job, FAILED, f"{type(exc).__name__}: {exc}")

    @staticmethod
    def _finish(job: Job, status: str, message: str) -> None:
        with job._lock:
            job.status = status
            job.message = message
            job.phase = {DONE: "Finished", CANCELLED: "Cancelled", FAILED: "Failed"}[status]
            job.finished_at = _now()

    def get(self, job_id: str) -> Optional[Job]:
        with self._lock:
            return self._jobs.get(job_id)

    def list(self) -> List[Dict[str, Any]]:
        with self._lock:
            jobs = [self._jobs[j] for j in reversed(self._order)]
        return [j.to_dict() for j in jobs]

    def cancel(self, job_id: str) -> Optional[Job]:
        job = self.get(job_id)
        if job is not None and job.status in ACTIVE:
            job._cancel.set()
        return job

    def clear_finished(self) -> int:
        with self._lock:
            done = [j for j in self._order if self._jobs[j].status not in ACTIVE]
            for jid in done:
                self._order.remove(jid)
                del self._jobs[jid]
        return len(done)


manager = JobManager()
