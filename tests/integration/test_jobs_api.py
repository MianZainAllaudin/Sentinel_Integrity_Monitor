import base64
import os
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinel import jobs
from sentinel.api.main import app

API = "/api/v1"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_HMAC_KEY", base64.b64encode(os.urandom(32)).decode())
    monkeypatch.setenv("SENTINEL_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("SENTINEL_NO_DEFAULT_IGNORES", raising=False)
    folder = tmp_path / "proj"
    folder.mkdir()
    for i in range(4):
        (folder / f"f{i}.txt").write_text(f"data{i}", encoding="utf-8")
    jobs.manager.clear_finished()
    return TestClient(app), folder


def _wait(client, job_id, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        job = client.get(f"{API}/jobs/{job_id}").json()["data"]
        if job["status"] in (jobs.DONE, jobs.FAILED, jobs.CANCELLED):
            return job
        time.sleep(0.02)
    raise AssertionError("job did not finish")


def test_init_then_verify_jobs_report_progress_and_results(env):
    client, folder = env
    r = client.post(f"{API}/jobs", json={"kind": "init", "root_path": str(folder)})
    assert r.status_code == 200, r.text
    job = _wait(client, r.json()["data"]["id"])
    assert job["status"] == jobs.DONE and job["percent"] == 100
    assert job["files_total"] == 4 and job["files_done"] == 4

    (folder / "f0.txt").write_text("changed", encoding="utf-8")
    r = client.post(f"{API}/jobs", json={"kind": "verify", "root_path": str(folder)})
    job = _wait(client, r.json()["data"]["id"])
    assert job["status"] == jobs.DONE
    assert job["result"]["scan_status"] == "CHANGED"
    scan = client.get(f"{API}/scans/{job['result']['scan_id']}").json()["data"]
    assert [c["path"] for c in scan["changes"]] == ["f0.txt"]
    assert any(j["id"] == job["id"] for j in client.get(f"{API}/jobs").json()["data"]["jobs"])


def test_verify_job_requires_a_tracked_folder(env):
    client, folder = env
    r = client.post(f"{API}/jobs", json={"kind": "verify", "root_path": str(folder)})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "FOLDER_NOT_TRACKED"


def test_bad_kind_and_bad_path(env):
    client, folder = env
    assert client.post(f"{API}/jobs", json={"kind": "nope", "root_path": str(folder)}).status_code == 400
    r = client.post(f"{API}/jobs", json={"kind": "init", "root_path": str(folder / "missing")})
    assert r.json()["error"]["code"] == "INVALID_ROOT_PATH"


def test_large_folder_needs_confirmation_and_then_runs(env, monkeypatch):
    client, folder = env
    monkeypatch.setenv("SENTINEL_WARN_FILES", "2")
    r = client.post(f"{API}/jobs", json={"kind": "init", "root_path": str(folder)})
    assert r.status_code == 409
    err = r.json()["error"]
    assert err["code"] == "LARGE_FOLDER" and err["estimate"]["files"] == 4
    assert err["assessment"]["level"] == "warn"
    r = client.post(f"{API}/jobs", json={"kind": "init", "root_path": str(folder), "confirm_large": True})
    assert r.status_code == 200
    assert _wait(client, r.json()["data"]["id"])["status"] == jobs.DONE


def test_estimate_endpoint(env):
    client, folder = env
    r = client.post(f"{API}/estimate", json={"root_path": str(folder)})
    data = r.json()["data"]
    assert data["estimate"]["files"] == 4 and data["assessment"]["level"] == "ok"


def test_cancel_stops_a_running_job_and_writes_no_baseline(env, monkeypatch):
    client, folder = env
    from sentinel import application

    release = []
    real = application._scan

    def slow(root, settings, progress=None, cancel=None):
        while not release:
            if cancel and cancel():
                from sentinel.core.scanner import ScanCancelled
                raise ScanCancelled()
            time.sleep(0.01)
        return real(root, settings, progress, cancel)

    monkeypatch.setattr(application, "_scan", slow)
    r = client.post(f"{API}/jobs", json={"kind": "init", "root_path": str(folder)})
    job_id = r.json()["data"]["id"]
    dup = client.post(f"{API}/jobs", json={"kind": "init", "root_path": str(folder)})
    assert dup.status_code == 409 and dup.json()["error"]["code"] == "JOB_ALREADY_RUNNING"
    assert client.post(f"{API}/jobs/{job_id}/cancel").status_code == 200
    job = _wait(client, job_id)
    assert job["status"] == jobs.CANCELLED
    assert client.get(f"{API}/folders").json()["data"]["folders"] == []


def test_unknown_job_is_404_and_clear_removes_finished(env):
    client, folder = env
    assert client.get(f"{API}/jobs/nope").status_code == 404
    assert client.post(f"{API}/jobs/nope/cancel").status_code == 404
    r = client.post(f"{API}/jobs", json={"kind": "init", "root_path": str(folder)})
    _wait(client, r.json()["data"]["id"])
    assert client.delete(f"{API}/jobs").json()["data"]["removed"] >= 1
    assert client.get(f"{API}/jobs").json()["data"]["jobs"] == []


def test_estimate_subpath_and_ignore_rules_endpoints(env):
    client, folder = env
    (folder / "sub").mkdir()
    (folder / "sub" / "deep").mkdir()
    (folder / "sub" / "deep" / "z.txt").write_text("z", encoding="utf-8")
    r = client.post(f"{API}/estimate", json={"root_path": str(folder), "subpath": "sub", "max_dirs": 50})
    assert [d["path"] for d in r.json()["data"]["estimate"]["top_dirs"]] == ["sub/deep"]
    bad = client.post(f"{API}/estimate", json={"root_path": str(folder), "subpath": "../x"})
    assert bad.status_code == 400 and bad.json()["error"]["code"] == "INVALID_SUBPATH"

    r = client.post(f"{API}/ignore-rules", json={"root_path": str(folder), "folders": ["sub"]})
    assert r.json()["data"]["added"] == ["sub"]
    est = client.post(f"{API}/estimate", json={"root_path": str(folder)}).json()["data"]["estimate"]
    assert est["files"] == 5  # 4 original files + .sentinelignore, nothing from sub/
    bad = client.post(f"{API}/ignore-rules", json={"root_path": str(folder), "folders": ["../etc"]})
    assert bad.status_code == 400 and bad.json()["error"]["code"] == "INVALID_SUBPATH"
