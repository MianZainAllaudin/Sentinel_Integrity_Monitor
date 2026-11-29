import base64
import os
import shutil
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from sentinel import jobs
from sentinel.api.main import app

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
API = "/api/v1"


def git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=T", "-c", "user.email=t@e.com", "-c", "commit.gpgsign=false", *args],
                   cwd=cwd, check=True, capture_output=True)


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_HMAC_KEY", base64.b64encode(os.urandom(32)).decode())
    monkeypatch.setenv("SENTINEL_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("SENTINEL_ALLOW_FILE_REMOTES", "1")
    work, bare = tmp_path / "work", tmp_path / "r.git"
    work.mkdir()
    git(work, "init", "-q")
    git(work, "checkout", "-q", "-b", "main")
    (work / "a.txt").write_text("one", encoding="utf-8")
    git(work, "add", "-A")
    git(work, "commit", "-q", "-m", "c1")
    git(tmp_path, "init", "-q", "--bare", str(bare))
    git(bare, "symbolic-ref", "HEAD", "refs/heads/main")
    git(work, "remote", "add", "origin", str(bare))
    git(work, "push", "-q", "origin", "main")
    jobs.manager.clear_finished()
    return TestClient(app), work, bare.as_uri()


def wait(client, job_id):
    end = time.time() + 20
    while time.time() < end:
        job = client.get(f"{API}/jobs/{job_id}").json()["data"]
        if job["status"] in (jobs.DONE, jobs.FAILED, jobs.CANCELLED):
            return job
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def test_remote_clone_list_verify_and_detect_change(env):
    client, work, url = env
    r = client.post(f"{API}/remotes", json={"url": url, "branch": "main"})
    assert r.status_code == 200, r.text
    job = wait(client, r.json()["data"]["id"])
    assert job["status"] == jobs.DONE and job["result"]["success"] is True

    folder = client.get(f"{API}/folders").json()["data"]["folders"][0]
    assert folder["remote"]["url"] == url and folder["remote"]["branch"] == "main"
    assert folder["remote"]["baseline_commit"] == folder["remote"]["latest_commit"]

    v = client.post(f"{API}/jobs", json={"kind": "verify", "root_path": folder["root_path"]}).json()["data"]
    assert wait(client, v["id"])["result"]["scan_status"] == "CLEAN"

    (work / "a.txt").write_text("two", encoding="utf-8")
    git(work, "add", "-A")
    git(work, "commit", "-q", "-m", "c2")
    git(work, "push", "-q", "origin", "main")
    v = client.post(f"{API}/jobs", json={"kind": "verify", "root_path": folder["root_path"]}).json()["data"]
    assert wait(client, v["id"])["result"]["scan_status"] == "CHANGED"
    folder = client.get(f"{API}/folders").json()["data"]["folders"][0]
    assert folder["remote"]["baseline_commit"] != folder["remote"]["latest_commit"]

    # Re-baseline through the normal init job accepts the new commit.
    i = client.post(f"{API}/jobs", json={"kind": "init", "root_path": folder["root_path"]}).json()["data"]
    assert wait(client, i["id"])["result"]["success"] is True
    folder = client.get(f"{API}/folders").json()["data"]["folders"][0]
    assert folder["remote"]["baseline_commit"] == folder["remote"]["latest_commit"]


def test_bad_remote_requests_are_rejected(env, monkeypatch):
    client, _, _ = env
    monkeypatch.delenv("SENTINEL_ALLOW_FILE_REMOTES")
    r = client.post(f"{API}/remotes", json={"url": "git@github.com:o/r.git"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "INVALID_REMOTE_URL"
    r = client.post(f"{API}/remotes", json={"url": "https://github.com/o/r", "branch": "-x"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "INVALID_BRANCH"


def test_failed_clone_reports_and_leaves_nothing_tracked(env, tmp_path):
    client, _, _ = env
    r = client.post(f"{API}/remotes", json={"url": (tmp_path / "missing.git").as_uri()})
    job = wait(client, r.json()["data"]["id"])
    assert job["result"]["success"] is False
    assert client.get(f"{API}/folders").json()["data"]["folders"] == []
