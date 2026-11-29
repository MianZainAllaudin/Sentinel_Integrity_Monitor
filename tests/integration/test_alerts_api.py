import base64
import os
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinel import jobs
from sentinel.api import poller as poller_mod
from sentinel.api.main import app
from sentinel.api.poller import Poller
from sentinel.reporting import webhook

API = "/api/v1"
DISCORD = "https://discord.com/api/webhooks/123456789/abcdefghijklmnopqrstuvwxyz"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_HMAC_KEY", base64.b64encode(os.urandom(32)).decode())
    monkeypatch.setenv("SENTINEL_STATE_DIR", str(tmp_path / "state"))
    folder = tmp_path / "proj"
    folder.mkdir()
    (folder / "a.txt").write_text("one", encoding="utf-8")
    jobs.manager.clear_finished()
    return TestClient(app), folder


def _wait_idle(client, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        if all(j["status"] not in jobs.ACTIVE for j in client.get(f"{API}/jobs").json()["data"]["jobs"]):
            return
        time.sleep(0.02)
    raise AssertionError("jobs did not finish")


def test_settings_roundtrip_never_returns_the_full_url(env):
    client, _ = env
    r = client.get(f"{API}/alerts").json()["data"]
    assert r["channels"]["discord"]["configured"] is False and r["poll_minutes"] == 0
    r = client.put(f"{API}/alerts", json={"discord_url": DISCORD, "poll_minutes": 5})
    assert r.status_code == 200
    assert DISCORD not in r.text and r.json()["data"]["channels"]["discord"]["configured"]
    assert r.json()["data"]["poll_minutes"] == 5
    r = client.put(f"{API}/alerts", json={"discord_url": ""})
    assert r.json()["data"]["channels"]["discord"]["configured"] is False
    assert r.json()["data"]["poll_minutes"] == 5  # untouched


def test_bad_settings_are_rejected(env):
    client, _ = env
    r = client.put(f"{API}/alerts", json={"slack_url": "https://evil.example/services/a/b/cccccccc"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "INVALID_ALERT_SETTINGS"
    assert client.put(f"{API}/alerts", json={"poll_minutes": 2}).status_code == 400


def test_test_alert_endpoint(env, monkeypatch):
    client, _ = env
    r = client.post(f"{API}/alerts/test", json={"channel": "discord"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "WEBHOOK_NOT_CONFIGURED"
    client.put(f"{API}/alerts", json={"discord_url": DISCORD})
    sent = []
    monkeypatch.setattr(webhook, "_post_json", lambda url, payload, timeout: sent.append(url) or 204)
    assert client.post(f"{API}/alerts/test", json={"channel": "discord"}).json()["success"] is True
    assert sent == [DISCORD]
    assert client.post(f"{API}/alerts/test", json={"channel": "teams"}).status_code == 400


def test_check_now_verifies_tracked_folders_and_alerts_on_change(env, monkeypatch):
    client, folder = env
    monkeypatch.delenv("SENTINEL_DISABLE_ALERTS", raising=False)
    sent = []
    monkeypatch.setattr(webhook, "_post_json", lambda url, payload, timeout: sent.append(payload) or 204)
    client.post(f"{API}/jobs", json={"kind": "init", "root_path": str(folder)})
    _wait_idle(client)
    client.put(f"{API}/alerts", json={"discord_url": DISCORD})

    assert client.post(f"{API}/alerts/check-now").json()["data"]["jobs_started"] == 1
    _wait_idle(client)
    assert sent == []                                   # clean folder: silent

    (folder / "a.txt").write_text("tampered", encoding="utf-8")
    assert client.post(f"{API}/alerts/check-now").json()["data"]["jobs_started"] == 1
    _wait_idle(client)
    assert len(sent) == 1 and "a.txt" in sent[0]["embeds"][0]["description"]
    client.post(f"{API}/alerts/check-now")
    _wait_idle(client)
    assert len(sent) == 1                               # unchanged problem is not re-sent


def test_poller_respects_the_interval_and_survives_restarts(env, monkeypatch):
    client, folder = env
    p = Poller(tick=0.01)
    calls = []
    monkeypatch.setattr(p, "run_cycle", lambda: calls.append(1) or 0)
    assert p.maybe_cycle() == 0 and calls == []          # interval 0 = off
    client.put(f"{API}/alerts", json={"poll_minutes": 1440})
    p.maybe_cycle()
    assert calls == [1]                                  # never ran before: due now
    base = Path(os.environ["SENTINEL_STATE_DIR"])
    poller_mod._write_last_epoch(base, time.time())      # a cycle just ran...
    Poller(tick=0.01).maybe_cycle()                      # ...and a "restarted" poller must not rerun
    p.maybe_cycle()
    assert calls == [1]
    poller_mod._write_last_epoch(base, time.time() - 24 * 3600 - 5)   # overdue by a day
    p.maybe_cycle()
    assert calls == [1, 1]


def test_next_cycle_is_reported(env):
    client, _ = env
    assert client.get(f"{API}/alerts").json()["data"]["next_cycle_at"] is None
    client.put(f"{API}/alerts", json={"poll_minutes": 1440})
    assert client.get(f"{API}/alerts").json()["data"]["next_cycle_at"] is not None
    base = Path(os.environ["SENTINEL_STATE_DIR"])
    poller_mod._write_last_epoch(base, 1_800_000_000)
    data = client.get(f"{API}/alerts").json()["data"]
    assert data["next_cycle_at"].startswith("2027-01-16")       # last + 24h
    assert data["last_cycle_at"].startswith("2027-01-15")


def test_daily_cycle_alerts_on_deleted_baseline_and_missing_folder(env, monkeypatch):
    client, folder = env
    monkeypatch.delenv("SENTINEL_DISABLE_ALERTS", raising=False)
    sent = []
    monkeypatch.setattr(webhook, "_post_json", lambda url, payload, timeout: sent.append(payload) or 204)
    other = folder.parent / "other"
    other.mkdir()
    (other / "x.txt").write_text("x", encoding="utf-8")
    for f in (folder, other):
        client.post(f"{API}/jobs", json={"kind": "init", "root_path": str(f)})
        _wait_idle(client)
    client.put(f"{API}/alerts", json={"discord_url": DISCORD})

    from sentinel import tracking
    base = Path(os.environ["SENTINEL_STATE_DIR"])
    (tracking.state_dir_for(base, folder) / "baseline.json").unlink()        # attacker deletes a baseline
    import shutil
    shutil.rmtree(other)                                                      # ...and a folder vanishes

    poller_mod.poller.run_cycle()
    _wait_idle(client)
    titles = sorted(p["embeds"][0]["title"] for p in sent)
    assert len(titles) == 2
    assert titles[0] == "Sentinel: Baseline rejected - possible tampering"
    assert titles[1].startswith("Sentinel: Scan finished with errors")


def test_poller_thread_starts_and_stops():
    p = Poller(tick=0.01)
    p.start()
    assert p.running
    p.stop()
    time.sleep(0.1)
    assert not p.running
