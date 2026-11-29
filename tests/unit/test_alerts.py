import base64
import json
import os

import pytest

from sentinel import alerts, application
from sentinel.config.settings import AppSettings
from sentinel.reporting import webhook
from sentinel.security.audit_log import verify_audit_chain
from sentinel import tracking

DISCORD = "https://discord.com/api/webhooks/123456789/abcdefghijklmnopqrstuvwxyz"
SLACK = "https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXX"


@pytest.fixture()
def live(monkeypatch):
    monkeypatch.delenv("SENTINEL_DISABLE_ALERTS", raising=False)


def test_save_load_mask_and_clear(tmp_path):
    assert alerts.load_config(tmp_path)["urls"] == {}
    alerts.save_config(tmp_path, discord_url=DISCORD, slack_url=SLACK, poll_minutes=5)
    cfg = alerts.load_config(tmp_path)
    assert cfg["urls"] == {"discord": DISCORD, "slack": SLACK} and cfg["poll_minutes"] == 5
    view = alerts.public_view(tmp_path)
    assert DISCORD not in json.dumps(view) and SLACK not in json.dumps(view)
    assert view["channels"]["discord"]["masked"].endswith("wxyz") and view["channels"]["discord"]["configured"]
    alerts.save_config(tmp_path, discord_url="")                    # clear one, keep the rest
    assert list(alerts.load_config(tmp_path)["urls"]) == ["slack"]
    alerts.save_config(tmp_path, poll_minutes=None)                 # None = unchanged
    assert alerts.load_config(tmp_path)["poll_minutes"] == 5


def test_save_rejects_bad_values_and_writes_nothing(tmp_path):
    with pytest.raises(ValueError):
        alerts.save_config(tmp_path, discord_url="https://evil.example/x/yyyyyyyyyy")
    with pytest.raises(ValueError):
        alerts.save_config(tmp_path, poll_minutes=2)
    assert not (tmp_path / alerts.CONFIG_FILENAME).exists()


def test_env_overrides_file(tmp_path, monkeypatch):
    alerts.save_config(tmp_path, slack_url=SLACK)
    monkeypatch.setenv("SENTINEL_SLACK_WEBHOOK", "https://hooks.slack.com/services/T9/B9/ENVVALUE99")
    cfg = alerts.load_config(tmp_path)
    assert cfg["sources"]["slack"] == "env" and cfg["urls"]["slack"].endswith("ENVVALUE99")


def _setup(tmp_path, with_alerts=True):
    base = tmp_path / "base"
    root = tmp_path / "proj"
    root.mkdir()
    (root / "a.txt").write_text("one", encoding="utf-8")
    key = base64.b64decode(base64.b64encode(os.urandom(32)))
    settings = tracking.settings_for_root(AppSettings(state_dir=base, hmac_key=key), root)
    if with_alerts:
        alerts.save_config(base, discord_url=DISCORD)
    application.initialize(root, settings)
    return base, root, settings


def test_changed_scan_alerts_once_then_dedups_then_resets(tmp_path, live, monkeypatch):
    base, root, settings = _setup(tmp_path)
    sent = []
    monkeypatch.setattr(webhook, "_post_json", lambda url, payload, timeout: sent.append(payload) or 204)

    assert application.verify(root, settings).status == "CLEAN" and sent == []
    (root / "a.txt").write_text("two", encoding="utf-8")
    application.verify(root, settings)
    assert len(sent) == 1
    application.verify(root, settings)                       # same changes: no second alert
    assert len(sent) == 1
    (root / "b.txt").write_text("new", encoding="utf-8")     # a different set of changes
    application.verify(root, settings)
    assert len(sent) == 2
    application.accept(root, "s", settings)                  # state accepted -> CLEAN -> memory reset
    application.verify(root, settings)
    (root / "a.txt").write_text("three", encoding="utf-8")   # same path changes again later: alert again
    application.verify(root, settings)
    assert len(sent) == 3

    events = [json.loads(l)["event_type"] for l in (settings.state_dir / "audit.jsonl").read_text().splitlines()]
    assert events.count("ALERT_SENT") == 3
    assert verify_audit_chain(settings.state_dir / "audit.jsonl")["valid"]  # alerts keep the audit chain valid


def test_failed_delivery_is_audited_and_retried(tmp_path, live, monkeypatch):
    base, root, settings = _setup(tmp_path)
    calls = []

    def flaky(url, payload, timeout):
        calls.append(1)
        if len(calls) == 1:
            raise OSError("network down")
        return 204

    monkeypatch.setattr(webhook, "_post_json", flaky)
    (root / "a.txt").write_text("two", encoding="utf-8")
    application.verify(root, settings)
    application.verify(root, settings)          # not recorded as alerted, so it retries
    assert len(calls) == 2
    application.verify(root, settings)          # now delivered, deduplicated
    assert len(calls) == 2
    events = [json.loads(l) for l in (settings.state_dir / "audit.jsonl").read_text().splitlines()]
    failed = [e for e in events if e["event_type"] == "ALERT_FAILED"]
    assert len(failed) == 1 and DISCORD not in json.dumps(events)


def test_tampered_baseline_alerts(tmp_path, live, monkeypatch):
    base, root, settings = _setup(tmp_path)
    sent = []
    monkeypatch.setattr(webhook, "_post_json", lambda url, payload, timeout: sent.append(payload) or 204)
    path = settings.state_dir / "baseline.json"
    path.write_text(path.read_text().replace("a.txt", "z.txt"), encoding="utf-8")
    assert application.verify(root, settings).status == "BASELINE_INVALID"
    assert "possible tampering" in sent[0]["embeds"][0]["title"]


def test_no_alert_without_base_dir_or_when_disabled(tmp_path, live, monkeypatch):
    base, root, settings = _setup(tmp_path)
    monkeypatch.setattr(webhook, "_post_json", lambda *a: pytest.fail("must not post"))
    (root / "a.txt").write_text("two", encoding="utf-8")
    import dataclasses
    application.verify(root, dataclasses.replace(settings, alert_base_dir=None))   # --state-dir / tests
    monkeypatch.setenv("SENTINEL_DISABLE_ALERTS", "1")
    application.verify(root, settings)


def test_no_channels_configured_is_silent(tmp_path, live, monkeypatch):
    base, root, settings = _setup(tmp_path, with_alerts=False)
    monkeypatch.setattr(webhook, "_post_json", lambda *a: pytest.fail("must not post"))
    (root / "a.txt").write_text("two", encoding="utf-8")
    assert application.verify(root, settings).status == "CHANGED"
