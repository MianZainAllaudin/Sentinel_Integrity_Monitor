import urllib.error

import pytest

from sentinel.core.models import ChangeRecord, ScanResult
from sentinel.reporting import webhook

DISCORD = "https://discord.com/api/webhooks/123456789/abcdefghijklmnopqrstuvwxyz"
SLACK = "https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXX"


def _result(changes=None, status="CHANGED", root="C:/proj", errors=None):
    changes = changes or []
    return ScanResult(
        schema_version=1, scan_id="scan-1", root_path=root,
        started_at="2026-11-29T10:00:00+00:00", completed_at="2026-11-29T10:00:05+00:00", status=status,
        summary={"added": 0, "modified": len(changes), "deleted": 0, "moved": 0, "errors": 0},
        changes=changes, errors=errors or [],
    )


def _change(path, severity="LOW", status="MODIFIED"):
    return ChangeRecord(
        path=path, status=status, severity=severity, reason="hash changed", old_path=None,
        new_path=path, old_sha256=None, new_sha256=None, old_size_bytes=None, new_size_bytes=None,
    )


@pytest.mark.parametrize("provider,url", [("discord", DISCORD), ("slack", SLACK)])
def test_valid_urls_are_accepted(provider, url):
    assert webhook.validate_webhook_url(provider, url) is None


@pytest.mark.parametrize("provider,url", [
    ("discord", "http://discord.com/api/webhooks/123456789/abcdefghij"),       # not https
    ("discord", "https://evil.example/api/webhooks/123456789/abcdefghij"),     # wrong host
    ("discord", "https://discord.com.evil.example/api/webhooks/1/abcdefghij"), # look-alike host
    ("discord", "https://user:pw@discord.com/api/webhooks/123456789/abcdef"),  # credentials
    ("discord", "https://discord.com:8443/api/webhooks/123456789/abcdef"),     # custom port
    ("slack", "https://127.0.0.1/services/T000/B000/XXXXXXXXXXXX"),            # internal address
    ("slack", DISCORD),                                                        # wrong provider
    ("discord", "https://discord.com/"),                                       # incomplete
    ("teams", DISCORD),                                                        # unknown provider
])
def test_bad_urls_are_rejected(provider, url):
    assert webhook.validate_webhook_url(provider, url)


def test_discord_payload_shape_and_mention_safety():
    changes = [_change("@everyone/`evil`\n.txt", "HIGH"), _change("a.txt")]
    payload = webhook.build_payload("discord", _result(changes))
    embed = payload["embeds"][0]
    assert payload["allowed_mentions"] == {"parse": []}
    assert "1 HIGH" in embed["title"] and "2 changes" in embed["title"]
    assert "@everyone" not in embed["description"] and "evil'" in embed["description"]
    assert embed["description"].count("```") == 2  # file names cannot break the code block
    assert embed["color"] == 0xCA8A04


def test_slack_payload_escapes_markup():
    payload = webhook.build_payload("slack", _result([_change("<!channel>&x.txt")]))
    assert "<!channel>" not in payload["text"]
    assert "&lt;!channel&gt;&amp;x.txt" in payload["text"]


def test_long_change_list_is_truncated():
    payload = webhook.build_payload("slack", _result([_change(f"f{i}.txt") for i in range(25)]))
    assert "f9.txt" in payload["text"] and "f10.txt" not in payload["text"]
    assert "and 15 more" in payload["text"]
    assert len(payload["text"]) < 4000


def test_baseline_invalid_is_worded_as_tampering():
    payload = webhook.build_payload("discord", _result(status="BASELINE_INVALID"))
    assert "possible tampering" in payload["embeds"][0]["title"]
    assert payload["embeds"][0]["color"] == 0xDC2626


def test_send_success_and_failures(monkeypatch):
    seen = {}
    monkeypatch.setattr(webhook, "_post_json", lambda url, payload, timeout: seen.update(url=url) or 204)
    ok = webhook.send_webhook_alert(_result([_change("a")]), "discord", DISCORD)
    assert ok["success"] and ok["code"] == "WEBHOOK_SENT" and seen["url"] == DISCORD

    def http_error(url, payload, timeout):
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)

    monkeypatch.setattr(webhook, "_post_json", http_error)
    bad = webhook.send_webhook_alert(_result(), "slack", SLACK)
    assert not bad["success"] and bad["code"] == "WEBHOOK_DELIVERY_FAILED" and "404" in bad["message"]

    def boom(url, payload, timeout):
        raise OSError(f"cannot reach {url}")

    monkeypatch.setattr(webhook, "_post_json", boom)
    res = webhook.send_webhook_alert(_result(), "discord", DISCORD)
    assert not res["success"] and DISCORD not in res["message"] and "[webhook]" in res["message"]


def test_rejected_url_is_never_posted(monkeypatch):
    monkeypatch.setattr(webhook, "_post_json", lambda *a: pytest.fail("must not post"))
    res = webhook.send_webhook_alert(_result(), "discord", "https://127.0.0.1/api/webhooks/123456789/abc")
    assert res["code"] == "WEBHOOK_URL_REJECTED"


def test_missing_url_and_test_alert(monkeypatch):
    assert webhook.send_test_alert("slack", "")["code"] == "WEBHOOK_NOT_CONFIGURED"
    sent = []
    monkeypatch.setattr(webhook, "_post_json", lambda url, payload, timeout: sent.append(payload) or 200)
    assert webhook.send_test_alert("discord", DISCORD)["success"]
    assert "test alert" in sent[0]["content"]


def test_post_json_builds_a_json_post_with_a_custom_user_agent(monkeypatch):
    """Discord rejects the default Python user agent, so ours must be custom."""
    import json as _json

    captured = {}

    class FakeResponse:
        status = 204

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(request, timeout):
        captured.update(request=request, timeout=timeout)
        return FakeResponse()

    monkeypatch.setattr(webhook.urllib.request, "urlopen", fake_urlopen)
    assert webhook._post_json(DISCORD, {"content": "hi"}, 5.0) == 204
    req = captured["request"]
    assert req.get_method() == "POST" and req.full_url == DISCORD and captured["timeout"] == 5.0
    assert req.get_header("Content-type") == "application/json"
    assert "python" not in req.get_header("User-agent").lower()
    assert _json.loads(req.data) == {"content": "hi"}
