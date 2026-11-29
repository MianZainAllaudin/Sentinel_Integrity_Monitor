import pytest


@pytest.fixture(autouse=True)
def _no_real_alerts(monkeypatch):
    """A test run must never post to a real Discord or Slack webhook."""
    monkeypatch.setenv("SENTINEL_DISABLE_ALERTS", "1")
    monkeypatch.delenv("SENTINEL_DISCORD_WEBHOOK", raising=False)
    monkeypatch.delenv("SENTINEL_SLACK_WEBHOOK", raising=False)
