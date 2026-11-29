"""Alert settings, de-duplication and dispatch for finished scans.

Configuration lives in ``<state base>/alerts.json`` (outside every monitored folder and
outside the repository). The environment variables ``SENTINEL_DISCORD_WEBHOOK`` and
``SENTINEL_SLACK_WEBHOOK`` take priority over the file. Webhook URLs are secrets and
are only ever shown masked.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from . import remote as remote_mod
from .core.models import ScanResult
from .reporting.webhook import PROVIDERS, send_webhook_alert, send_test_alert, validate_webhook_url

CONFIG_FILENAME = "alerts.json"
STATE_FILENAME = "alert_state.json"
ENV_VARS = {"discord": "SENTINEL_DISCORD_WEBHOOK", "slack": "SENTINEL_SLACK_WEBHOOK"}
POLL_CHOICES = (0, 1, 5, 15, 30, 60, 360, 720, 1440)  # minutes; 1440 = once a day
NOTIFY_STATUSES = ("CHANGED", "BASELINE_INVALID", "ERROR")


def _read_json(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_json(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)  # best effort; has no effect on Windows
    except OSError:
        pass
    os.replace(tmp, path)


def load_config(base: Path) -> Dict[str, Any]:
    """Return ``{"urls": {provider: url}, "sources": {provider: "env"|"file"}, "poll_minutes": int}``."""
    saved = _read_json(Path(base) / CONFIG_FILENAME)
    urls: Dict[str, str] = {}
    sources: Dict[str, str] = {}
    for provider in PROVIDERS:
        env_value = os.getenv(ENV_VARS[provider], "").strip()
        file_value = str(saved.get(f"{provider}_url") or "").strip()
        if env_value:
            urls[provider], sources[provider] = env_value, "env"
        elif file_value:
            urls[provider], sources[provider] = file_value, "file"
    poll = saved.get("poll_minutes", 0)
    return {"urls": urls, "sources": sources, "poll_minutes": poll if poll in POLL_CHOICES else 0}


def save_config(
    base: Path,
    discord_url: Optional[str] = None,
    slack_url: Optional[str] = None,
    poll_minutes: Optional[int] = None,
) -> None:
    """Update the saved settings. ``None`` leaves a value unchanged and ``""`` clears it.

    Raises ValueError for a rejected URL or an unsupported poll interval.
    """
    path = Path(base) / CONFIG_FILENAME
    data = _read_json(path)
    for provider, value in (("discord", discord_url), ("slack", slack_url)):
        if value is None:
            continue
        value = value.strip()
        if value:
            problem = validate_webhook_url(provider, value)
            if problem:
                raise ValueError(f"{provider}: {problem}")
            data[f"{provider}_url"] = value
        else:
            data.pop(f"{provider}_url", None)
    if poll_minutes is not None:
        if poll_minutes not in POLL_CHOICES:
            raise ValueError(f"poll_minutes must be one of {list(POLL_CHOICES)}")
        data["poll_minutes"] = poll_minutes
    _write_json(path, data)


def mask_url(url: str) -> str:
    """Show enough of a webhook URL to recognise it without revealing the secret."""
    parsed = urlparse(url)
    parts = [p for p in parsed.path.split("/") if p]
    head = parts[0] if parts else ""
    return f"{parsed.scheme}://{parsed.hostname}/{head}/••••{url[-4:]}"


def public_view(base: Path) -> Dict[str, Any]:
    """Settings as shown to the dashboard: URLs masked, never returned in full."""
    cfg = load_config(base)
    channels = {}
    for provider in PROVIDERS:
        url = cfg["urls"].get(provider)
        channels[provider] = {
            "configured": bool(url),
            "masked": mask_url(url) if url else "",
            "source": cfg["sources"].get(provider),
        }
    return {"channels": channels, "poll_minutes": cfg["poll_minutes"], "poll_choices": list(POLL_CHOICES)}


def send_test(base: Path, provider: str) -> dict:
    url = load_config(base)["urls"].get(provider, "")
    return send_test_alert(provider, url)


def _signature(result: ScanResult) -> str:
    items = sorted((str(getattr(c.status, "value", c.status)), c.path, c.old_path or "") for c in result.changes)
    errors = sorted(e.code for e in result.errors)
    raw = json.dumps([str(getattr(result.status, "value", result.status)), items, errors])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def notify_scan(settings: Any, result: ScanResult) -> List[Dict[str, str]]:
    """Alert the configured channels about *result*; returns one record per attempt.

    Does nothing unless ``settings.alert_base_dir`` is set (per-folder dashboard and CLI
    runs set it; tests and ``--state-dir`` runs do not), or when
    ``SENTINEL_DISABLE_ALERTS`` is set. A scan is alerted once per distinct set of
    changes; a CLEAN scan resets that memory, and a failed delivery is retried next time.
    """
    if os.getenv("SENTINEL_DISABLE_ALERTS", "").strip().lower() in ("1", "true", "yes"):
        return []
    base = getattr(settings, "alert_base_dir", None)
    if base is None:
        return []
    state_file = Path(settings.state_dir) / STATE_FILENAME
    status = str(getattr(result.status, "value", result.status))
    if status == "CLEAN":
        try:
            state_file.unlink()
        except OSError:
            pass
        return []
    if status not in NOTIFY_STATUSES:
        return []
    urls = load_config(base)["urls"]
    if not urls:
        return []
    signature = _signature(result)
    if _read_json(state_file).get("signature") == signature:
        return []  # already alerted for exactly this set of changes
    records: List[Dict[str, str]] = []
    for provider, url in urls.items():
        outcome = send_webhook_alert(result, provider, url, label=remote_mod.label(Path(settings.state_dir)))
        records.append({"channel": provider, "success": outcome["success"], "code": outcome["code"], "message": outcome["message"]})
    if any(r["success"] for r in records):
        try:
            _write_json(state_file, {"signature": signature})
        except OSError:
            pass
    return records
