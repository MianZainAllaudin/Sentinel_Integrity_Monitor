"""Discord and Slack incoming-webhook alerts for Sentinel scan results.

Security notes:
* Only HTTPS URLs on the official Discord and Slack webhook hosts are accepted, so a
  stored URL cannot be turned into a request to an internal service.
* The webhook URL is a secret: it never appears in return values, logs or audit data.
* File names come from the monitored folder and are untrusted, so they are neutralised
  (no mentions, no markdown or mrkdwn injection).
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from ..core.models import ScanResult

ALLOWED_HOSTS = {
    "discord": ("discord.com", "discordapp.com", "canary.discord.com", "ptb.discord.com"),
    "slack": ("hooks.slack.com",),
}
PROVIDERS = tuple(ALLOWED_HOSTS)
MAX_LISTED_CHANGES = 10
_COLORS = {"CHANGED": 0xCA8A04, "BASELINE_INVALID": 0xDC2626, "ERROR": 0x4F46E5, "CLEAN": 0x16A34A}
_TITLES = {
    "CHANGED": "Files changed",
    "BASELINE_INVALID": "Baseline rejected - possible tampering",
    "ERROR": "Scan finished with errors",
    "CLEAN": "No changes",
}


def _val(value: Any) -> str:
    return str(getattr(value, "value", value))


def validate_webhook_url(provider: str, url: str) -> Optional[str]:
    """Return an error message when *url* is not an acceptable *provider* webhook, else None."""
    if provider not in ALLOWED_HOSTS:
        return f"unknown provider {provider!r}"
    try:
        parsed = urlparse(url.strip())
    except ValueError:
        return "not a valid URL"
    if parsed.scheme != "https":
        return "webhook URL must start with https://"
    if parsed.username or parsed.password or parsed.port not in (None, 443):
        return "webhook URL must not contain credentials or a custom port"
    if (parsed.hostname or "").lower() not in ALLOWED_HOSTS[provider]:
        return f"not a {provider} webhook host (expected {' or '.join(ALLOWED_HOSTS[provider])})"
    if len(parsed.path.strip("/")) < 8:
        return "webhook URL is incomplete"
    return None


def _plain(text: str, limit: int = 160) -> str:
    """Make an untrusted file name safe for chat: no control chars, backticks or markup."""
    text = re.sub(r"[\x00-\x1f\x7f]", "?", text)
    text = text.replace("`", "'").replace("@", "(at)")
    return text if len(text) <= limit else text[: limit - 1] + "..."


def _slack_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _summary_line(summary: Dict[str, Any]) -> str:
    return (
        f"added {summary.get('added', 0)} | modified {summary.get('modified', 0)} | "
        f"deleted {summary.get('deleted', 0)} | moved {summary.get('moved', 0)} | "
        f"errors {summary.get('errors', 0)}"
    )


def _change_lines(result: ScanResult) -> List[str]:
    rows = []
    for change in result.changes[:MAX_LISTED_CHANGES]:
        rows.append(f"[{_val(change.severity)}] {_val(change.status)} {_plain(change.path)}")
    extra = len(result.changes) - MAX_LISTED_CHANGES
    if extra > 0:
        rows.append(f"... and {extra} more (see the dashboard History tab)")
    return rows


def build_payload(provider: str, result: ScanResult, label: Optional[str] = None) -> Dict[str, Any]:
    """Build the JSON body for a Discord or Slack webhook describing *result*."""
    status = _val(result.status)
    high = sum(1 for c in result.changes if _val(c.severity) == "HIGH")
    title = f"Sentinel: {_TITLES.get(status, status)}"
    if result.changes:
        title += f" ({len(result.changes)} change{'s' if len(result.changes) != 1 else ''}" + (f", {high} HIGH)" if high else ")")
    folder = _plain(label or str(result.root_path), 200)
    lines = _change_lines(result)
    when = result.completed_at or datetime.now(timezone.utc).isoformat()

    if provider == "discord":
        body = f"**Folder:** {folder}\n{_summary_line(result.summary or {})}"
        if lines:
            body += "\n```\n" + "\n".join(lines) + "\n```"
        return {
            "username": "Sentinel",
            "allowed_mentions": {"parse": []},
            "embeds": [{
                "title": title[:250],
                "description": body[:3900],
                "color": _COLORS.get(status, 0x6B7280),
                "footer": {"text": f"scan {result.scan_id}"},
                "timestamp": when if "T" in when else None,
            }],
        }
    if provider == "slack":
        text = f"*{_slack_escape(title)}*\nFolder: `{_slack_escape(folder)}`\n{_summary_line(result.summary or {})}"
        if lines:
            text += "\n```\n" + _slack_escape("\n".join(lines)) + "\n```"
        text += f"\n_scan {_slack_escape(str(result.scan_id))}_"
        return {"text": text[:3900]}
    raise ValueError(f"unknown provider {provider!r}")


def _post_json(url: str, payload: Dict[str, Any], timeout: float) -> int:
    """POST *payload* as JSON and return the HTTP status code (raises on network errors)."""
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "Sentinel-Integrity-Monitor"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec - host allowlisted above
        return int(response.status)


def _clean_error(exc: Exception, url: str) -> str:
    text = f"{type(exc).__name__}: {exc}"
    return text.replace(url, "[webhook]")[:200]


def _deliver(provider: str, webhook_url: str, payload: Dict[str, Any], timeout: float) -> dict:
    problem = validate_webhook_url(provider, webhook_url)
    if problem:
        return {"success": False, "code": "WEBHOOK_URL_REJECTED", "message": problem}
    try:
        status = _post_json(webhook_url.strip(), payload, timeout)
    except urllib.error.HTTPError as exc:
        return {"success": False, "code": "WEBHOOK_DELIVERY_FAILED", "message": f"{provider} answered HTTP {exc.code}"}
    except Exception as exc:  # network down, timeout, TLS problem...
        return {"success": False, "code": "WEBHOOK_DELIVERY_FAILED", "message": _clean_error(exc, webhook_url)}
    if 200 <= status < 300:
        return {"success": True, "code": "WEBHOOK_SENT", "message": f"{provider} accepted the alert"}
    return {"success": False, "code": "WEBHOOK_DELIVERY_FAILED", "message": f"{provider} answered HTTP {status}"}


def send_webhook_alert(
    result: ScanResult,
    provider: str,
    webhook_url: str,
    timeout: float = 5.0,
    label: Optional[str] = None,
) -> dict:
    """Send *result* to a Discord or Slack webhook. Never raises."""
    if not webhook_url:
        return {"success": False, "code": "WEBHOOK_NOT_CONFIGURED", "message": "webhook url not set"}
    try:
        payload = build_payload(provider, result, label)
    except ValueError as exc:
        return {"success": False, "code": "WEBHOOK_URL_REJECTED", "message": str(exc)}
    return _deliver(provider, webhook_url, payload, timeout)


def send_test_alert(provider: str, webhook_url: str, timeout: float = 5.0) -> dict:
    """Send a harmless test message so the user can check their webhook works."""
    if not webhook_url:
        return {"success": False, "code": "WEBHOOK_NOT_CONFIGURED", "message": "webhook url not set"}
    text = "Sentinel test alert: this webhook is connected. No files were checked."
    payload = (
        {"username": "Sentinel", "allowed_mentions": {"parse": []}, "content": text}
        if provider == "discord"
        else {"text": text}
    )
    return _deliver(provider, webhook_url, payload, timeout)
