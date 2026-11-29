"""Append folder-exclusion rules to a monitored folder's .sentinelignore."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List

IGNORE_FILENAME = ".sentinelignore"


class IgnoreEditError(ValueError):
    """Raised when a requested path is not a safe sub-folder of the monitored root."""


def escape_ignore_segment(segment: str) -> str:
    """Escape characters that are special in gitignore-style patterns."""
    out = []
    for i, ch in enumerate(segment):
        if ch in "\\*?[]" or (i == 0 and ch in "#!") or (i == len(segment) - 1 and ch == " "):
            out.append("\\")
        out.append(ch)
    return "".join(out)


def _clean(root: Path, rel: str) -> str:
    norm = rel.replace("\\", "/").strip("/")
    parts = [p for p in norm.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise IgnoreEditError(f"invalid folder path: {rel!r}")
    target = (root / "/".join(parts))
    try:
        resolved = target.resolve()
        resolved.relative_to(root.resolve())
    except (OSError, ValueError):
        raise IgnoreEditError(f"folder is outside the monitored root: {rel!r}") from None
    if not target.is_dir() or target.is_symlink():
        raise IgnoreEditError(f"not a folder inside the monitored root: {rel!r}")
    return "/".join(parts)


def add_ignore_rules(root: Path, folders: Iterable[str]) -> Dict[str, List[str]]:
    """Add an anchored ``/folder/`` rule per folder to ``root/.sentinelignore``.

    Creates the file when missing, keeps existing content, and skips rules that are
    already present. Returns ``{"added": [...], "already_present": [...]}``.
    """
    root = Path(root)
    cleaned = []
    for rel in folders:
        path = _clean(root, rel)
        if path not in cleaned:
            cleaned.append(path)

    target = root / IGNORE_FILENAME
    existing = target.read_text(encoding="utf-8-sig") if target.is_file() else ""
    present = {line.strip() for line in existing.splitlines()}

    added: List[str] = []
    skipped: List[str] = []
    lines: List[str] = []
    for path in cleaned:
        rule = "/" + "/".join(escape_ignore_segment(p) for p in path.split("/")) + "/"
        if rule in present:
            skipped.append(path)
        else:
            lines.append(rule)
            added.append(path)
    if lines:
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        block = f"# Added by the Sentinel dashboard on {stamp}\n" + "\n".join(lines) + "\n"
        text = existing
        if text and not text.endswith("\n"):
            text += "\n"
        tmp = target.with_suffix(".tmp")
        tmp.write_text(text + block, encoding="utf-8", newline="\n")
        os.replace(tmp, target)
    return {"added": added, "already_present": skipped}
