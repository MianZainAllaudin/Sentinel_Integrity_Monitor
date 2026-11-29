"""Fast pre-scan size estimate and large-folder warning (no hashing, no file reads)."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .ignore import apply_default_ignores, load_ignore_matcher
from .models import is_windows_style_path
from .scanner import ScanCancelled

WARN_FILES = 20_000
WARN_BYTES = 2 * 1024 ** 3  # 2 GiB
_MAX_TOP_DIRS = 5
_MAX_LISTED_DIRS = 200
_MAX_DEFAULT_SKIPPED = 20


def _env_int(name: str, default: int) -> int:
    try:
        value = int(os.getenv(name, ""))
        return value if value > 0 else default
    except ValueError:
        return default


def warn_thresholds() -> Dict[str, int]:
    """Return the active warning thresholds (overridable via SENTINEL_WARN_FILES/_BYTES)."""
    return {
        "files": _env_int("SENTINEL_WARN_FILES", WARN_FILES),
        "bytes": _env_int("SENTINEL_WARN_BYTES", WARN_BYTES),
    }


def estimate_directory(
    root: Path,
    ignore_file: Optional[Path] = None,
    use_default_ignores: bool = True,
    max_seconds: Optional[float] = None,
    cancel: Optional[Callable[[], bool]] = None,
    start_rel: str = "",
    max_dirs: int = _MAX_TOP_DIRS,
) -> Dict[str, Any]:
    """Count the files and bytes a scan of *root* would hash, using the scanner's rules.

    Returns a dict with ``files``, ``bytes``, ``dirs``, ``complete`` (False when
    *max_seconds* stopped the count early), ``elapsed_seconds``, ``top_dirs`` (the
    largest folders directly under *start_rel* by file count, as full relative paths)
    and ``default_skipped`` (folders skipped only because of the built-in ignore list).

    *start_rel* limits the walk to one sub-folder of *root* (ignore rules still match
    against paths relative to *root*); *max_dirs* caps how many folders ``top_dirs`` lists.
    """
    root_path = Path(root)
    started = time.monotonic()
    case_insensitive = is_windows_style_path(str(root)) or (os.name == "nt")
    user_matcher = load_ignore_matcher(root_path, ignore_file=ignore_file, case_insensitive=case_insensitive)
    matcher = apply_default_ignores(user_matcher) if use_default_ignores else user_matcher

    files = 0
    total_bytes = 0
    dirs = 0
    complete = True
    per_top: Dict[str, List[int]] = {}
    default_skipped: List[str] = []
    start_rel = start_rel.strip("/")
    depth = len(start_rel.split("/")) if start_rel else 0
    stack = [(root_path / start_rel if start_rel else root_path, start_rel)]

    while stack:
        if max_seconds is not None and time.monotonic() - started > max_seconds:
            complete = False
            break
        if cancel is not None and cancel():
            raise ScanCancelled()
        current, rel_dir = stack.pop()
        try:
            with os.scandir(current) as it:
                entries = list(it)
        except OSError:
            continue
        dirs += 1
        for entry in entries:
            rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
            try:
                if entry.is_symlink():
                    continue
                is_dir = entry.is_dir(follow_symlinks=False)
                is_file = False if is_dir else entry.is_file(follow_symlinks=False)
            except OSError:
                continue
            if is_dir:
                if matcher.is_ignored(rel, is_dir=True) and matcher.can_prune_directory(rel):
                    if (
                        use_default_ignores
                        and len(default_skipped) < _MAX_DEFAULT_SKIPPED
                        and not user_matcher.is_ignored(rel, is_dir=True)
                    ):
                        default_skipped.append(rel)
                    continue
                stack.append((Path(entry.path), rel))
            elif is_file:
                if matcher.is_ignored(rel, is_dir=False):
                    continue
                try:
                    size = entry.stat(follow_symlinks=False).st_size
                except OSError:
                    size = 0
                files += 1
                total_bytes += size
                parts = rel.split("/")
                top = "/".join(parts[: depth + 1]) if len(parts) > depth + 1 else "."
                bucket = per_top.setdefault(top, [0, 0])
                bucket[0] += 1
                bucket[1] += size

    top_dirs = sorted(per_top.items(), key=lambda kv: kv[1][0], reverse=True)[:max_dirs]
    return {
        "files": files,
        "bytes": total_bytes,
        "dirs": dirs,
        "complete": complete,
        "elapsed_seconds": round(time.monotonic() - started, 2),
        "top_dirs": [{"path": name, "files": v[0], "bytes": v[1]} for name, v in top_dirs],
        "default_skipped": sorted(default_skipped),
    }


def assess_estimate(estimate: Dict[str, Any]) -> Dict[str, Any]:
    """Turn an estimate into a warning decision with reasons and ignore-rule suggestions."""
    limits = warn_thresholds()
    reasons: List[str] = []
    files, size = estimate["files"], estimate["bytes"]
    if not estimate["complete"]:
        reasons.append(
            f"Counting stopped early after {estimate['elapsed_seconds']}s with at least "
            f"{files:,} files; the folder is much larger than that."
        )
    elif files > limits["files"]:
        reasons.append(f"{files:,} files to hash (warning limit {limits['files']:,}).")
    if size > limits["bytes"]:
        reasons.append(f"{size / 1024 ** 3:.1f} GiB to read (warning limit {limits['bytes'] / 1024 ** 3:.1f} GiB).")
    suggestions: List[str] = []
    if reasons:
        for item in estimate["top_dirs"]:
            if item["path"] != "." and "/" not in item["path"] and files and item["files"] / files >= 0.25:
                suggestions.append(f"{item['path']}/")
    return {
        "level": "warn" if reasons else "ok",
        "reasons": reasons,
        "suggestions": suggestions,
        "limits": limits,
    }
