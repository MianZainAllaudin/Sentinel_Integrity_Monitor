"""Command-line interface for Sentinel artifact integrity monitor."""

from __future__ import annotations

import argparse
import base64
import binascii
from enum import Enum
import json
import os
from pathlib import Path
import sys
import time
from typing import Any, Dict, Optional, Sequence
import uuid

from . import __version__, application
from . import remote as remote_mod
from .security import keystore
from . import tracking
from .config.settings import AppSettings, OperationResult
from .core.estimate import assess_estimate, estimate_directory
from .core.models import ScanResult, ScanStatus, scan_result_to_dict
from .reporting.html_report import write_html_report
from .reporting.json_report import write_json_report

EXIT_CLEAN = 0
EXIT_CHANGED = 1
EXIT_ERROR = 2

DEFAULT_CHUNK_SIZE = 1_048_576


def _enum_str(value: Any) -> Any:
    """Return the underlying value when *value* is an Enum."""
    return value.value if isinstance(value, Enum) else value


def _positive_int(raw_value: str) -> int:
    """Parse a strictly positive integer CLI argument."""
    try:
        value = int(raw_value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"invalid positive integer value: {raw_value!r}"
        ) from exc
    if value <= 0:
        raise argparse.ArgumentTypeError(
            f"chunk size must be a positive integer, got {value}"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    """Build and return the top-level CLI argument parser."""
    common_parser = argparse.ArgumentParser(add_help=False)
    common_parser.add_argument(
        "--state-dir",
        dest="state_dir",
        default=None,
        metavar="PATH",
        help="Use this folder directly as the state folder (default: a per-folder state under $SENTINEL_STATE_DIR or ~/.sentinel, shared with the dashboard).",
    )
    common_parser.add_argument(
        "--baseline",
        dest="baseline",
        default=None,
        metavar="PATH",
        help="Path to the signed baseline file.",
    )
    common_parser.add_argument(
        "--audit-log",
        dest="audit_log",
        default=None,
        metavar="PATH",
        help="Path to the hash-chained audit log (.jsonl).",
    )
    common_parser.add_argument(
        "--ignore-file",
        "--ignore",
        dest="ignore_file",
        default=None,
        metavar="PATH",
        help="Path to .sentinelignore rule file.",
    )
    common_parser.add_argument(
        "--chunk-size",
        dest="chunk_size",
        type=_positive_int,
        default=DEFAULT_CHUNK_SIZE,
        metavar="INT",
        help=f"File hashing chunk size in bytes (default: {DEFAULT_CHUNK_SIZE}).",
    )
    common_parser.add_argument(
        "--branch",
        dest="branch",
        default="",
        metavar="NAME",
        help="Branch to monitor when the target is a repository URL (default: the repository's default branch).",
    )
    common_parser.add_argument(
        "--no-default-ignores",
        dest="no_default_ignores",
        action="store_true",
        default=False,
        help="Also scan .git internals, node_modules, virtualenvs and caches (skipped by default).",
    )
    common_parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit canonical JSON output to stdout instead of console text.",
    )

    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="Sentinel artifact integrity and tamper-detection CLI.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        metavar="COMMAND",
        required=True,
    )

    keygen_parser = subparsers.add_parser(
        "keygen",
        help="Create the signing key and store it encrypted for this Windows user (DPAPI).",
    )
    keygen_parser.add_argument("--from-env", action="store_true", dest="from_env",
                               help="Protect the key currently in SENTINEL_HMAC_KEY (keeps existing baselines valid).")
    keygen_parser.add_argument("--force", action="store_true",
                               help="Replace an existing protected key (existing baselines will fail verification).")
    keygen_parser.add_argument("--status", action="store_true", help="Show where the key comes from, without printing it.")
    keygen_parser.add_argument("--json", action="store_true", default=False, help="Emit JSON.")

    init_parser = subparsers.add_parser(
        "init",
        parents=[common_parser],
        help="Scan a folder and create a signed baseline.",
    )
    init_parser.add_argument(
        "root_path",
        nargs="?",
        default=".",
        help="Directory to monitor, or an https:// repository URL (default: current directory).",
    )
    init_parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        default=False,
        help="Skip the large-folder confirmation prompt.",
    )

    verify_parser = subparsers.add_parser(
        "verify",
        parents=[common_parser],
        help="Verify a folder against its signed baseline.",
    )
    verify_parser.add_argument(
        "root_path",
        nargs="?",
        default=".",
        help="Directory to verify, or the https:// URL of a tracked repository (default: current directory).",
    )
    verify_parser.add_argument(
        "--json-out",
        dest="json_out",
        default=None,
        metavar="PATH",
        help="Write canonical JSON scan report to PATH.",
    )
    verify_parser.add_argument(
        "--html-out",
        dest="html_out",
        default=None,
        metavar="PATH",
        help="Write HTML scan report to PATH.",
    )

    accept_parser = subparsers.add_parser(
        "accept",
        parents=[common_parser],
        help="Approve current folder state and sign a new baseline.",
    )
    accept_parser.add_argument(
        "root_path",
        nargs="?",
        default=".",
        help="Target directory to accept (default: current directory).",
    )
    accept_parser.add_argument(
        "--scan-id",
        dest="scan_id",
        default=None,
        metavar="ID",
        help="Scan ID recorded in the audit log (default: generated UUID4).",
    )
    accept_parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        default=False,
        help="Confirm baseline acceptance non-interactively.",
    )

    return parser


def _decode_hmac_key_from_env() -> bytes:
    """Return the signing key: SENTINEL_HMAC_KEY if set, else the DPAPI-protected key file."""
    try:
        key = keystore.env_key()
    except RuntimeError:
        raise
    if key is not None:  # an environment key never touches the home folder
        return key
    key, _source = keystore.resolve_key(keystore.base_dir())
    return key


def build_settings_from_args(args: argparse.Namespace) -> AppSettings:
    """Resolve AppSettings from parsed CLI arguments and environment variables.

    Args:
        args: Parsed CLI argument namespace.

    Returns:
        Configured ``AppSettings`` with ensured state and parent directories.

    Raises:
        RuntimeError: If ``SENTINEL_HMAC_KEY`` is missing, empty, or invalid base64.
        ValueError: If any supplied path option is empty or ``chunk_size`` is invalid.
        OSError: If required directories cannot be created.
    """
    hmac_key = _decode_hmac_key_from_env()

    raw_state_dir = getattr(args, "state_dir", None)
    if raw_state_dir is not None:
        if not str(raw_state_dir).strip():
            raise ValueError("state_dir path must not be empty")
        state_dir = Path(raw_state_dir)
    else:
        env_state_dir = os.getenv("SENTINEL_STATE_DIR")
        state_dir = Path(env_state_dir) if env_state_dir else (Path.home() / ".sentinel")
    state_dir.mkdir(parents=True, exist_ok=True)

    raw_baseline = getattr(args, "baseline", None)
    if raw_baseline is None:
        raw_baseline = getattr(args, "baseline_path", None)
    baseline_path: Optional[Path] = None
    if raw_baseline is not None:
        if not str(raw_baseline).strip():
            raise ValueError("baseline path must not be empty")
        baseline_path = Path(raw_baseline)
        baseline_path.parent.mkdir(parents=True, exist_ok=True)

    raw_audit_log = getattr(args, "audit_log", None)
    if raw_audit_log is None:
        raw_audit_log = getattr(args, "audit_log_path", None)
    audit_log_path: Optional[Path] = None
    if raw_audit_log is not None:
        if not str(raw_audit_log).strip():
            raise ValueError("audit_log path must not be empty")
        audit_log_path = Path(raw_audit_log)
        audit_log_path.parent.mkdir(parents=True, exist_ok=True)

    raw_ignore = getattr(args, "ignore_file", None)
    ignore_file: Optional[Path] = None
    if raw_ignore is not None:
        if not str(raw_ignore).strip():
            raise ValueError("ignore_file path must not be empty")
        ignore_file = Path(raw_ignore)

    chunk_size = getattr(args, "chunk_size", None)
    if chunk_size is None:
        chunk_size = getattr(args, "hash_chunk_size", DEFAULT_CHUNK_SIZE)
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")

    return AppSettings(
        state_dir=state_dir,
        hmac_key=hmac_key,
        baseline_path=baseline_path,
        audit_log_path=audit_log_path,
        ignore_file=ignore_file,
        hash_chunk_size=chunk_size,
        default_ignores=not (
            getattr(args, "no_default_ignores", False)
            or os.getenv("SENTINEL_NO_DEFAULT_IGNORES", "").strip().lower() in ("1", "true", "yes")
        ),
    )


def _operation_result_to_dict(result: OperationResult) -> Dict[str, Any]:
    """Serialize an OperationResult to a JSON-safe dictionary."""
    return {
        "operation": result.operation,
        "success": result.success,
        "root_path": result.root_path,
        "completed_at": result.completed_at,
        "message": result.message,
        "scan_id": result.scan_id,
    }


def _format_operation_summary(result: OperationResult) -> str:
    """Format an OperationResult into a readable console summary."""
    outcome = "SUCCESS" if result.success else "FAILED"
    lines = [
        f"Sentinel {result.operation}: {outcome}",
        f"Root: {result.root_path}",
        f"Completed: {result.completed_at}",
    ]
    if result.scan_id is not None:
        lines.append(f"Scan ID: {result.scan_id}")
    lines.append(f"Message: {result.message}")
    return "\n".join(lines)


def _format_scan_summary(result: ScanResult) -> str:
    """Format a ScanResult into a readable console summary."""
    status = _enum_str(result.status)
    summary = result.summary or {}
    lines = [
        f"Sentinel VERIFY: {status}",
        f"Root: {result.root_path}",
        f"Scan ID: {result.scan_id}",
        f"Started: {result.started_at}",
        f"Completed: {result.completed_at}",
        (
            "Summary: "
            f"added={summary.get('added', 0)}, "
            f"modified={summary.get('modified', 0)}, "
            f"deleted={summary.get('deleted', 0)}, "
            f"moved={summary.get('moved', 0)}, "
            f"errors={summary.get('errors', len(result.errors))}"
        ),
    ]
    if result.changes:
        lines.append("Changes:")
        for change in result.changes:
            c_status = _enum_str(change.status)
            c_severity = _enum_str(change.severity)
            row = f"  [{c_status}] [{c_severity}] {change.path} ({change.reason})"
            if change.old_path and change.old_path != change.path:
                row = f"{row} [from: {change.old_path}]"
            lines.append(row)
    if result.errors:
        lines.append("Errors:")
        for err in result.errors:
            if err.path:
                lines.append(f"  [{err.code}] {err.path}: {err.message}")
            else:
                lines.append(f"  [{err.code}] {err.message}")
    return "\n".join(lines)


def _emit_error(code: str, message: str, *, use_json: bool) -> None:
    """Emit a CLI error either as canonical JSON on stdout or text on stderr."""
    if use_json:
        payload = {
            "success": False,
            "error": {
                "code": code,
                "message": message,
            },
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"Error [{code}]: {message}", file=sys.stderr)


def _verify_exit_code(status: Any) -> int:
    """Map a ScanResult status string or enum to a Sentinel process exit code."""
    normalized = _enum_str(status)
    if normalized == ScanStatus.CLEAN.value:
        return EXIT_CLEAN
    if normalized == ScanStatus.CHANGED.value:
        return EXIT_CHANGED
    if normalized in (ScanStatus.ERROR.value, ScanStatus.BASELINE_INVALID.value):
        return EXIT_ERROR
    return EXIT_ERROR


def _progress_printer():
    """Return a throttled stderr progress callback, or None when stderr is not a terminal."""
    if not sys.stderr.isatty():
        return None
    last = [0.0]

    def show(files_done: int, bytes_done: int, rel_path: str) -> None:
        now = time.monotonic()
        if now - last[0] >= 0.25:
            last[0] = now
            print(f"\r  hashed {files_done:,} files ({bytes_done / 1048576:,.0f} MiB)", end="", file=sys.stderr, flush=True)

    return show


def _confirm_large_folder(args: argparse.Namespace, root: Path, settings: AppSettings) -> bool:
    """Warn before baselining a very large folder; ask to continue when interactive."""
    if not root.is_dir():
        return True  # let initialize() report the invalid root
    try:
        estimate = estimate_directory(root, settings.ignore_file, settings.default_ignores, max_seconds=5)
    except Exception:
        return True  # a failed estimate must not block initialisation
    assessment = assess_estimate(estimate)
    if assessment["level"] != "warn":
        return True
    print("WARNING: this folder is large.", file=sys.stderr)
    for reason in assessment["reasons"]:
        print(f"  - {reason}", file=sys.stderr)
    if assessment["suggestions"]:
        print("  Consider adding to .sentinelignore: " + ", ".join(assessment["suggestions"]), file=sys.stderr)
    if getattr(args, "yes", False) or not sys.stdin.isatty():
        return True
    answer = input("Continue anyway? [y/N] ")
    return answer.strip().lower() in ("y", "yes")


def _resolve_remote_root(args: argparse.Namespace, raw_url: str, base_state_dir: Path):
    """Map a repository URL to its local mirror folder (cloning it for ``init``)."""
    url = remote_mod.validate_remote_url(raw_url)
    branch = remote_mod.validate_branch(getattr(args, "branch", ""))
    if args.command == "init":
        if not remote_mod.git_available():
            raise remote_mod.RemoteError("GIT_NOT_FOUND", "Git is not installed or not on PATH.")
        print(f"Cloning {url} (this can take a while for big repositories)...", file=sys.stderr)
        mirror, actual, commit = remote_mod.ensure_mirror(base_state_dir, url, branch)
        state = tracking.state_dir_for(base_state_dir, mirror)
        state.mkdir(parents=True, exist_ok=True)
        remote_mod.write_remote_files(state, url, actual, commit)
        return mirror, {"url": url, "branch": actual}
    mirror = remote_mod.mirror_dir(base_state_dir, url, branch)
    info = remote_mod.load_remote(tracking.state_dir_for(base_state_dir, mirror))
    if not (mirror / ".git").is_dir() or info is None:
        raise remote_mod.RemoteError(
            "REMOTE_NOT_TRACKED",
            f"This repository is not tracked yet. Run: sentinel init {url}" + (f" --branch {branch}" if branch else ""),
        )
    return mirror, {"url": url, "branch": info["branch"]}


def _run_command(args: argparse.Namespace, root: Path, settings: AppSettings) -> int:
    """Dispatch the parsed subcommand to the shared application service layer."""
    use_json = bool(getattr(args, "json", False))

    if args.command == "init":
        if not _confirm_large_folder(args, root, settings):
            print("Sentinel INIT: CANCELLED")
            return EXIT_ERROR
        op_result = application.initialize(root, settings, progress=_progress_printer())
        if use_json:
            print(json.dumps(_operation_result_to_dict(op_result), indent=2, ensure_ascii=False))
        else:
            print(_format_operation_summary(op_result))
        return EXIT_CLEAN if op_result.success else EXIT_ERROR

    if args.command == "accept":
        scan_id = getattr(args, "scan_id", None) or str(uuid.uuid4())
        if not getattr(args, "yes", False) and sys.stdin.isatty():
            answer = input(f"Accept the current state of {root} as the new baseline? [y/N] ")
            if answer.strip().lower() not in ("y", "yes"):
                print("Sentinel ACCEPT: CANCELLED")
                return EXIT_ERROR
        op_result = application.accept(root, scan_id, settings)
        if use_json:
            print(json.dumps(_operation_result_to_dict(op_result), indent=2, ensure_ascii=False))
        else:
            print(_format_operation_summary(op_result))
        return EXIT_CLEAN if op_result.success else EXIT_ERROR

    if args.command == "verify":
        result = application.verify(root, settings, progress=_progress_printer())

        json_out_raw = getattr(args, "json_out", None)
        if json_out_raw is not None:
            if not str(json_out_raw).strip():
                raise ValueError("json-out path must not be empty")
            json_out_path = Path(json_out_raw)
            json_out_path.parent.mkdir(parents=True, exist_ok=True)
            write_json_report(result, json_out_path)

        html_out_raw = getattr(args, "html_out", None)
        if html_out_raw is not None:
            if not str(html_out_raw).strip():
                raise ValueError("html-out path must not be empty")
            html_out_path = Path(html_out_raw)
            html_out_path.parent.mkdir(parents=True, exist_ok=True)
            write_html_report(result, html_out_path)

        if use_json:
            print(json.dumps(scan_result_to_dict(result), indent=2, ensure_ascii=False))
        else:
            print(_format_scan_summary(result))
        return _verify_exit_code(result.status)

    raise ValueError(f"Unsupported command: {args.command}")


def _run_keygen(args: argparse.Namespace, use_json: bool) -> int:
    base = keystore.base_dir()
    try:
        if args.status:
            info = keystore.status(base)
        else:
            info = keystore.create_key(base, from_env=args.from_env, overwrite=args.force)
    except keystore.KeyStoreError as exc:
        _emit_error(exc.code, exc.message, use_json=use_json)
        return EXIT_ERROR
    if use_json:
        print(json.dumps({"success": True, "data": info}, indent=2))
        return EXIT_CLEAN
    if not args.status:
        print(f"Signing key created and protected for this Windows user: {info['file_path']}")
    print(f"Key source in use: {info['source']}")
    if info["env_set"] and info["file_exists"]:
        print("Note: SENTINEL_HMAC_KEY is still set and takes priority. Remove it so only the protected file is used:")
        print('  reg delete "HKCU\\Environment" /v SENTINEL_HMAC_KEY /f   (then open a new terminal)')
    if not args.status and not args.from_env:
        print("Existing baselines were signed with the old key: run 'sentinel init' again for each folder, or use --from-env next time.")
    return EXIT_CLEAN


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Execute the Sentinel CLI and return a process exit code.

    Args:
        argv: Optional sequence of CLI arguments (defaults to ``sys.argv[1:]``).

    Returns:
        Exit code ``0`` (clean/success), ``1`` (changes detected), or ``2`` (error).
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    use_json = bool(getattr(args, "json", False))

    if args.command == "keygen":
        return _run_keygen(args, use_json)

    raw_root = getattr(args, "root_path", ".")
    if not raw_root or not str(raw_root).strip():
        _emit_error("INVALID_ROOT_PATH", "Root path must not be empty.", use_json=use_json)
        return EXIT_ERROR

    is_remote_target = remote_mod.looks_like_url(str(raw_root))
    root = Path(raw_root)
    if not is_remote_target and (not root.exists() or not root.is_dir()):
        _emit_error(
            "INVALID_ROOT_PATH",
            f"Root path is not an existing directory: {root}",
            use_json=use_json,
        )
        return EXIT_ERROR

    try:
        settings = build_settings_from_args(args)
        base_state_dir = settings.state_dir
        per_root = getattr(args, "state_dir", None) is None
        remote_meta = None
        if is_remote_target:
            if not per_root:
                raise ValueError("--state-dir cannot be combined with a repository URL.")
            root, remote_meta = _resolve_remote_root(args, str(raw_root), base_state_dir)
        if per_root:
            # Same per-folder state the dashboard uses, so the two never disagree.
            settings = tracking.settings_for_root(settings, root)
        code = _run_command(args, root, settings)
        if per_root and args.command == "init" and code == EXIT_CLEAN:
            try:
                tracking.track_folder(base_state_dir, root, remote=remote_meta)
            except OSError:
                pass  # registry is a convenience for the dashboard; init itself succeeded
        return code
    except remote_mod.RemoteError as exc:
        _emit_error(exc.code, exc.message, use_json=use_json)
        return EXIT_ERROR
    except NotImplementedError as exc:
        detail = str(exc).strip()
        message = (
            "Required core or security module is not implemented yet "
            "(security or core stub may not be merged yet)"
        )
        if detail:
            message = f"{message}: {detail}"
        _emit_error("NOT_IMPLEMENTED", message, use_json=use_json)
        return EXIT_ERROR
    except RuntimeError as exc:
        _emit_error(
            "CONFIGURATION_ERROR",
            str(exc) or "Runtime configuration error.",
            use_json=use_json,
        )
        return EXIT_ERROR
    except ValueError as exc:
        _emit_error(
            "INVALID_ARGUMENT",
            str(exc) or "Invalid argument value.",
            use_json=use_json,
        )
        return EXIT_ERROR
    except OSError as exc:
        _emit_error(
            "FILESYSTEM_ERROR",
            str(exc) or "Filesystem operation failed.",
            use_json=use_json,
        )
        return EXIT_ERROR
    except Exception as exc:
        _emit_error(
            "RUNTIME_ERROR",
            str(exc) or f"Command failed with {type(exc).__name__}.",
            use_json=use_json,
        )
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
