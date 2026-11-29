"""Protected storage for the HMAC signing key (Windows DPAPI).

The key is encrypted by Windows for the current user account on this machine
(``CryptProtectData``, user scope) and saved as ``key.dpapi`` in the Sentinel state
folder. Only the same Windows user on the same computer can decrypt it, with no password
to type, so the CLI, the dashboard backend and the daily check all work unattended.

What this protects against: the file being copied to another machine or account, backups
and cloud sync leaking a plaintext key, disk reads while you are logged out, and the key
sitting in the registry or shell history the way an environment variable does.

What it does NOT protect against: code running as the same logged-in Windows user (it can
ask Windows to decrypt exactly as Sentinel does) or reading the running backend's memory.

The key is never returned by the API, printed, or logged. ``SENTINEL_HMAC_KEY``, when set,
still takes priority (CI and scripts).
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

KEY_FILENAME = "key.dpapi"
ENV_NAME = "SENTINEL_HMAC_KEY"
KEY_BYTES = 32
MIN_KEY_BYTES = 16
_ENTROPY = b"sentinel-hmac-key-v1"  # binds the blob to this use; not a secret
_DESCRIPTION = "Sentinel HMAC signing key"


class KeyStoreError(Exception):
    """Key storage problem with a stable code and a safe-to-show message."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class HmacKeyMissing(RuntimeError):
    """No signing key is available (no environment variable and no protected key file)."""

    code = "HMAC_KEY_MISSING"


# ---- DPAPI (Windows only) ------------------------------------------------------------

def dpapi_available() -> bool:
    return sys.platform == "win32"


_BLOB_CLASS = None


def _data_blob_class():
    """The Win32 DATA_BLOB structure (defined once, on first use)."""
    global _BLOB_CLASS
    if _BLOB_CLASS is None:
        import ctypes
        from ctypes import wintypes

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        _BLOB_CLASS = DATA_BLOB
    return _BLOB_CLASS


def _make_blob(data: bytes):
    import ctypes

    buf = (ctypes.c_char * len(data)).from_buffer_copy(data)
    blob = _data_blob_class()(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    return blob, buf  # keep buf alive as long as blob is used


def _dpapi(data: bytes, protect: bool) -> bytes:
    if not dpapi_available():
        raise KeyStoreError("KEYSTORE_UNSUPPORTED", "Protected key storage needs Windows (DPAPI). Use SENTINEL_HMAC_KEY on this system.")
    import ctypes

    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    blob_in, keep_in = _make_blob(data)
    entropy, keep_entropy = _make_blob(_ENTROPY)
    blob_out = _data_blob_class()()
    flags = 0x1  # CRYPTPROTECT_UI_FORBIDDEN
    if protect:
        ok = crypt32.CryptProtectData(ctypes.byref(blob_in), _DESCRIPTION, ctypes.byref(entropy), None, None, flags, ctypes.byref(blob_out))
    else:
        ok = crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, ctypes.byref(entropy), None, None, flags, ctypes.byref(blob_out))
    if not ok:
        if protect:
            raise KeyStoreError("KEY_PROTECT_FAILED", "Windows could not encrypt the key.")
        raise KeyStoreError(
            "KEY_UNREADABLE",
            "Windows could not decrypt the key file. It was created by a different Windows user or computer, or is damaged.",
        )
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _protect(data: bytes) -> bytes:
    return _dpapi(data, True)


def _unprotect(data: bytes) -> bytes:
    return _dpapi(data, False)


# ---- key file --------------------------------------------------------------------------

def base_dir() -> Path:
    env = os.getenv("SENTINEL_STATE_DIR")
    return Path(env) if env else Path.home() / ".sentinel"


def key_path(base: Optional[Path] = None) -> Path:
    return Path(base if base is not None else base_dir()) / KEY_FILENAME


def generate_key() -> bytes:
    return secrets.token_bytes(KEY_BYTES)


def _check_len(key: bytes) -> None:
    if len(key) < MIN_KEY_BYTES:
        raise KeyStoreError("KEY_TOO_SHORT", f"The key must be at least {MIN_KEY_BYTES} bytes.")


def save_key(base: Path, key: bytes, overwrite: bool = False) -> Path:
    """Encrypt ``key`` for this Windows user and write it atomically to ``key.dpapi``."""
    _check_len(key)
    path = key_path(base)
    if path.exists() and not overwrite:
        raise KeyStoreError(
            "KEY_EXISTS",
            "A protected key already exists. Replacing it makes every existing baseline fail verification until you re-baseline each folder.",
        )
    blob = _protect(key)
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {"version": 1, "scheme": "dpapi-user", "blob": base64.b64encode(blob).decode("ascii")}
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc), encoding="utf-8")
    os.replace(tmp, path)
    return path


def load_key(base: Optional[Path] = None) -> Optional[bytes]:
    """Decrypt and return the stored key, or None when no key file exists."""
    path = key_path(base)
    if not path.is_file():
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        blob = base64.b64decode(doc["blob"], validate=True)
    except (OSError, ValueError, KeyError, TypeError, binascii.Error):
        raise KeyStoreError("KEY_FILE_INVALID", "The protected key file is damaged.") from None
    if doc.get("scheme") != "dpapi-user":
        raise KeyStoreError("KEY_FILE_INVALID", "The protected key file has an unknown format.")
    key = _unprotect(blob)
    _check_len(key)
    return key


def env_key() -> Optional[bytes]:
    raw = os.getenv(ENV_NAME)
    if raw is None or raw == "":
        return None
    try:
        key = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError):
        raise RuntimeError(f"{ENV_NAME} is not valid base64") from None
    if not key:
        raise RuntimeError(f"{ENV_NAME} must decode to a non-empty key")
    return key


def resolve_key(base: Optional[Path] = None) -> Tuple[bytes, str]:
    """The signing key and where it came from ('env' or 'file'). Environment wins."""
    key = env_key()
    if key is not None:
        return key, "env"
    try:
        key = load_key(base)
    except KeyStoreError as exc:
        raise RuntimeError(f"{exc.code}: {exc.message}") from None
    if key is not None:
        return key, "file"
    raise HmacKeyMissing(
        f"{ENV_NAME} is not set and there is no protected key file. Run 'sentinel keygen' or use the dashboard Security tab."
    )


def status(base: Optional[Path] = None) -> Dict[str, Any]:
    """Describe the key setup without ever including key material."""
    path = key_path(base)
    env_set = bool(os.getenv(ENV_NAME))
    file_exists = path.is_file()
    readable: Optional[bool] = None
    if file_exists:
        try:
            readable = load_key(base) is not None
        except KeyStoreError:
            readable = False
    if env_set:
        source = "env"
    elif file_exists and readable:
        source = "file"
    else:
        source = "none"
    return {
        "source": source,
        "env_set": env_set,
        "file_exists": file_exists,
        "file_readable": readable,
        "dpapi_supported": dpapi_available(),
        "file_path": str(path),
    }


def create_key(base: Path, from_env: bool = False, overwrite: bool = False) -> Dict[str, Any]:
    """Generate a new key (or protect the current environment key) and store it."""
    if from_env:
        try:
            key = env_key()
        except RuntimeError as exc:
            raise KeyStoreError("KEY_FROM_ENV_FAILED", str(exc)) from None
        if key is None:
            raise KeyStoreError("KEY_FROM_ENV_FAILED", f"{ENV_NAME} is not set, so there is nothing to protect.")
    else:
        key = generate_key()
    save_key(base, key, overwrite=overwrite)
    return status(base)
