from dataclasses import dataclass
from pathlib import Path
from typing import Optional
import os

from ..security.keystore import resolve_key


@dataclass(frozen=True)
class AppSettings:
    state_dir: Path
    hmac_key: bytes
    baseline_path: Optional[Path] = None
    audit_log_path: Optional[Path] = None
    ignore_file: Optional[Path] = None
    hash_chunk_size: int = 1048576
    default_ignores: bool = True
    alert_base_dir: Optional[Path] = None
    webhook_provider: Optional[str] = None
    webhook_url: Optional[str] = None


@dataclass(frozen=True)
class OperationResult:
    operation: str
    success: bool
    root_path: str
    completed_at: str
    message: str
    scan_id: Optional[str] = None


def load_settings() -> AppSettings:
    state_dir = Path(os.getenv("SENTINEL_STATE_DIR", Path.home() / ".sentinel"))
    state_dir.mkdir(parents=True, exist_ok=True)
    key, _source = resolve_key(state_dir)
    return AppSettings(
        state_dir=state_dir,
        hmac_key=key,
        default_ignores=os.getenv("SENTINEL_NO_DEFAULT_IGNORES", "").strip().lower()
        not in ("1", "true", "yes"),
    )
