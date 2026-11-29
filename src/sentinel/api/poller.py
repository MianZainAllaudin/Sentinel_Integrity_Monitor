"""Optional background re-check of every tracked folder, so alerts fire without a click.

The interval is read from the saved alert settings on every tick, so changing it in the
dashboard takes effect immediately. The time of the last cycle is saved in the state
folder, so a backend restart does not reset the schedule: if a check is overdue (for
example the computer was off) it runs shortly after the backend starts. Each check is an
ordinary verify job (visible in the Jobs tab); alerts come from verify itself.
The poller only runs while the backend runs.
"""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .. import alerts, application, tracking
from ..config.settings import load_settings

TICK_SECONDS = 20.0
STATE_FILENAME = "poller_state.json"


def _state_path(base: Path) -> Path:
    return Path(base) / STATE_FILENAME


def _read_last_epoch(base: Path) -> Optional[float]:
    try:
        value = json.loads(_state_path(base).read_text(encoding="utf-8")).get("last_cycle_epoch")
        return float(value) if value is not None else None
    except (OSError, ValueError, TypeError, AttributeError):
        return None


def _write_last_epoch(base: Path, epoch: float) -> None:
    path = _state_path(base)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"last_cycle_epoch": epoch}), encoding="utf-8")
    os.replace(tmp, path)


def next_cycle_iso(base: Path) -> Optional[str]:
    """When the next automatic cycle is due, or None when automatic checks are off."""
    minutes = alerts.load_config(base)["poll_minutes"]
    if minutes <= 0:
        return None
    last = _read_last_epoch(base)
    due = (last if last is not None else time.time()) + minutes * 60
    return datetime.fromtimestamp(due, timezone.utc).isoformat()


class Poller:
    def __init__(self, tick: float = TICK_SECONDS) -> None:
        self._tick = tick
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def last_cycle_at(self) -> Optional[str]:
        try:
            epoch = _read_last_epoch(load_settings().state_dir)
        except Exception:
            return None
        return datetime.fromtimestamp(epoch, timezone.utc).isoformat() if epoch else None

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="sentinel-poller", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(self._tick):
            try:
                self.maybe_cycle()
            except Exception:
                pass  # never let a bad tick kill the poller (for example no key set yet)

    def maybe_cycle(self) -> int:
        """Run a cycle when the saved interval has elapsed; returns jobs started."""
        base = load_settings().state_dir
        minutes = alerts.load_config(base)["poll_minutes"]
        if minutes <= 0:
            return 0
        last = _read_last_epoch(base)
        if last is not None and time.time() - last < minutes * 60:
            return 0
        return self.run_cycle()

    def run_cycle(self) -> int:
        """Verify every tracked folder; returns how many verify jobs were started.

        A folder whose baseline file is gone still gets verified (that is reported as a
        rejected baseline and alerted). A folder that no longer exists is verified
        directly, which records and alerts the missing-folder error.
        """
        from . import services  # late import: services imports this package

        base_settings = load_settings()
        base = base_settings.state_dir
        started = 0
        for entry in tracking.list_tracked(base):
            root = Path(entry["root_path"])
            if root.is_dir():
                if services.start_job("verify", entry["root_path"]).get("success"):
                    started += 1
            else:
                try:
                    application.verify(root, tracking.settings_for_root(base_settings, root))
                except Exception:
                    pass
        try:
            _write_last_epoch(base, time.time())
        except OSError:
            pass
        return started


poller = Poller()
