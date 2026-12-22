"""agent/detector.py — Logika deteksi serangan ransomware.

Dua lapis sinyal (defense in depth):
1. Sinyal utama — file jebakan canary ("!_canary_*") berubah/dihapus/dipindah.
2. Sinyal cadangan — heuristik laju perubahan (>5 berkas dalam 2 detik).
"""
from __future__ import annotations

import logging
import time
from collections import deque
from pathlib import Path

from shared import state

log = logging.getLogger("ransomguard.detector")

RATE_THRESHOLD = 5
RATE_WINDOW_SECONDS = 2.0


class Detector:
    def __init__(self, canary_paths: set[Path], mode: str = "auto"):
        self.canary_paths = {p.resolve() for p in canary_paths}
        self._change_times: deque[float] = deque()
        self.triggered = False
        self.trigger_reason: str | None = None
        self.trigger_file: str | None = None
        self.first_change_at: float | None = None

    def add_canary(self, path: Path) -> None:
        self.canary_paths.add(path.resolve())

    def remove_canary(self, path: Path) -> None:
        self.canary_paths.discard(path.resolve())

    def is_auto(self) -> bool:
        return state.read_state().get("mode", "auto") == "auto"

    def is_canary(self, path: Path) -> bool:
        try:
            if path.resolve() in self.canary_paths:
                return True
        except OSError:
            pass
        return path.name.startswith("!_canary_")

    def register_change(self, path: Path) -> bool:
        now = time.time()
        if self.first_change_at is None:
            self.first_change_at = now

        if self.is_canary(path):
            self.triggered = True
            self.trigger_reason = "File jebakan canary tersentuh (FUCK YOU trap aktif)"
            self.trigger_file = path.name
            log.warning("DETEKSI: file canary berubah -> %s", path.name)
            return True

        self._change_times.append(now)
        while self._change_times and now - self._change_times[0] > RATE_WINDOW_SECONDS:
            self._change_times.popleft()
        if len(self._change_times) > RATE_THRESHOLD:
            self.triggered = True
            self.trigger_reason = (
                f"Laju perubahan {len(self._change_times)} berkas/"
                f"{RATE_WINDOW_SECONDS:.0f} detik melewati ambang"
            )
            self.trigger_file = path.name
            log.warning("DETEKSI: %s (berkas terakhir: %s)", self.trigger_reason, path.name)
            return True

        return False
