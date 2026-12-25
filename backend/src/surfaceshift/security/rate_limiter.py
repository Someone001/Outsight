"""Simple conservative synchronous rate limiter."""

from __future__ import annotations

import threading
import time


class RateLimiter:
    """Enforces a minimum interval between requests."""

    def __init__(self, min_interval_seconds: float = 0.25) -> None:
        self.min_interval_seconds = max(0.0, min_interval_seconds)
        self._lock = threading.Lock()
        self._last_call: float = 0.0

    def wait(self) -> None:
        if self.min_interval_seconds <= 0.0:
            return
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_call
            if self._last_call > 0.0 and elapsed < self.min_interval_seconds:
                time.sleep(self.min_interval_seconds - elapsed)
            self._last_call = time.monotonic()
