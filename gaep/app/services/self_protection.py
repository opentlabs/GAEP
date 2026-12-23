"""Self-protection controls for GAEP itself."""

from __future__ import annotations

from collections import deque
from time import monotonic


class InMemoryRateLimiter:
    """Small per-process sliding-window limiter."""

    def __init__(self, limit_per_minute: int) -> None:
        self.limit_per_minute = max(0, limit_per_minute)
        self._timestamps: deque[float] = deque()

    def allow(self) -> bool:
        if self.limit_per_minute <= 0:
            return True
        now = monotonic()
        cutoff = now - 60.0
        while self._timestamps and self._timestamps[0] < cutoff:
            self._timestamps.popleft()
        if len(self._timestamps) >= self.limit_per_minute:
            return False
        self._timestamps.append(now)
        return True
