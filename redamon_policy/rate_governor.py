"""Token-bucket style rate limiting per host and global (process-local)."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple


@dataclass
class RateLimitConfig:
    global_max_rps: float = 30.0
    per_host_min_interval_sec: float = 0.5
    burst: float = 5.0


class RateGovernor:
    """
    Simple leaky-bucket: enforce min spacing per host + global tokens/sec.

    Not distributed — use one instance per process (agent / orchestrator).
    """

    def __init__(self, config: Optional[RateLimitConfig] = None):
        self._cfg = config or RateLimitConfig()
        self._lock = threading.Lock()
        self._last_global: float = 0.0
        self._tokens = float(self._cfg.burst)
        self._last_refill: float = time.monotonic()
        self._last_host: Dict[str, float] = {}

    def configure(self, config: RateLimitConfig) -> None:
        with self._lock:
            self._cfg = config

    def acquire(self, host: str, *, tokens: float = 1.0) -> Tuple[bool, str]:
        """
        Block until allowed or deny if would exceed (non-blocking semantics: try once).

        Returns (allowed, message).
        """
        now = time.monotonic()
        with self._lock:
            self._refill(now)
            interval = self._cfg.per_host_min_interval_sec
            last_h = self._last_host.get(host, 0.0)
            if now - last_h < interval:
                return False, f"per-host cooldown ({interval}s) for {host}"

            need = tokens / max(self._cfg.global_max_rps, 0.001)
            if self._tokens < tokens:
                return False, "global rate budget exhausted"

            self._tokens -= tokens
            self._last_host[host] = now
            return True, "ok"

    def _refill(self, now: float) -> None:
        dt = now - self._last_refill
        self._last_refill = now
        cap = self._cfg.burst
        self._tokens = min(cap, self._tokens + dt * self._cfg.global_max_rps)
