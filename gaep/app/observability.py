"""Request-scoped observability helpers."""

from __future__ import annotations

import json
import logging
import threading
from contextvars import ContextVar, Token
from dataclasses import dataclass
from datetime import datetime, timezone
from time import monotonic
from typing import Any

LOGGER = logging.getLogger("gaep.observability")

_request_id_var: ContextVar[str | None] = ContextVar("gaep_request_id", default=None)


def bind_request_id(request_id: str | None) -> Token[str | None]:
    """Bind the current request ID to the ambient context."""

    return _request_id_var.set(request_id)


def reset_request_id(token: Token[str | None]) -> None:
    """Reset the bound request ID after a request completes."""

    _request_id_var.reset(token)


def current_request_id() -> str | None:
    """Return the currently bound request ID, if any."""

    return _request_id_var.get()


def log_event(event: str, *, level: int = logging.INFO, **fields: Any) -> None:
    """Emit a structured log event as a JSON object."""

    request_id = fields.get("request_id") or current_request_id()
    payload = {"event": event, **fields}
    if request_id:
        payload["request_id"] = request_id
    LOGGER.log(level, json.dumps(payload, sort_keys=True, default=str))


@dataclass
class RouteMetric:
    """Aggregated metrics for a single method/route pair."""

    requests_total: int = 0
    errors_total: int = 0
    latency_ms_total: float = 0.0
    latency_ms_max: float = 0.0


class MetricsCollector:
    """In-memory operational counters for the reference implementation."""

    def __init__(self) -> None:
        self.started_at = datetime.now(timezone.utc)
        self._lock = threading.Lock()
        self._in_flight = 0
        self._http_requests_total = 0
        self._http_errors_total = 0
        self._http_routes: dict[tuple[str, str], RouteMetric] = {}
        self._operation_counts: dict[str, int] = {}

    def mark_request_started(self) -> float:
        """Register an in-flight request and return a timer start value."""

        with self._lock:
            self._in_flight += 1
        return monotonic()

    def observe_http_request(
        self, *, method: str, route: str, status_code: int, started_at: float
    ) -> float:
        """Record request completion stats and return elapsed milliseconds."""

        duration_ms = round((monotonic() - started_at) * 1000, 3)
        key = (method.upper(), route)
        with self._lock:
            self._in_flight = max(0, self._in_flight - 1)
            self._http_requests_total += 1
            metric = self._http_routes.setdefault(key, RouteMetric())
            metric.requests_total += 1
            metric.latency_ms_total += duration_ms
            metric.latency_ms_max = max(metric.latency_ms_max, duration_ms)
            if status_code >= 400:
                self._http_errors_total += 1
                metric.errors_total += 1
        return duration_ms

    def record_operation(self, name: str, outcome: str = "total") -> None:
        """Increment a named GAEP lifecycle counter."""

        key = f"{name}.{outcome}"
        with self._lock:
            self._operation_counts[key] = self._operation_counts.get(key, 0) + 1

    def snapshot(self) -> dict[str, Any]:
        """Return a stable JSON-serializable metrics snapshot."""

        now = datetime.now(timezone.utc)
        with self._lock:
            routes = [
                {
                    "method": method,
                    "route": route,
                    "requests_total": metric.requests_total,
                    "errors_total": metric.errors_total,
                    "latency_ms_avg": round(
                        metric.latency_ms_total / metric.requests_total, 3
                    )
                    if metric.requests_total
                    else 0.0,
                    "latency_ms_max": round(metric.latency_ms_max, 3),
                }
                for (method, route), metric in sorted(self._http_routes.items())
            ]
            operation_counts = dict(sorted(self._operation_counts.items()))
            return {
                "generated_at": now.isoformat(),
                "started_at": self.started_at.isoformat(),
                "uptime_seconds": round((now - self.started_at).total_seconds(), 3),
                "http": {
                    "requests_total": self._http_requests_total,
                    "errors_total": self._http_errors_total,
                    "in_flight": self._in_flight,
                    "routes": routes,
                },
                "operations": operation_counts,
            }
