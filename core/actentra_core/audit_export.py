"""External audit export interfaces and bounded sinks for Actentra.

Audit export is strictly decoupled from execution outcomes: an export failure
records operational telemetry and returns a structured AuditExportResult,
never altering local receipt durability or execution outcomes.
"""

from __future__ import annotations

import abc
import json
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from actentra_core.observability import get_global_metrics, sanitize_operational_data


@dataclass(frozen=True, slots=True)
class AuditExportResult:
    """Outcome of exporting a batch of audit events to an external sink."""

    ok: bool
    delivered: int
    failed: int
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "delivered": self.delivered,
            "failed": self.failed,
            "error": self.error,
        }


class AuditExportSink(abc.ABC):
    """Abstract destination for forwarding security audit events (SIEM, object store, log)."""

    @abc.abstractmethod
    def export_events(self, events: list[dict[str, Any]]) -> AuditExportResult:
        """Deliver a bounded batch of sanitized audit events."""


class JSONLFileAuditSink(AuditExportSink):
    """Thread-safe append-only JSONL file sink for centralized log forwarders."""

    def __init__(self, path: str | Path, *, max_batch_size: int = 500) -> None:
        self._path = Path(path)
        self._max_batch = max(1, min(max_batch_size, 5000))
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        return self._path

    def export_events(self, events: list[dict[str, Any]]) -> AuditExportResult:
        batch = events[: self._max_batch]
        if not batch:
            return AuditExportResult(ok=True, delivered=0, failed=0)
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            lines = [
                json.dumps(sanitize_operational_data(ev), ensure_ascii=False) for ev in batch
            ]
            with self._lock, self._path.open("a", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
            return AuditExportResult(ok=True, delivered=len(batch), failed=0)
        except OSError as exc:
            return AuditExportResult(
                ok=False, delivered=0, failed=len(batch), error=str(exc)[:300]
            )


class WebhookAuditSink(AuditExportSink):
    """Authenticated HTTP POST sink for SIEM / centralized audit pipelines."""

    def __init__(
        self,
        url: str,
        *,
        bearer_token: str | None = None,
        timeout_seconds: float = 5.0,
        max_batch_size: int = 200,
    ) -> None:
        if not url.startswith(("https://", "http://")):
            raise ValueError("WebhookAuditSink url must use http:// or https://")
        self._url = url
        self._bearer_token = bearer_token
        self._timeout = max(0.5, min(timeout_seconds, 30.0))
        self._max_batch = max(1, min(max_batch_size, 1000))

    def export_events(self, events: list[dict[str, Any]]) -> AuditExportResult:
        batch = events[: self._max_batch]
        if not batch:
            return AuditExportResult(ok=True, delivered=0, failed=0)
        payload = json.dumps(
            {"events": [sanitize_operational_data(ev) for ev in batch]},
            ensure_ascii=False,
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        req = urllib.request.Request(  # noqa: S310
            self._url, data=payload, headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:  # noqa: S310
                if 200 <= resp.status < 300:
                    return AuditExportResult(ok=True, delivered=len(batch), failed=0)
                return AuditExportResult(
                    ok=False,
                    delivered=0,
                    failed=len(batch),
                    error=f"HTTP {resp.status}",
                )
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            return AuditExportResult(
                ok=False, delivered=0, failed=len(batch), error=str(exc)[:300]
            )


def export_to_sink_safe(
    sink: AuditExportSink, events: list[dict[str, Any]]
) -> AuditExportResult:
    """Export events without raising; failures never alter execution outcomes."""
    metrics = get_global_metrics()
    try:
        res = sink.export_events(events)
    except Exception as exc:
        metrics.increment("audit_exports_failed")
        return AuditExportResult(
            ok=False, delivered=0, failed=len(events), error=str(exc)[:300]
        )
    if res.ok:
        metrics.increment("audit_exports_delivered", res.delivered)
    else:
        metrics.increment("audit_exports_failed")
    return res
