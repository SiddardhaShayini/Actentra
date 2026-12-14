"""Lightweight Python client for Actentra GatewayProtocol v1."""

from __future__ import annotations

import http.client
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Any

from actentra_core.envelope import ProvenanceItem


class GatewayClientError(RuntimeError):
    """Raised when the gateway returns an invalid protocol response."""


@dataclass(frozen=True, slots=True)
class GatewayClientResponse:
    """Validated GatewayResponse v1 returned by Actentra Gateway."""

    protocol_version: str
    request_id: str
    crossing_id: str
    correlation_id: str
    status: str
    verdict: str
    rule_id: str
    executed: bool
    outcome: dict[str, Any] | None = None
    receipt_ref: str | None = None
    error: str | None = None

    @property
    def is_success(self) -> bool:
        return self.status == "success" and self.executed

    @property
    def is_unknown(self) -> bool:
        return self.status == "unknown"

    @property
    def is_blocked(self) -> bool:
        return self.status in ("blocked", "approval_required")


class ActentraGatewayClient:
    """Thin, zero-dependency HTTP client for Actentra GatewayProtocol v1.

    This client does not perform local policy evaluation; all authorization,
    delegation, and execution-claim checks are enforced by the remote Gateway.
    """

    def __init__(
        self,
        base_url: str,
        *,
        bearer_token: str | None = None,
        api_key: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        timeout: float = 15.0,
        adapter_id: str = "integrator:python_gateway_client",
        adapter_version: str = "1.0.0",
        source_protocol: str = "gateway_protocol_v1",
    ) -> None:
        parsed_base = urllib.parse.urlsplit(base_url)
        if parsed_base.scheme.lower() not in ("http", "https"):
            raise ValueError(f"Unsupported gateway URL scheme: {parsed_base.scheme!r}")
        self._base_url = base_url.rstrip("/")
        self._bearer_token = bearer_token
        self._api_key = api_key
        self._ssl_context = ssl_context
        self._timeout = timeout
        self._adapter_id = adapter_id
        self._adapter_version = adapter_version
        self._source_protocol = source_protocol

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        elif self._api_key:
            headers["X-API-Key"] = self._api_key
        return headers

    def execute(
        self,
        *,
        tool: str,
        verb: str,
        resource: str,
        params: dict[str, Any],
        execute: bool = True,
        session_id: str = "default",
        agent_id: str | None = None,
        framework: str = "python-client",
        model: str = "unknown",
        user_goal: str | None = None,
        declared_by: str = "agent",
        provenance: list[ProvenanceItem] | tuple[ProvenanceItem, ...] = (),
        idempotency_key: str | None = None,
        request_id: str | None = None,
    ) -> GatewayClientResponse:
        """Send a ``GatewayRequest v1`` to ``POST /v1/protocol/execute``."""
        req_id = request_id or f"req-{uuid.uuid4().hex[:16]}"
        agent_obj: dict[str, Any] = {"framework": framework, "model": model}
        if agent_id is not None:
            agent_obj["id"] = agent_id

        action_obj: dict[str, Any] = {
            "tool": tool,
            "verb": verb,
            "resource": resource,
            "params": dict(params),
        }
        if idempotency_key is not None:
            action_obj["idempotency_key"] = idempotency_key

        payload: dict[str, Any] = {
            "protocol_version": "1",
            "request_id": req_id,
            "session_id": session_id,
            "execute": execute,
            "adapter": {
                "id": self._adapter_id,
                "version": self._adapter_version,
                "source_protocol": self._source_protocol,
            },
            "agent": agent_obj,
            "action": action_obj,
            "provenance": [p.to_dict() for p in provenance],
        }
        if user_goal is not None:
            payload["intent"] = {"user_goal": user_goal, "declared_by": declared_by}

        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(  # noqa: S310
            url=f"{self._base_url}/v1/protocol/execute",
            data=body,
            headers=self._headers(),
            method="POST",
        )
        class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(
                self,
                req: urllib.request.Request,
                fp: Any,
                code: int,
                msg: str,
                headers: Any,
                newurl: str,
            ) -> urllib.request.Request | None:
                raise urllib.error.HTTPError(
                    req.full_url,
                    code,
                    f"Redirect blocked ({code}) to prevent credential leakage",
                    headers,
                    fp,
                )

        host = (urllib.parse.urlsplit(self._base_url).hostname or "").lower()
        handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
        if host in ("127.0.0.1", "localhost", "::1"):
            handlers.append(urllib.request.ProxyHandler({}))
        if self._ssl_context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=self._ssl_context))
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(req, timeout=self._timeout) as resp:
                raw_resp = resp.read().decode("utf-8")
                return self._parse_response(raw_resp, expected_request_id=req_id)
        except urllib.error.HTTPError as exc:
            raw_err = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw_err)
                if isinstance(parsed, dict) and parsed.get("protocol_version") == "1":
                    return self._parse_response(raw_err, expected_request_id=req_id)
                err_msg = str(parsed.get("error") or f"HTTP {exc.code}")
            except json.JSONDecodeError:
                err_msg = f"HTTP {exc.code}"
            if execute and exc.code >= 500:
                return GatewayClientResponse(
                    protocol_version="1",
                    request_id=req_id,
                    crossing_id="",
                    correlation_id=req_id,
                    status="unknown",
                    verdict="unknown",
                    rule_id="gateway:http_error",
                    executed=False,
                    outcome={"status": "unknown", "reason": f"http_{exc.code}"},
                    error=err_msg,
                )
            return GatewayClientResponse(
                protocol_version="1",
                request_id=req_id,
                crossing_id="",
                correlation_id=req_id,
                status="blocked",
                verdict="deny",
                rule_id="gateway:http_error",
                executed=False,
                error=err_msg,
            )
        except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError):
            if execute:
                # Transport interruption after dispatch may have triggered side effects -> unknown
                return GatewayClientResponse(
                    protocol_version="1",
                    request_id=req_id,
                    crossing_id="",
                    correlation_id=req_id,
                    status="unknown",
                    verdict="unknown",
                    rule_id="",
                    executed=False,
                    outcome={"status": "unknown", "reason": "transport_interrupted"},
                    error="Transport interrupted while executing; outcome is unknown",
                )
            return GatewayClientResponse(
                protocol_version="1",
                request_id=req_id,
                crossing_id="",
                correlation_id=req_id,
                status="failure",
                verdict="unknown",
                rule_id="",
                executed=False,
                outcome={"status": "failure", "reason": "transport_error"},
                error="Transport error before execution",
            )

    def _parse_response(
        self, raw_text: str, *, expected_request_id: str
    ) -> GatewayClientResponse:
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise GatewayClientError(f"Invalid JSON from gateway: {exc}") from exc
        if not isinstance(data, dict):
            raise GatewayClientError("Gateway response must be a JSON object")
        if data.get("protocol_version") != "1":
            raise GatewayClientError(
                f"Unsupported gateway protocol_version: {data.get('protocol_version')!r}"
            )
        req_id = str(data.get("request_id") or "")
        if not req_id or req_id != expected_request_id:
            raise GatewayClientError(
                f"Mismatched or missing request_id in gateway response: "
                f"{req_id!r} != {expected_request_id!r}"
            )
        status = data.get("status")
        if not isinstance(status, str) or not status:
            raise GatewayClientError("Gateway response missing 'status'")
        executed = data.get("executed")
        if not isinstance(executed, bool):
            raise GatewayClientError("Gateway response 'executed' must be boolean")

        outcome = data.get("outcome")
        return GatewayClientResponse(
            protocol_version="1",
            request_id=req_id or expected_request_id,
            crossing_id=str(data.get("crossing_id") or ""),
            correlation_id=str(data.get("correlation_id") or expected_request_id),
            status=status,
            verdict=str(data.get("verdict") or ""),
            rule_id=str(data.get("rule_id") or ""),
            executed=executed,
            outcome=dict(outcome) if isinstance(outcome, dict) else None,
            receipt_ref=str(data["receipt_ref"]) if data.get("receipt_ref") is not None else None,
            error=str(data["error"]) if data.get("error") is not None else None,
        )
