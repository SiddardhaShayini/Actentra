"""Local-first Secrets Broker v1 for Actentra (Windows DPAPI + redaction, Invariant I7).

Agents never receive raw credentials in ActionEnvelopes, receipts, or error messages.
Secrets are encrypted at rest with the current Windows user's DPAPI key when persisted
via ``DPAPISecretsStore`` and injected only at execution time.
"""

from __future__ import annotations

import abc
import base64
import ctypes
import json
import os
import sys
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any


class SecretsError(RuntimeError):
    """Raised when a secret cannot be retrieved, protected, or stored."""


@dataclass(frozen=True, slots=True)
class SecretMetadata:
    """Non-secret lifecycle and scope metadata for a managed credential."""

    name: str
    tenant_id: str = "default"
    allowed_tools: tuple[str, ...] = ("*",)
    expires_at: float | None = None
    revoked: bool = False
    version: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "tenant_id": self.tenant_id,
            "allowed_tools": list(self.allowed_tools),
            "expires_at": self.expires_at,
            "revoked": self.revoked,
            "version": self.version,
        }


class SecretProvider(abc.ABC):
    """Optional external secret-management provider interface."""

    @abc.abstractmethod
    def get_secret(self, name: str) -> str:
        """Retrieve a secret value by name or raise SecretsError."""

    @abc.abstractmethod
    def list_names(self) -> tuple[str, ...]:
        """List available secret names (never values)."""


if TYPE_CHECKING or sys.platform == "win32":

    class _DataBlob(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
        ]


def dpapi_protect(plaintext: bytes, *, entropy: bytes | None = None) -> bytes:
    """Encrypt bytes using Windows DPAPI (CurrentUser scope)."""
    if sys.platform != "win32":
        raise SecretsError("Windows DPAPI is only supported on Windows")

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    in_buf = (ctypes.c_ubyte * len(plaintext)).from_buffer_copy(plaintext)
    in_blob = _DataBlob(len(plaintext), in_buf)
    out_blob = _DataBlob()

    ent_blob_ptr = None
    if entropy:
        ent_buf = (ctypes.c_ubyte * len(entropy)).from_buffer_copy(entropy)
        ent_blob = _DataBlob(len(entropy), ent_buf)
        ent_blob_ptr = ctypes.byref(ent_blob)

    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "ActentraSecret",
        ent_blob_ptr,
        None,
        None,
        0x01,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(out_blob),
    )
    if not ok:
        raise SecretsError(f"DPAPI CryptProtectData failed (winerr={ctypes.GetLastError()})")

    try:
        return bytes(ctypes.string_at(out_blob.pbData, out_blob.cbData))
    finally:
        kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(ciphertext: bytes, *, entropy: bytes | None = None) -> bytes:
    """Decrypt Windows DPAPI-protected bytes (CurrentUser scope)."""
    if sys.platform != "win32":
        raise SecretsError("Windows DPAPI is only supported on Windows")

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    in_buf = (ctypes.c_ubyte * len(ciphertext)).from_buffer_copy(ciphertext)
    in_blob = _DataBlob(len(ciphertext), in_buf)
    out_blob = _DataBlob()

    ent_blob_ptr = None
    if entropy:
        ent_buf = (ctypes.c_ubyte * len(entropy)).from_buffer_copy(entropy)
        ent_blob = _DataBlob(len(entropy), ent_buf)
        ent_blob_ptr = ctypes.byref(ent_blob)

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ent_blob_ptr,
        None,
        None,
        0x01,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(out_blob),
    )
    if not ok:
        raise SecretsError(f"DPAPI CryptUnprotectData failed (winerr={ctypes.GetLastError()})")

    try:
        return bytes(ctypes.string_at(out_blob.pbData, out_blob.cbData))
    finally:
        kernel32.LocalFree(out_blob.pbData)


class SecretsBroker:
    """Holds credentials outside the agent context and redacts leaks (Invariant I7)."""

    def __init__(
        self,
        initial: dict[str, str] | None = None,
        *,
        env_prefix: str | None = None,
        dpapi_store_path: str | Path | None = None,
        external_provider: SecretProvider | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._secrets: dict[str, str] = {}
        self._metadata: dict[str, SecretMetadata] = {}
        self._redaction_values: set[str] = set()
        self._env_prefix = env_prefix
        self._dpapi_path = Path(dpapi_store_path) if dpapi_store_path is not None else None
        self._external_provider = external_provider

        if self._dpapi_path is not None and self._dpapi_path.exists():
            self._load_dpapi_file()
        if initial:
            for k, v in initial.items():
                self._secrets[k] = v
                self._metadata[k] = SecretMetadata(name=k)
                if v:
                    self._redaction_values.add(v)

    def _load_dpapi_file(self) -> None:
        assert self._dpapi_path is not None
        try:
            raw = json.loads(self._dpapi_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SecretsError(f"Unable to read DPAPI secrets store: {exc}") from exc
        if not isinstance(raw, dict):
            raise SecretsError("DPAPI secrets file root must be an object")
        if "secrets" in raw and isinstance(raw["secrets"], dict):
            secrets_map = raw["secrets"]
            raw_meta = raw.get("metadata")
            meta_map: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
        else:
            secrets_map = raw
            meta_map = {}

        for name, b64_val in secrets_map.items():
            if not isinstance(name, str) or not isinstance(b64_val, str):
                raise SecretsError("Invalid entry in DPAPI secrets file")
            decrypted = dpapi_unprotect(base64.b64decode(b64_val.encode("ascii")))
            val = decrypted.decode("utf-8")
            self._secrets[name] = val
            if val:
                self._redaction_values.add(val)

        for name, m in meta_map.items():
            if isinstance(name, str) and isinstance(m, dict):
                self._metadata[name] = SecretMetadata(
                    name=str(m.get("name", name)),
                    tenant_id=str(m.get("tenant_id", "default")),
                    allowed_tools=tuple(str(t) for t in m.get("allowed_tools", ("*",))),
                    expires_at=(
                        float(m["expires_at"]) if m.get("expires_at") is not None else None
                    ),
                    revoked=bool(m.get("revoked", False)),
                    version=int(m.get("version", 1)),
                )

    def _save_dpapi_file(self) -> None:
        assert self._dpapi_path is not None
        self._dpapi_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "secrets": {
                name: base64.b64encode(dpapi_protect(val.encode("utf-8"))).decode("ascii")
                for name, val in sorted(self._secrets.items())
            },
            "metadata": {
                name: meta.to_dict() for name, meta in sorted(self._metadata.items())
            },
        }
        self._dpapi_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    def set_secret(
        self,
        name: str,
        value: str,
        *,
        persist: bool = True,
        tenant_id: str = "default",
        ttl_seconds: float | None = None,
        allowed_tools: tuple[str, ...] = ("*",),
    ) -> SecretMetadata:
        """Store a named secret with optional tenant/tool scope and TTL."""
        if not name or not value:
            raise SecretsError("Secret name and value must be non-empty")
        if ttl_seconds is not None and ttl_seconds <= 0:
            raise SecretsError("ttl_seconds must be positive")
        expires_at = (time.time() + float(ttl_seconds)) if ttl_seconds is not None else None
        with self._lock:
            prev = self._metadata.get(name)
            version = (prev.version + 1) if prev is not None else 1
            meta = SecretMetadata(
                name=name,
                tenant_id=tenant_id.strip() or "default",
                allowed_tools=tuple(allowed_tools) or ("*",),
                expires_at=expires_at,
                revoked=False,
                version=version,
            )
            self._secrets[name] = value
            self._metadata[name] = meta
            self._redaction_values.add(value)
            if persist and self._dpapi_path is not None:
                self._save_dpapi_file()
            return meta

    def rotate_secret(
        self,
        name: str,
        new_value: str,
        *,
        persist: bool = True,
        ttl_seconds: float | None = None,
    ) -> SecretMetadata:
        """Rotate an existing secret to a new value, incrementing its version."""
        if not name or not new_value:
            raise SecretsError("Secret name and value must be non-empty")
        with self._lock:
            prev = self._metadata.get(name)
            tenant_id = prev.tenant_id if prev is not None else "default"
            allowed_tools = prev.allowed_tools if prev is not None else ("*",)
            version = (prev.version + 1) if prev is not None else 1
            expires_at = (time.time() + float(ttl_seconds)) if ttl_seconds is not None else None
            meta = SecretMetadata(
                name=name,
                tenant_id=tenant_id,
                allowed_tools=allowed_tools,
                expires_at=expires_at,
                revoked=False,
                version=version,
            )
            self._secrets[name] = new_value
            self._metadata[name] = meta
            self._redaction_values.add(new_value)
            if persist and self._dpapi_path is not None:
                self._save_dpapi_file()
            return meta

    def revoke_secret(self, name: str) -> bool:
        """Revoke a secret so future retrievals fail closed."""
        with self._lock:
            prev = self._metadata.get(name)
            if prev is None and name not in self._secrets:
                return False
            base = prev or SecretMetadata(name=name)
            self._metadata[name] = SecretMetadata(
                name=base.name,
                tenant_id=base.tenant_id,
                allowed_tools=base.allowed_tools,
                expires_at=base.expires_at,
                revoked=True,
                version=base.version,
            )
            old_val = self._secrets.pop(name, None)
            if old_val:
                self._redaction_values.add(old_val)
            if self._dpapi_path is not None:
                self._save_dpapi_file()
            return True

    def get_metadata(self, name: str) -> SecretMetadata | None:
        """Return non-secret metadata for a credential."""
        with self._lock:
            return self._metadata.get(name)

    def get_secret(
        self,
        name: str,
        *,
        tenant_id: str | None = None,
        tool: str | None = None,
        at_time: float | None = None,
    ) -> str:
        """Retrieve a secret for executor injection, enforcing expiry, revocation, and scope."""
        now = at_time if at_time is not None else time.time()
        with self._lock:
            meta = self._metadata.get(name)
            if meta is not None:
                if meta.revoked:
                    raise SecretsError(f"Secret {name!r} has been revoked")
                if meta.expires_at is not None and now > meta.expires_at:
                    raise SecretsError(f"Secret {name!r} has expired")
                if tenant_id is not None and meta.tenant_id != tenant_id:
                    raise SecretsError(
                        f"Secret {name!r} is not authorized for tenant '{tenant_id}'"
                    )
                if (
                    tool is not None
                    and "*" not in meta.allowed_tools
                    and tool.strip().lower() not in {t.lower() for t in meta.allowed_tools}
                ):
                    raise SecretsError(
                        f"Secret {name!r} is not authorized for tool '{tool}'"
                    )
            if name in self._secrets:
                return self._secrets[name]
            if self._env_prefix is not None:
                env_val = os.environ.get(f"{self._env_prefix}{name}")
                if env_val:
                    self._secrets[name] = env_val
                    self._metadata.setdefault(name, SecretMetadata(name=name))
                    return env_val
            if self._external_provider is not None:
                return self._external_provider.get_secret(name)
        raise SecretsError(f"Secret not found: {name!r}")

    def list_names(self) -> tuple[str, ...]:
        """Return secret identifiers only (never values)."""
        return tuple(sorted(self._secrets.keys()))

    def redact(self, text: str) -> str:
        """Scrub any known (including rotated/revoked) secret values from logs or errors."""
        redacted = text
        with self._lock:
            vals = set(self._secrets.values()) | self._redaction_values
        # Replace longest secrets first to avoid partial prefix leakage.
        for val in sorted(vals, key=len, reverse=True):
            if val and val in redacted:
                redacted = redacted.replace(val, "[REDACTED]")
        return redacted
