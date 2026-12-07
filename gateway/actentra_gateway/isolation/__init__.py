"""OS isolation backends for Actentra Mode B Isolated Workers."""

from __future__ import annotations

import sys

from actentra_gateway.isolation.base import (
    IsolationBackendName,
    IsolationGuarantees,
    SandboxedProcess,
    SandboxViolationError,
    WorkerCapabilityProfile,
    WorkerSandbox,
)
from actentra_gateway.isolation.linux_sandbox import LinuxNamespaceSandbox
from actentra_gateway.isolation.macos_sandbox import MacOSSeatbeltSandbox
from actentra_gateway.isolation.tier2 import (
    Tier2Availability,
    Tier2MicroVMSandbox,
    check_tier2_availability,
)
from actentra_gateway.isolation.win32_sandbox import (
    Win32AppContainerSandbox,
    Win32RestrictedSandbox,
    get_current_integrity_rid,
    grant_low_il_workspace,
    protect_control_directory,
)


def select_tier1_sandbox(*, require_appcontainer: bool = False) -> WorkerSandbox:
    """Select the active platform Tier 1 OS sandbox (never falls back to unsandboxed)."""
    if sys.platform == "win32":
        if require_appcontainer:
            return Win32AppContainerSandbox()
        return Win32RestrictedSandbox()
    if sys.platform.startswith("linux"):
        return LinuxNamespaceSandbox()
    if sys.platform == "darwin":
        return MacOSSeatbeltSandbox()
    raise SandboxViolationError(f"No Tier 1 OS sandbox available for platform {sys.platform!r}")


__all__ = [
    "IsolationBackendName",
    "IsolationGuarantees",
    "LinuxNamespaceSandbox",
    "MacOSSeatbeltSandbox",
    "SandboxedProcess",
    "SandboxViolationError",
    "Tier2Availability",
    "Tier2MicroVMSandbox",
    "Win32AppContainerSandbox",
    "Win32RestrictedSandbox",
    "WorkerCapabilityProfile",
    "WorkerSandbox",
    "check_tier2_availability",
    "get_current_integrity_rid",
    "grant_low_il_workspace",
    "protect_control_directory",
    "select_tier1_sandbox",
]
