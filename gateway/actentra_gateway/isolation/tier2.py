"""Tier 2 stronger isolation interface and host prerequisite probing.

Tier 2 targets VM / Hyper-V / microVM boundaries for untrusted third-party
plugins and arbitrary code execution. When prerequisites are unavailable on the
current host, Tier 2 fails closed rather than silently downgrading.
"""

from __future__ import annotations

import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from actentra_gateway.isolation.base import (
    IsolationBackendName,
    SandboxedProcess,
    SandboxViolationError,
    WorkerCapabilityProfile,
)


@dataclass(frozen=True, slots=True)
class Tier2Availability:
    """Truthful probe result describing whether Tier 2 isolation is runnable."""

    available: bool
    platform: str
    provider: str
    prerequisites_met: tuple[str, ...]
    missing_prerequisites: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "platform": self.platform,
            "provider": self.provider,
            "prerequisites_met": list(self.prerequisites_met),
            "missing_prerequisites": list(self.missing_prerequisites),
        }


def check_tier2_availability() -> Tier2Availability:
    """Probe whether a Tier 2 microVM/Hyper-V runtime is available on this host."""
    if sys.platform == "win32":
        met: list[str] = []
        missing: list[str] = []
        if shutil.which("docker") is not None:
            met.append("docker_cli")
        else:
            missing.append("docker_cli_or_hyperv_container_runtime")
        if shutil.which("wsl") is not None:
            met.append("wsl_cli")
        else:
            missing.append("wsl2_runtime")
        # Require an explicit configured VM/container runtime rather than assuming Windows Home
        # or unconfigured WSL2 provides active Hyper-V isolation.
        missing.append("verified_hyperv_or_microvm_isolation_daemon")
        return Tier2Availability(
            available=False,
            platform="win32",
            provider="hyperv_or_wsl2_microvm",
            prerequisites_met=tuple(met),
            missing_prerequisites=tuple(missing),
        )

    if sys.platform.startswith("linux"):
        met = []
        missing = []
        if Path("/dev/kvm").exists():
            met.append("dev_kvm")
        else:
            missing.append("dev_kvm")
        if shutil.which("firecracker") is not None:
            met.append("firecracker")
        else:
            missing.append("firecracker_or_kata_runtime")
        return Tier2Availability(
            available=len(missing) == 0,
            platform="linux",
            provider="firecracker_or_kata_microvm",
            prerequisites_met=tuple(met),
            missing_prerequisites=tuple(missing),
        )

    return Tier2Availability(
        available=False,
        platform=sys.platform,
        provider="unsupported",
        prerequisites_met=(),
        missing_prerequisites=(f"unsupported_platform:{sys.platform}",),
    )


class Tier2MicroVMSandbox:
    """Fail-closed Tier 2 isolation adapter (requires verified Hyper-V/microVM runtime)."""

    @property
    def backend_name(self) -> IsolationBackendName:
        return "tier2_microvm"

    def spawn(
        self,
        cmd: list[str],
        *,
        profile: WorkerCapabilityProfile,
        env: dict[str, str],
        cwd: Path,
    ) -> SandboxedProcess:
        avail = check_tier2_availability()
        raise SandboxViolationError(
            f"Tier 2 microVM isolation is unavailable on {avail.platform} "
            f"(missing: {', '.join(avail.missing_prerequisites)}); "
            "refusing to silently downgrade to Tier 1 or Mode A"
        )
