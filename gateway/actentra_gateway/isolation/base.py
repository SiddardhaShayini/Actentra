"""Base isolation contracts, capability profiles, and truthful guarantee models."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, Literal, Protocol

IsolationBackendName = Literal[
    "win32_restricted",
    "win32_appcontainer",
    "linux_namespace_landlock",
    "linux_landlock_seccomp",
    "macos_seatbelt",
    "tier2_microvm",
]


class SandboxViolationError(PermissionError):
    """Raised fail-closed when OS isolation cannot be established or is violated."""


@dataclass(frozen=True, slots=True)
class IsolationGuarantees:
    """Truthful declaration of which restrictions are OS-kernel enforced vs. executor-enforced."""

    backend: IsolationBackendName
    os_enforces_fs_write: bool
    os_enforces_fs_read_control_dir: bool
    os_enforces_fs_read_host: bool
    os_enforces_network: bool
    os_enforces_process_limit: bool
    os_enforces_memory_limit: bool
    os_enforces_handle_isolation: bool
    os_enforces_ui_isolation: bool
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "os_enforces_fs_write": self.os_enforces_fs_write,
            "os_enforces_fs_read_control_dir": self.os_enforces_fs_read_control_dir,
            "os_enforces_fs_read_host": self.os_enforces_fs_read_host,
            "os_enforces_network": self.os_enforces_network,
            "os_enforces_process_limit": self.os_enforces_process_limit,
            "os_enforces_memory_limit": self.os_enforces_memory_limit,
            "os_enforces_handle_isolation": self.os_enforces_handle_isolation,
            "os_enforces_ui_isolation": self.os_enforces_ui_isolation,
            "notes": list(self.notes),
        }


@dataclass(frozen=True, slots=True)
class WorkerCapabilityProfile:
    """Explicit least-privilege OS and executor capability profile for one worker."""

    worker_id: str
    allowed_tools: tuple[str, ...]
    workspace_root: Path | None = None
    sqlite_db_path: Path | None = None
    control_dir: Path | None = None
    temp_dir: Path | None = None
    allow_network: bool = False
    allowed_hosts: tuple[str, ...] = ()
    allow_private_ips: bool = False
    max_memory_bytes: int = 256 * 1024 * 1024  # 256 MiB
    max_processes: int = 1
    timeout_seconds: float = 30.0
    max_disk_bytes: int = 64 * 1024 * 1024  # 64 MiB
    require_network_os_isolation: bool = False


class SandboxedProcess(Protocol):
    """Handle to an OS-isolated running worker process."""

    @property
    def pid(self) -> int: ...

    @property
    def stdin(self) -> IO[bytes]: ...

    @property
    def stdout(self) -> IO[bytes]: ...

    @property
    def stderr(self) -> IO[bytes]: ...

    @property
    def guarantees(self) -> IsolationGuarantees: ...

    def poll(self) -> int | None: ...

    def wait(self, timeout: float | None = None) -> int: ...

    def terminate_tree(self) -> None: ...

    def cleanup(self) -> None: ...


class WorkerSandbox(Protocol):
    """Platform-specific OS sandbox spawner."""

    @property
    def backend_name(self) -> IsolationBackendName: ...

    def spawn(
        self,
        cmd: list[str],
        *,
        profile: WorkerCapabilityProfile,
        env: dict[str, str],
        cwd: Path,
    ) -> SandboxedProcess: ...
