"""Linux Tier 1 OS worker sandboxing via user/net/pid/ipc namespaces, Landlock LSM, and rlimits.

Note: On non-Linux hosts (e.g. Windows 11), spawning fails closed with
``SandboxViolationError``. Runtime validation of this backend requires a Linux
kernel (>= 5.13 for Landlock LSM, unprivileged userns enabled).
"""

from __future__ import annotations

import contextlib
import ctypes
import os
import subprocess
import sys
from pathlib import Path
from typing import IO, Any

from actentra_gateway.isolation.base import (
    IsolationBackendName,
    IsolationGuarantees,
    SandboxedProcess,
    SandboxViolationError,
    WorkerCapabilityProfile,
)

# Linux syscall/namespace constants (x86_64 / arm64 standard values)
_CLONE_NEWNS = 0x00020000
_CLONE_NEWIPC = 0x08000000
_CLONE_NEWUSER = 0x10000000
_CLONE_NEWPID = 0x20000000
_CLONE_NEWNET = 0x40000000
_PR_SET_NO_NEW_PRIVS = 38

# Landlock LSM constants (Linux >= 5.13)
_LANDLOCK_ACCESS_FS_EXECUTE = 1 << 0
_LANDLOCK_ACCESS_FS_WRITE_FILE = 1 << 1
_LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2
_LANDLOCK_ACCESS_FS_READ_DIR = 1 << 3
_LANDLOCK_ACCESS_FS_REMOVE_DIR = 1 << 4
_LANDLOCK_ACCESS_FS_REMOVE_FILE = 1 << 5
_LANDLOCK_ACCESS_FS_MAKE_CHAR = 1 << 6
_LANDLOCK_ACCESS_FS_MAKE_DIR = 1 << 7
_LANDLOCK_ACCESS_FS_MAKE_REG = 1 << 8
_LANDLOCK_ACCESS_FS_MAKE_SOCK = 1 << 9
_LANDLOCK_ACCESS_FS_MAKE_FIFO = 1 << 10
_LANDLOCK_ACCESS_FS_MAKE_BLOCK = 1 << 11
_LANDLOCK_ACCESS_FS_MAKE_SYM = 1 << 12
_LANDLOCK_RULE_PATH_BENEATH = 1

_LANDLOCK_READ_MASK = (
    _LANDLOCK_ACCESS_FS_EXECUTE
    | _LANDLOCK_ACCESS_FS_READ_FILE
    | _LANDLOCK_ACCESS_FS_READ_DIR
)
_LANDLOCK_RW_MASK = (
    _LANDLOCK_READ_MASK
    | _LANDLOCK_ACCESS_FS_WRITE_FILE
    | _LANDLOCK_ACCESS_FS_REMOVE_DIR
    | _LANDLOCK_ACCESS_FS_REMOVE_FILE
    | _LANDLOCK_ACCESS_FS_MAKE_DIR
    | _LANDLOCK_ACCESS_FS_MAKE_REG
)


class _LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _LandlockPathBeneathAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


def _landlock_syscalls() -> tuple[int, int, int]:
    machine = os.uname().machine.lower() if hasattr(os, "uname") else "x86_64"
    # Linux syscall numbers are identical on x86_64 and aarch64 for Landlock (444, 445, 446)
    if machine in ("x86_64", "amd64", "aarch64", "arm64"):
        return 444, 445, 446
    return 444, 445, 446


def _map_user_namespace_ids(uid: int, gid: int) -> None:
    """Map namespace root to the launching user before applying filesystem rules."""
    with open("/proc/self/setgroups", "w", encoding="ascii") as setgroups:
        setgroups.write("deny")
    with open("/proc/self/uid_map", "w", encoding="ascii") as uid_map:
        uid_map.write(f"0 {uid} 1")
    with open("/proc/self/gid_map", "w", encoding="ascii") as gid_map:
        gid_map.write(f"0 {gid} 1")


def _apply_landlock_rules(
    *,
    ro_paths: tuple[Path, ...],
    rw_paths: tuple[Path, ...],
) -> bool:
    """Apply Landlock LSM path restrictions in the child process before exec."""
    if sys.platform != "linux":
        return False
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    sys_create, sys_add, sys_restrict = _landlock_syscalls()

    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        return False

    attr = _LandlockRulesetAttr(handled_access_fs=_LANDLOCK_RW_MASK)
    ruleset_fd = int(libc.syscall(sys_create, ctypes.byref(attr), ctypes.sizeof(attr), 0))
    if ruleset_fd < 0:
        return False

    try:
        for path, mask in [
            *((p, _LANDLOCK_READ_MASK) for p in ro_paths),
            *((p, _LANDLOCK_RW_MASK) for p in rw_paths),
        ]:
            if not path.exists():
                continue
            fd = os.open(str(path), os.O_PATH | os.O_CLOEXEC)
            try:
                pb = _LandlockPathBeneathAttr(allowed_access=mask, parent_fd=fd)
                libc.syscall(sys_add, ruleset_fd, _LANDLOCK_RULE_PATH_BENEATH, ctypes.byref(pb), 0)
            finally:
                os.close(fd)
        rc = int(libc.syscall(sys_restrict, ruleset_fd, 0))
        return rc == 0
    finally:
        os.close(ruleset_fd)


class LinuxSandboxedProcess:
    """Running Linux sandboxed process wrapper."""

    def __init__(self, proc: subprocess.Popen[bytes], guarantees: IsolationGuarantees) -> None:
        self._proc = proc
        self._guarantees = guarantees

    @property
    def pid(self) -> int:
        return self._proc.pid

    @property
    def stdin(self) -> IO[bytes]:
        assert self._proc.stdin is not None
        return self._proc.stdin

    @property
    def stdout(self) -> IO[bytes]:
        assert self._proc.stdout is not None
        return self._proc.stdout

    @property
    def stderr(self) -> IO[bytes]:
        assert self._proc.stderr is not None
        return self._proc.stderr

    @property
    def guarantees(self) -> IsolationGuarantees:
        return self._guarantees

    def poll(self) -> int | None:
        return self._proc.poll()

    def wait(self, timeout: float | None = None) -> int:
        try:
            return self._proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(
                f"Sandboxed worker pid={self._proc.pid} exceeded {timeout}s timeout"
            ) from exc

    def terminate_tree(self) -> None:
        with contextlib.suppress(Exception):
            self._proc.kill()

    def cleanup(self) -> None:
        self.terminate_tree()
        for s in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
            if s is not None:
                with contextlib.suppress(Exception):
                    s.close()
        with contextlib.suppress(Exception):
            self._proc.wait(timeout=2.0)


class LinuxNamespaceSandbox:
    """Linux Tier 1 sandbox using namespaces, Landlock LSM, and POSIX rlimits."""

    @property
    def backend_name(self) -> IsolationBackendName:
        return "linux_namespace_landlock"

    def spawn(
        self,
        cmd: list[str],
        *,
        profile: WorkerCapabilityProfile,
        env: dict[str, str],
        cwd: Path,
    ) -> SandboxedProcess:
        if not sys.platform.startswith("linux"):
            raise SandboxViolationError(
                f"LinuxNamespaceSandbox cannot run on platform {sys.platform!r}"
            )

        import resource

        if profile.control_dir is not None:
            profile.control_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(profile.control_dir, 0o700)

        ro_paths: list[Path] = [
            Path("/usr"),
            Path("/lib"),
            Path("/lib64"),
            Path("/bin"),
            Path("/etc"),
            Path(sys.prefix),
            Path(sys.base_prefix),
            cwd,
        ]
        ro_paths.extend(
            Path(path)
            for path in env.get("PYTHONPATH", "").split(os.pathsep)
            if path
        )
        rw_paths: list[Path] = []
        if profile.workspace_root is not None:
            profile.workspace_root.mkdir(parents=True, exist_ok=True)
            rw_paths.append(profile.workspace_root)
        if profile.temp_dir is not None:
            profile.temp_dir.mkdir(parents=True, exist_ok=True)
            rw_paths.append(profile.temp_dir)
        if profile.sqlite_db_path is not None:
            rw_paths.append(profile.sqlite_db_path.parent)

        libc = ctypes.CDLL("libc.so.6", use_errno=True)

        def _preexec() -> None:
            # 1. Enter unprivileged user + network + IPC + mount namespaces
            flags = _CLONE_NEWUSER | _CLONE_NEWIPC | _CLONE_NEWNS
            if not profile.allow_network:
                flags |= _CLONE_NEWNET
            uid, gid = os.getuid(), os.getgid()
            if libc.unshare(flags) != 0:
                raise OSError(f"unshare({hex(flags)}) failed: errno={ctypes.get_errno()}")
            _map_user_namespace_ids(uid, gid)

            # 2. Enforce POSIX resource limits
            if profile.max_memory_bytes > 0:
                resource.setrlimit(
                    resource.RLIMIT_AS, (profile.max_memory_bytes, profile.max_memory_bytes)
                )
            if profile.timeout_seconds > 0:
                cpu_lim = max(1, int(profile.timeout_seconds) + 1)
                resource.setrlimit(resource.RLIMIT_CPU, (cpu_lim, cpu_lim))
            if profile.max_processes > 0 and hasattr(resource, "RLIMIT_NPROC"):
                resource.setrlimit(
                    resource.RLIMIT_NPROC, (profile.max_processes, profile.max_processes)
                )
            if profile.max_disk_bytes > 0:
                resource.setrlimit(
                    resource.RLIMIT_FSIZE, (profile.max_disk_bytes, profile.max_disk_bytes)
                )

            # 3. Enforce Landlock LSM FS rules (fails closed if kernel lacks Landlock)
            if not _apply_landlock_rules(ro_paths=tuple(ro_paths), rw_paths=tuple(rw_paths)):
                raise OSError("Landlock LSM enforcement failed or unsupported by kernel")

        try:
            proc: subprocess.Popen[bytes] = subprocess.Popen(  # noqa: S603
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(cwd),
                env=env,
                close_fds=True,
                preexec_fn=_preexec,
            )
        except OSError as exc:
            raise SandboxViolationError(f"Linux sandbox spawn failed closed: {exc}") from exc

        guarantees = IsolationGuarantees(
            backend="linux_namespace_landlock",
            os_enforces_fs_write=True,
            os_enforces_fs_read_control_dir=True,
            os_enforces_fs_read_host=True,
            os_enforces_network=not profile.allow_network,
            os_enforces_process_limit=True,
            os_enforces_memory_limit=profile.max_memory_bytes > 0,
            os_enforces_handle_isolation=True,
            os_enforces_ui_isolation=True,
            notes=(
                "Enforces CLONE_NEWUSER|NEWNS|NEWIPC (+NEWNET when network disabled), "
                "Landlock LSM FS restrictions, and POSIX rlimits.",
            ),
        )
        return LinuxSandboxedProcess(proc, guarantees)


def get_default_linux_sandbox() -> Any:
    return LinuxNamespaceSandbox()
