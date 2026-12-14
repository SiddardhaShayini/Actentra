"""Linux Tier 1 OS worker sandboxing via namespaces, Landlock LSM, seccomp, and rlimits.

Note: On non-Linux hosts (e.g. Windows 11), spawning fails closed with
``SandboxViolationError``. Landlock requires Linux kernel >= 5.13. When the host
restricts unprivileged namespaces, Landlock and seccomp remain mandatory.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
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
_PR_SET_SECCOMP = 22
_SECCOMP_MODE_FILTER = 2
_SECCOMP_RET_ALLOW = 0x7FFF0000
_SECCOMP_RET_ERRNO = 0x00050000
_BPF_LD_W_ABS = 0x20
_BPF_JMP_JSET_K = 0x45
_BPF_JMP_JEQ_K = 0x15
_BPF_RET_K = 0x06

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
    | _LANDLOCK_ACCESS_FS_MAKE_CHAR
    | _LANDLOCK_ACCESS_FS_MAKE_DIR
    | _LANDLOCK_ACCESS_FS_MAKE_REG
    | _LANDLOCK_ACCESS_FS_MAKE_SOCK
    | _LANDLOCK_ACCESS_FS_MAKE_FIFO
    | _LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | _LANDLOCK_ACCESS_FS_MAKE_SYM
)


class _LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _LandlockPathBeneathAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint32),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(_SockFilter))]


def _landlock_syscalls() -> tuple[int, int, int]:
    machine = os.uname().machine.lower() if hasattr(os, "uname") else "x86_64"
    # Linux syscall numbers are identical on x86_64 and aarch64 for Landlock (444, 445, 446)
    if machine in ("x86_64", "amd64", "aarch64", "arm64"):
        return 444, 445, 446
    return 444, 445, 446


def _apply_network_seccomp() -> bool:
    """Block socket syscalls when network namespaces are unavailable."""
    machine = os.uname().machine.lower() if hasattr(os, "uname") else ""
    denied_syscalls: tuple[int, ...]
    if machine in ("x86_64", "amd64"):
        denied_syscalls = (
            41,
            42,
            43,
            44,
            45,
            46,
            47,
            48,
            49,
            50,
            51,
            52,
            53,
            288,
            299,
            307,
            425,
        )
    elif machine in ("aarch64", "arm64"):
        denied_syscalls = (
            198,
            199,
            200,
            201,
            202,
            203,
            204,
            205,
            206,
            207,
            208,
            209,
            210,
            211,
            212,
            242,
            243,
            269,
            425,
        )
    else:
        return False

    audit_arch = (
        0xC000003E
        if machine in ("x86_64", "amd64")
        else 0xC00000B7
    )
    instructions: list[tuple[int, int, int, int]] = [
        (_BPF_LD_W_ABS, 0, 0, 4),
        (_BPF_JMP_JEQ_K, 1, 0, audit_arch),
        (_BPF_RET_K, 0, 0, _SECCOMP_RET_ERRNO | errno.EPERM),
        (_BPF_LD_W_ABS, 0, 0, 0),
    ]
    if machine in ("x86_64", "amd64"):
        instructions.extend(
            (
                (_BPF_JMP_JSET_K, 0, 1, 0x40000000),
                (_BPF_RET_K, 0, 0, _SECCOMP_RET_ERRNO | errno.EPERM),
            )
        )
    for syscall_number in denied_syscalls:
        instructions.extend(
            (
                (_BPF_JMP_JEQ_K, 0, 1, syscall_number),
                (_BPF_RET_K, 0, 0, _SECCOMP_RET_ERRNO | errno.EPERM),
            )
        )
    instructions.append((_BPF_RET_K, 0, 0, _SECCOMP_RET_ALLOW))
    filters = (_SockFilter * len(instructions))(
        *(_SockFilter(code, jt, jf, value) for code, jt, jf, value in instructions)
    )
    program = _SockFprog(len(filters), filters)
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    result = int(libc.prctl(_PR_SET_SECCOMP, _SECCOMP_MODE_FILTER, ctypes.byref(program)))
    return result == 0


def _map_user_namespace_ids(uid: int, gid: int) -> None:
    """Map namespace root to the launching user before applying filesystem rules."""
    with open("/proc/self/setgroups", "w", encoding="ascii") as setgroups:
        setgroups.write("deny")
    with open("/proc/self/uid_map", "w", encoding="ascii") as uid_map:
        uid_map.write(f"0 {uid} 1")
    with open("/proc/self/gid_map", "w", encoding="ascii") as gid_map:
        gid_map.write(f"0 {gid} 1")


def _probe_user_namespace(flags: int, uid: int, gid: int) -> bool:
    """Check namespace creation and ID mapping in a disposable child process."""
    probe_script = """
import ctypes
import errno
import os
import sys

libc = ctypes.CDLL("libc.so.6", use_errno=True)
flags, uid, gid = map(int, sys.argv[1:])
failure = None
if libc.unshare(flags) != 0:
    failure = ctypes.get_errno()
else:
    try:
        with open("/proc/self/setgroups", "w", encoding="ascii") as stream:
            stream.write("deny")
        with open("/proc/self/uid_map", "w", encoding="ascii") as stream:
            stream.write(f"0 {uid} 1")
        with open("/proc/self/gid_map", "w", encoding="ascii") as stream:
            stream.write(f"0 {gid} 1")
    except OSError as exc:
        failure = exc.errno

if failure is None:
    print("available")
elif failure in (errno.EACCES, errno.EINVAL, errno.EPERM, errno.ENOSYS):
    print(f"unavailable:{failure}")
else:
    print(f"error:{failure}")
"""
    try:
        result = subprocess.run(  # noqa: S603
            [
                sys.executable,
                "-c",
                probe_script,
                str(flags),
                str(uid),
                str(gid),
            ],
            capture_output=True,
            check=False,
            env={"PATH": os.environ.get("PATH", "")},
            text=True,
            timeout=10.0,
        )
    except subprocess.TimeoutExpired as exc:
        raise SandboxViolationError("Linux user namespace capability probe timed out") from exc

    output = result.stdout.strip()
    if result.returncode == 0 and output == "available":
        return True
    if result.returncode == 0 and output.startswith("unavailable:"):
        return False
    raise SandboxViolationError(
        f"Linux user namespace capability probe failed: "
        f"{output or result.stderr.strip() or result.returncode}"
    )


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
    """Linux Tier 1 sandbox using namespaces or Landlock/seccomp and POSIX rlimits."""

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
            ctrl_resolved = profile.control_dir.resolve()
            for candidate in (
                profile.workspace_root,
                profile.temp_dir,
                profile.sqlite_db_path.parent if profile.sqlite_db_path is not None else None,
            ):
                if candidate is not None:
                    cand_resolved = candidate.resolve()
                    if (
                        ctrl_resolved == cand_resolved
                        or cand_resolved in ctrl_resolved.parents
                        or ctrl_resolved in cand_resolved.parents
                    ):
                        raise SandboxViolationError(
                            f"control_dir '{ctrl_resolved}' must not overlap "
                            f"worker path '{cand_resolved}'"
                        )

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
        flags = _CLONE_NEWUSER | _CLONE_NEWIPC | _CLONE_NEWNS
        if not profile.allow_network:
            flags |= _CLONE_NEWNET
        namespace_available = _probe_user_namespace(flags, os.getuid(), os.getgid())
        status_read_fd, status_write_fd = os.pipe()

        def _preexec() -> None:
            stage = "namespace_setup"
            try:
                namespace_unavailable = not namespace_available
                if namespace_available:
                    if libc.unshare(flags) != 0:
                        raise OSError(
                            f"unshare({hex(flags)}) failed: errno={ctypes.get_errno()}"
                        )
                    _map_user_namespace_ids(os.getuid(), os.getgid())

                stage = "resource_limits"
                if profile.max_memory_bytes > 0:
                    resource.setrlimit(
                        resource.RLIMIT_AS,
                        (profile.max_memory_bytes, profile.max_memory_bytes),
                    )
                if profile.timeout_seconds > 0:
                    cpu_lim = max(1, int(profile.timeout_seconds) + 1)
                    resource.setrlimit(resource.RLIMIT_CPU, (cpu_lim, cpu_lim))
                if profile.max_processes > 0 and hasattr(resource, "RLIMIT_NPROC"):
                    resource.setrlimit(
                        resource.RLIMIT_NPROC,
                        (profile.max_processes, profile.max_processes),
                    )
                if profile.max_disk_bytes > 0:
                    resource.setrlimit(
                        resource.RLIMIT_FSIZE,
                        (profile.max_disk_bytes, profile.max_disk_bytes),
                    )

                stage = "landlock"
                if not _apply_landlock_rules(ro_paths=tuple(ro_paths), rw_paths=tuple(rw_paths)):
                    raise OSError("Landlock LSM enforcement failed or unsupported by kernel")
                if (
                    namespace_unavailable
                    and not profile.allow_network
                    and not _apply_network_seccomp()
                ):
                    stage = "seccomp"
                    raise OSError(
                        "Network namespace unavailable and seccomp enforcement failed"
                    )
                os.write(
                    status_write_fd,
                    b"fallback" if namespace_unavailable else b"namespace",
                )
                os.close(status_write_fd)
            except Exception as exc:
                error = f"error:{stage}:{type(exc).__name__}:{getattr(exc, 'errno', '')}"
                with contextlib.suppress(OSError):
                    os.write(status_write_fd, error.encode("ascii", errors="replace")[:256])
                raise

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
                pass_fds=(status_write_fd,),
            )
        except Exception as exc:
            os.close(status_write_fd)
            setup_error = os.read(status_read_fd, 256).decode("ascii", errors="replace")
            os.close(status_read_fd)
            if setup_error.startswith("error:"):
                raise SandboxViolationError(
                    f"Linux sandbox setup failed closed ({setup_error})"
                ) from exc
            if isinstance(exc, OSError):
                raise SandboxViolationError(
                    f"Linux sandbox spawn failed closed: {exc}"
                ) from exc
            raise

        os.close(status_write_fd)
        startup_mode = os.read(status_read_fd, 9)
        os.close(status_read_fd)
        if startup_mode not in (b"fallback", b"namespace"):
            proc.kill()
            proc.wait()
            raise SandboxViolationError("Linux sandbox setup did not report its isolation mode")
        namespace_unavailable = startup_mode == b"fallback"

        guarantees = IsolationGuarantees(
            backend=(
                "linux_landlock_seccomp"
                if namespace_unavailable
                else "linux_namespace_landlock"
            ),
            os_enforces_fs_write=True,
            os_enforces_fs_read_control_dir=True,
            os_enforces_fs_read_host=True,
            os_enforces_network=not profile.allow_network,
            os_enforces_process_limit=True,
            os_enforces_memory_limit=profile.max_memory_bytes > 0,
            os_enforces_handle_isolation=True,
            os_enforces_ui_isolation=not namespace_unavailable,
            notes=(
                "Unprivileged namespaces unavailable; enforces Landlock filesystem rules, "
                "seccomp network denial when disabled, and POSIX rlimits."
                if namespace_unavailable
                else "Enforces CLONE_NEWUSER|NEWNS|NEWIPC (+NEWNET when network disabled), "
                "Landlock LSM FS restrictions, and POSIX rlimits.",
            ),
        )
        return LinuxSandboxedProcess(proc, guarantees)


def get_default_linux_sandbox() -> Any:
    return LinuxNamespaceSandbox()
