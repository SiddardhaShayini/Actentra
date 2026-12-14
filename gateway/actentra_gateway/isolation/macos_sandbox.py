"""macOS Tier 1 worker sandboxing with Seatbelt profiles via ``sandbox-exec``."""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import IO

from actentra_gateway.isolation.base import (
    IsolationBackendName,
    IsolationGuarantees,
    SandboxedProcess,
    SandboxViolationError,
    WorkerCapabilityProfile,
)


def _sbpl_literal(value: str) -> str:
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise SandboxViolationError("macOS sandbox paths cannot contain control characters")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _resolved_path(path: Path) -> Path:
    return path.expanduser().resolve()


def _build_seatbelt_profile(
    *,
    profile: WorkerCapabilityProfile,
    executable: Path,
    cwd: Path,
    pythonpath: str = "",
) -> str:
    process_executables = [executable.expanduser(), _resolved_path(executable)]
    framework_python = (
        Path(sys.base_prefix) / "Resources" / "Python.app" / "Contents" / "MacOS" / "Python"
    )
    if framework_python.is_file():
        process_executables.extend(
            [framework_python.expanduser(), _resolved_path(framework_python)]
        )

    executable_paths = [
        Path("/System"),
        Path("/usr"),
        Path("/bin"),
        Path("/sbin"),
        Path("/etc"),
        Path("/opt/homebrew"),
        Path("/usr/local"),
        Path(sys.prefix),
        Path(sys.base_prefix),
        Path(sys.executable).parent,
        executable.parent,
    ]
    pythonpath_paths = [Path(path) for path in pythonpath.split(os.pathsep) if path]
    executable_paths.extend(pythonpath_paths)

    read_paths: list[Path] = [
        *executable_paths,
        cwd,
        Path("/Library"),
        Path("/private/var/db"),
        Path("/private/var/run"),
        Path("/private/var/select"),
        Path("/dev/fd"),
    ]
    base_prefix_path = Path(sys.base_prefix)
    if base_prefix_path.parent.name == "Versions":
        read_paths.append(base_prefix_path.parent.parent)

    write_paths: list[Path] = []
    if profile.workspace_root is not None:
        read_paths.append(profile.workspace_root)
        write_paths.append(profile.workspace_root)
    if profile.temp_dir is not None:
        read_paths.append(profile.temp_dir)
        write_paths.append(profile.temp_dir)
    if profile.sqlite_db_path is not None:
        read_paths.append(profile.sqlite_db_path.parent)
        write_paths.append(profile.sqlite_db_path.parent)

    read_literals = [
        Path("/"),
        Path("/dev/null"),
        Path("/dev/zero"),
        Path("/dev/random"),
        Path("/dev/urandom"),
        Path("/dev/dtracehelper"),
        Path("/dev/autofs_nowait"),
        Path("/dev/tty"),
    ]
    write_literals = [
        Path("/dev/null"),
        Path("/dev/dtracehelper"),
    ]

    read_rules = [
        f"(subpath {_sbpl_literal(str(_resolved_path(path)))})"
        for path in dict.fromkeys(read_paths)
    ] + [
        f"(literal {_sbpl_literal(str(path))})"
        for path in dict.fromkeys(read_literals)
    ]
    executable_rules = [
        f"(subpath {_sbpl_literal(str(_resolved_path(path)))})"
        for path in dict.fromkeys(executable_paths)
    ]
    write_rules = [
        f"(subpath {_sbpl_literal(str(_resolved_path(path)))})"
        for path in dict.fromkeys(write_paths)
    ] + [
        f"(literal {_sbpl_literal(str(path))})"
        for path in dict.fromkeys(write_literals)
    ]
    rules = [
        "(version 1)",
        "(deny default)",
        "(allow process-exec "
        + " ".join(
            f"(literal {_sbpl_literal(str(path))})" for path in dict.fromkeys(process_executables)
        )
        + ")",
        "(allow sysctl-read)",
        "(allow file-read-metadata)",
        "(allow signal (target same-sandbox))",
        "(allow process-info* (target same-sandbox))",
        "(allow mach-lookup "
        '(global-name "com.apple.system.opendirectoryd.libinfo"))',
        "(allow file-read* " + " ".join(read_rules) + ")",
        "(allow file-map-executable " + " ".join(executable_rules) + ")",
        "(allow file-write* " + " ".join(write_rules) + ")",
    ]
    if profile.control_dir is not None:
        control_dir = _sbpl_literal(str(_resolved_path(profile.control_dir)))
        rules.append(f"(deny file-read* file-write* (subpath {control_dir}))")
    if profile.allow_network:
        rules.append('(allow mach-lookup (global-name "com.apple.mDNSResponder"))')
        rules.append("(allow network-outbound)")
    return "\n".join(rules) + "\n"


class MacOSSandboxedProcess:
    """Running macOS Seatbelt-sandboxed worker process."""

    def __init__(
        self,
        proc: subprocess.Popen[bytes],
        profile_path: Path,
        guarantees: IsolationGuarantees,
        temporary_directory: tempfile.TemporaryDirectory[str] | None = None,
    ) -> None:
        self._proc = proc
        self._profile_path = profile_path
        self._guarantees = guarantees
        self._temporary_directory = temporary_directory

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
        if sys.platform != "win32":
            killpg = getattr(os, "killpg", None)
            getpgid = getattr(os, "getpgid", None)
            sigkill = getattr(signal, "SIGKILL", None)
            if callable(killpg) and callable(getpgid) and sigkill is not None:
                with contextlib.suppress(OSError):
                    killpg(getpgid(self._proc.pid), sigkill)
                    return
        with contextlib.suppress(OSError):
            self._proc.kill()

    def cleanup(self) -> None:
        self.terminate_tree()
        for stream in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self._proc.wait(timeout=2.0)
        with contextlib.suppress(FileNotFoundError):
            self._profile_path.unlink()
        if self._temporary_directory is not None:
            self._temporary_directory.cleanup()


class MacOSSeatbeltSandbox:
    """macOS Tier 1 sandbox using a deny-by-default Seatbelt profile."""

    @property
    def backend_name(self) -> IsolationBackendName:
        return "macos_seatbelt"

    def spawn(
        self,
        cmd: list[str],
        *,
        profile: WorkerCapabilityProfile,
        env: dict[str, str],
        cwd: Path,
    ) -> SandboxedProcess:
        if sys.platform != "darwin":
            raise SandboxViolationError(
                f"MacOSSeatbeltSandbox cannot run on platform {sys.platform!r}"
            )
        if not cmd:
            raise SandboxViolationError("macOS sandbox requires a worker command")

        sandbox_exec = Path("/usr/bin/sandbox-exec")
        if not sandbox_exec.is_file() or not os.access(sandbox_exec, os.X_OK):
            raise SandboxViolationError(
                "macOS Seatbelt sandbox unavailable: /usr/bin/sandbox-exec was not found"
            )
        executable = os.path.abspath(cmd[0]) if os.path.isabs(cmd[0]) else None
        if executable is None:
            executable = shutil.which(cmd[0], path=env.get("PATH"))
        if executable is None:
            raise SandboxViolationError(
                f"macOS sandbox worker executable was not found: {cmd[0]!r}"
            )

        owned_tempdir: tempfile.TemporaryDirectory[str] | None = None
        if profile.temp_dir is not None:
            profile_dir = profile.temp_dir
            profile_dir.mkdir(parents=True, exist_ok=True)
        else:
            owned_tempdir = tempfile.TemporaryDirectory(prefix="actentra_macos_")
            profile_dir = Path(owned_tempdir.name)

        profile_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                prefix="seatbelt_",
                suffix=".sb",
                dir=profile_dir,
                delete=False,
            ) as profile_file:
                profile_path = Path(profile_file.name)
                profile_file.write(
                    _build_seatbelt_profile(
                        profile=profile,
                        executable=Path(executable),
                        cwd=cwd,
                        pythonpath=env.get("PYTHONPATH", ""),
                    )
                )
            os.chmod(profile_path, 0o600)
            proc = subprocess.Popen(  # noqa: S603
                [str(sandbox_exec), "-f", str(profile_path), executable, *cmd[1:]],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(cwd),
                env=env,
                close_fds=True,
                start_new_session=True,
            )
        except OSError as exc:
            if profile_path is not None:
                with contextlib.suppress(FileNotFoundError):
                    profile_path.unlink()
            if owned_tempdir is not None:
                owned_tempdir.cleanup()
            raise SandboxViolationError(
                f"macOS Seatbelt sandbox spawn failed closed: {exc}"
            ) from exc
        except Exception:
            if profile_path is not None:
                with contextlib.suppress(FileNotFoundError):
                    profile_path.unlink()
            if owned_tempdir is not None:
                owned_tempdir.cleanup()
            raise

        guarantees = IsolationGuarantees(
            backend="macos_seatbelt",
            os_enforces_fs_write=True,
            os_enforces_fs_read_control_dir=True,
            os_enforces_fs_read_host=True,
            os_enforces_network=not profile.allow_network,
            os_enforces_process_limit=False,
            os_enforces_memory_limit=False,
            os_enforces_handle_isolation=True,
            os_enforces_ui_isolation=False,
            notes=(
                "Enforces a deny-by-default macOS Seatbelt file and network profile.",
                "Process, memory, and UI isolation limits are not enforced by this backend.",
            ),
        )
        return MacOSSandboxedProcess(proc, profile_path, guarantees, owned_tempdir)
