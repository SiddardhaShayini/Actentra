"""Windows 11 Tier 1 OS worker sandboxing: Restricted Tokens, Low IL, AppContainer, Job Objects."""

from __future__ import annotations

import contextlib
import ctypes
import os
import subprocess
import sys
import uuid
from ctypes import wintypes
from pathlib import Path
from typing import IO, Any

from actentra_gateway.isolation.base import (
    IsolationBackendName,
    IsolationGuarantees,
    SandboxedProcess,
    SandboxViolationError,
    WorkerCapabilityProfile,
)

# Win32 Constants
_TOKEN_ASSIGN_PRIMARY = 0x0001
_TOKEN_DUPLICATE = 0x0002
_TOKEN_QUERY = 0x0008
_TOKEN_ADJUST_DEFAULT = 0x0080
_TOKEN_ADJUST_SESSIONID = 0x0100
_TOKEN_ACCESS = (
    _TOKEN_ASSIGN_PRIMARY
    | _TOKEN_DUPLICATE
    | _TOKEN_QUERY
    | _TOKEN_ADJUST_DEFAULT
    | _TOKEN_ADJUST_SESSIONID
)
_DISABLE_MAX_PRIVILEGE = 0x1
_TOKEN_INTEGRITY_LEVEL = 25
_SE_GROUP_INTEGRITY = 0x00000020
_SE_FILE_OBJECT = 1
_LABEL_SECURITY_INFORMATION = 0x00000010
_SDDL_REVISION_1 = 1

_JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
_JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
_JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
_JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_BASIC_UI_RESTRICTIONS = 4
_JOB_OBJECT_UILIMIT_ALL = 0x000000FF

_CREATE_SUSPENDED = 0x00000004
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_CREATE_NO_WINDOW = 0x08000000
_EXTENDED_STARTUPINFO_PRESENT = 0x00080000
_STARTF_USESTDHANDLES = 0x00000100
_HANDLE_FLAG_INHERIT = 0x00000001

_PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
_PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
_WAIT_TIMEOUT = 0x00000102
_STILL_ACTIVE = 259


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", wintypes.LPVOID),
        ("bInheritHandle", wintypes.BOOL),
    ]


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Sid", wintypes.LPVOID),
        ("Attributes", wintypes.DWORD),
    ]


class _TOKEN_MANDATORY_LABEL(ctypes.Structure):
    _fields_ = [("Label", _SID_AND_ATTRIBUTES)]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _JOBOBJECT_BASIC_UI_RESTRICTIONS(ctypes.Structure):
    _fields_ = [("UIRestrictionsClass", wintypes.DWORD)]


class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class _STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [
        ("StartupInfo", _STARTUPINFOW),
        ("lpAttributeList", wintypes.LPVOID),
    ]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


class _SECURITY_CAPABILITIES(ctypes.Structure):
    _fields_ = [
        ("AppContainerSid", wintypes.LPVOID),
        ("Capabilities", wintypes.LPVOID),
        ("CapabilityCount", wintypes.DWORD),
        ("Reserved", wintypes.DWORD),
    ]


def _win32_libs() -> tuple[Any, Any, Any]:
    if sys.platform != "win32":
        raise SandboxViolationError("Win32 sandbox is only available on Windows")
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    userenv = ctypes.WinDLL("userenv", use_last_error=True)

    k32.GetCurrentProcess.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.LocalFree.argtypes = [wintypes.LPVOID]
    k32.LocalFree.restype = wintypes.LPVOID
    k32.CreatePipe.argtypes = [
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(_SECURITY_ATTRIBUTES),
        wintypes.DWORD,
    ]
    k32.CreatePipe.restype = wintypes.BOOL
    k32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
    k32.SetHandleInformation.restype = wintypes.BOOL
    k32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        wintypes.INT,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    k32.SetInformationJobObject.restype = wintypes.BOOL
    k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    k32.AssignProcessToJobObject.restype = wintypes.BOOL
    k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    k32.TerminateJobObject.restype = wintypes.BOOL
    k32.ResumeThread.argtypes = [wintypes.HANDLE]
    k32.ResumeThread.restype = wintypes.DWORD
    k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k32.GetExitCodeProcess.restype = wintypes.BOOL
    k32.InitializeProcThreadAttributeList.argtypes = [
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    k32.InitializeProcThreadAttributeList.restype = wintypes.BOOL
    k32.UpdateProcThreadAttribute.argtypes = [
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.c_size_t,
        wintypes.LPVOID,
        ctypes.c_size_t,
        wintypes.LPVOID,
        wintypes.LPVOID,
    ]
    k32.UpdateProcThreadAttribute.restype = wintypes.BOOL
    k32.DeleteProcThreadAttributeList.argtypes = [wintypes.LPVOID]
    k32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.BOOL,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.LPCWSTR,
        wintypes.LPVOID,
        ctypes.POINTER(_PROCESS_INFORMATION),
    ]
    k32.CreateProcessW.restype = wintypes.BOOL

    adv.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    adv.OpenProcessToken.restype = wintypes.BOOL
    adv.CreateRestrictedToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.LPVOID,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    adv.CreateRestrictedToken.restype = wintypes.BOOL
    adv.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.LPVOID)]
    adv.ConvertStringSidToSidW.restype = wintypes.BOOL
    adv.SetTokenInformation.argtypes = [
        wintypes.HANDLE,
        wintypes.INT,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    adv.SetTokenInformation.restype = wintypes.BOOL
    adv.CreateProcessAsUserW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.BOOL,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.LPCWSTR,
        wintypes.LPVOID,
        ctypes.POINTER(_PROCESS_INFORMATION),
    ]
    adv.CreateProcessAsUserW.restype = wintypes.BOOL
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.LPVOID),
        wintypes.LPVOID,
    ]
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    adv.GetSecurityDescriptorSacl.argtypes = [
        wintypes.LPVOID,
        ctypes.POINTER(wintypes.BOOL),
        ctypes.POINTER(wintypes.LPVOID),
        ctypes.POINTER(wintypes.BOOL),
    ]
    adv.GetSecurityDescriptorSacl.restype = wintypes.BOOL
    adv.SetNamedSecurityInfoW.argtypes = [
        wintypes.LPWSTR,
        wintypes.INT,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.LPVOID,
    ]
    adv.SetNamedSecurityInfoW.restype = wintypes.DWORD

    userenv.CreateAppContainerProfile.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.LPVOID),
    ]
    userenv.CreateAppContainerProfile.restype = ctypes.c_long
    userenv.DeleteAppContainerProfile.argtypes = [wintypes.LPCWSTR]
    userenv.DeleteAppContainerProfile.restype = ctypes.c_long
    return k32, adv, userenv


def _last_win_error() -> int:
    fn = getattr(ctypes, "get_last_error", None)
    return int(fn()) if callable(fn) else 0


def _apply_sddl_label(target_path: Path, sddl: str) -> None:
    k32, adv, _ = _win32_libs()
    sd = wintypes.LPVOID()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, _SDDL_REVISION_1, ctypes.byref(sd), None
    ):
        err = _last_win_error()
        raise SandboxViolationError(f"Failed to parse SDDL label {sddl!r}: winerr={err}")
    try:
        sacl_present = wintypes.BOOL()
        sacl = wintypes.LPVOID()
        sacl_defaulted = wintypes.BOOL()
        if not adv.GetSecurityDescriptorSacl(
            sd, ctypes.byref(sacl_present), ctypes.byref(sacl), ctypes.byref(sacl_defaulted)
        ):
            raise SandboxViolationError("Failed to extract SACL from security descriptor")
        rc = adv.SetNamedSecurityInfoW(
            str(target_path),
            _SE_FILE_OBJECT,
            _LABEL_SECURITY_INFORMATION,
            None,
            None,
            None,
            sacl,
        )
        if rc != 0:
            raise SandboxViolationError(
                f"SetNamedSecurityInfoW failed on {str(target_path)!r}: winerr={rc}"
            )
    finally:
        k32.LocalFree(sd)


def protect_control_directory(control_dir: Path) -> None:
    """Apply Medium Integrity NO_READ_UP|NO_WRITE_UP label so Low-IL workers cannot read/write."""
    control_dir.mkdir(parents=True, exist_ok=True)
    _apply_sddl_label(control_dir, "S:(ML;OICI;NRNW;;;ME)")


def grant_low_il_workspace(workspace_dir: Path) -> None:
    """Apply Low Integrity NO_WRITE_UP label so Low-IL workers may operate inside workspace."""
    workspace_dir.mkdir(parents=True, exist_ok=True)
    _apply_sddl_label(workspace_dir, "S:(ML;OICI;NW;;;LW)")


def _build_env_block(env: dict[str, str]) -> ctypes.Array[ctypes.c_wchar]:
    # Win32 CreateProcessW expects environment blocks sorted case-insensitively by key.
    sorted_items = sorted(env.items(), key=lambda kv: kv[0].upper())
    items = [f"{k}={v}" for k, v in sorted_items]
    block = "\0".join(items) + "\0\0"
    return ctypes.create_unicode_buffer(block)


def get_current_integrity_rid() -> int:
    """Return the current process Windows Mandatory Integrity Level RID (0x1000 Low, 0x2000 Med)."""
    if sys.platform != "win32":
        return 0
    k32, adv, _ = _win32_libs()
    adv.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        wintypes.INT,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    adv.GetTokenInformation.restype = wintypes.BOOL
    adv.GetSidSubAuthorityCount.argtypes = [wintypes.LPVOID]
    adv.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
    adv.GetSidSubAuthority.argtypes = [wintypes.LPVOID, wintypes.DWORD]
    adv.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)

    tok = wintypes.HANDLE()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(tok)):
        return 0
    try:
        needed = wintypes.DWORD(0)
        adv.GetTokenInformation(tok, _TOKEN_INTEGRITY_LEVEL, None, 0, ctypes.byref(needed))
        if not needed.value:
            return 0
        buf = (ctypes.c_byte * needed.value)()
        if not adv.GetTokenInformation(
            tok, _TOKEN_INTEGRITY_LEVEL, buf, needed.value, ctypes.byref(needed)
        ):
            return 0
        tml = ctypes.cast(buf, ctypes.POINTER(_TOKEN_MANDATORY_LABEL)).contents
        count_ptr = adv.GetSidSubAuthorityCount(tml.Label.Sid)
        count = int(count_ptr[0])
        if count == 0:
            return 0
        rid_ptr = adv.GetSidSubAuthority(tml.Label.Sid, count - 1)
        return int(rid_ptr[0])
    finally:
        k32.CloseHandle(tok)


def _create_pipe_pair(k32: Any) -> tuple[int, int]:
    sa = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), None, True)
    r_handle = wintypes.HANDLE()
    w_handle = wintypes.HANDLE()
    if not k32.CreatePipe(ctypes.byref(r_handle), ctypes.byref(w_handle), ctypes.byref(sa), 0):
        raise SandboxViolationError(f"CreatePipe failed: winerr={_last_win_error()}")
    return int(r_handle.value or 0), int(w_handle.value or 0)


def _create_configured_job(k32: Any, profile: WorkerCapabilityProfile) -> int:
    job = k32.CreateJobObjectW(None, None)
    if not job:
        raise SandboxViolationError(f"CreateJobObjectW failed: winerr={_last_win_error()}")

    ext = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    flags = (
        _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | _JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        | _JOB_OBJECT_LIMIT_ACTIVE_PROCESS
    )
    ext.BasicLimitInformation.ActiveProcessLimit = max(1, profile.max_processes)
    if profile.max_memory_bytes > 0:
        flags |= _JOB_OBJECT_LIMIT_PROCESS_MEMORY | _JOB_OBJECT_LIMIT_JOB_MEMORY
        ext.ProcessMemoryLimit = profile.max_memory_bytes
        ext.JobMemoryLimit = profile.max_memory_bytes
    ext.BasicLimitInformation.LimitFlags = flags

    if not k32.SetInformationJobObject(
        job,
        _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
        ctypes.byref(ext),
        ctypes.sizeof(ext),
    ):
        err = _last_win_error()
        k32.CloseHandle(job)
        raise SandboxViolationError(
            f"SetInformationJobObject(ExtendedLimits) failed: winerr={err}"
        )

    ui = _JOBOBJECT_BASIC_UI_RESTRICTIONS(UIRestrictionsClass=_JOB_OBJECT_UILIMIT_ALL)
    if not k32.SetInformationJobObject(
        job,
        _JOB_OBJECT_BASIC_UI_RESTRICTIONS,
        ctypes.byref(ui),
        ctypes.sizeof(ui),
    ):
        err = _last_win_error()
        k32.CloseHandle(job)
        raise SandboxViolationError(
            f"SetInformationJobObject(UIRestrictions) failed: winerr={err}"
        )
    return int(job)


class Win32SandboxedProcess:
    """Running Windows 11 sandboxed process handle backed by a Job Object."""

    def __init__(
        self,
        *,
        k32: Any,
        userenv: Any,
        proc_handle: int,
        job_handle: int,
        pid: int,
        stdin_stream: IO[bytes],
        stdout_stream: IO[bytes],
        stderr_stream: IO[bytes],
        guarantees: IsolationGuarantees,
        appcontainer_profile_name: str | None = None,
    ) -> None:
        self._k32 = k32
        self._userenv = userenv
        self._proc_handle = proc_handle
        self._job_handle = job_handle
        self._pid = pid
        self._stdin = stdin_stream
        self._stdout = stdout_stream
        self._stderr = stderr_stream
        self._guarantees = guarantees
        self._appcontainer_profile_name = appcontainer_profile_name
        self._closed = False

    @property
    def pid(self) -> int:
        return self._pid

    @property
    def stdin(self) -> IO[bytes]:
        return self._stdin

    @property
    def stdout(self) -> IO[bytes]:
        return self._stdout

    @property
    def stderr(self) -> IO[bytes]:
        return self._stderr

    @property
    def guarantees(self) -> IsolationGuarantees:
        return self._guarantees

    def poll(self) -> int | None:
        code = wintypes.DWORD()
        if not self._k32.GetExitCodeProcess(self._proc_handle, ctypes.byref(code)):
            return None
        if int(code.value) == _STILL_ACTIVE:
            return None
        return int(code.value)

    def wait(self, timeout: float | None = None) -> int:
        ms = 0xFFFFFFFF if timeout is None else max(0, int(timeout * 1000))
        res = self._k32.WaitForSingleObject(self._proc_handle, ms)
        if res == _WAIT_TIMEOUT:
            raise TimeoutError(f"Sandboxed worker pid={self._pid} exceeded {timeout}s timeout")
        code = wintypes.DWORD()
        self._k32.GetExitCodeProcess(self._proc_handle, ctypes.byref(code))
        return int(code.value)

    def terminate_tree(self) -> None:
        if self._job_handle:
            self._k32.TerminateJobObject(self._job_handle, 1)

    def cleanup(self) -> None:
        if self._closed:
            return
        self._closed = True
        with contextlib.suppress(Exception):
            self.terminate_tree()
        for stream in (self._stdin, self._stdout, self._stderr):
            with contextlib.suppress(Exception):
                stream.close()
        if self._proc_handle:
            self._k32.CloseHandle(self._proc_handle)
            self._proc_handle = 0
        if self._job_handle:
            self._k32.CloseHandle(self._job_handle)
            self._job_handle = 0
        if self._appcontainer_profile_name is not None:
            with contextlib.suppress(Exception):
                self._userenv.DeleteAppContainerProfile(self._appcontainer_profile_name)


def _open_fd_stream(win_handle: int, mode: str) -> IO[bytes]:
    if sys.platform != "win32":
        raise SandboxViolationError("Win32 handle streams are only supported on Windows")
    import msvcrt

    flags = os.O_RDONLY if "r" in mode else os.O_WRONLY
    fd = msvcrt.open_osfhandle(win_handle, flags)
    return os.fdopen(fd, mode, buffering=0)


class Win32RestrictedSandbox:
    """Windows 11 Tier 1 sandbox using Restricted Token + Low Integrity Level + Job Object."""

    @property
    def backend_name(self) -> IsolationBackendName:
        return "win32_restricted"

    def spawn(
        self,
        cmd: list[str],
        *,
        profile: WorkerCapabilityProfile,
        env: dict[str, str],
        cwd: Path,
    ) -> SandboxedProcess:
        if profile.require_network_os_isolation:
            raise SandboxViolationError(
                "win32_restricted backend does not enforce OS-level outbound network blocking; "
                "use win32_appcontainer or Tier 2 when OS network isolation is required"
            )
        k32, adv, userenv = _win32_libs()
        parent_il = get_current_integrity_rid()
        parent_can_enforce_mic = parent_il >= 0x2000  # Medium IL or higher
        if profile.control_dir is not None:
            protect_control_directory(profile.control_dir)
        if profile.workspace_root is not None:
            grant_low_il_workspace(profile.workspace_root)
        if profile.temp_dir is not None:
            grant_low_il_workspace(profile.temp_dir)

        proc_tok = wintypes.HANDLE()
        if not adv.OpenProcessToken(k32.GetCurrentProcess(), _TOKEN_ACCESS, ctypes.byref(proc_tok)):
            raise SandboxViolationError(
                f"OpenProcessToken failed: winerr={_last_win_error()}"
            )

        restricted_tok = wintypes.HANDLE()
        low_sid = wintypes.LPVOID()
        job = _create_configured_job(k32, profile)
        stdin_r, stdin_w = _create_pipe_pair(k32)
        stdout_r, stdout_w = _create_pipe_pair(k32)
        stderr_r, stderr_w = _create_pipe_pair(k32)
        attr_buf: ctypes.Array[ctypes.c_byte] | None = None

        try:
            k32.SetHandleInformation(stdin_w, _HANDLE_FLAG_INHERIT, 0)
            k32.SetHandleInformation(stdout_r, _HANDLE_FLAG_INHERIT, 0)
            k32.SetHandleInformation(stderr_r, _HANDLE_FLAG_INHERIT, 0)

            if not adv.CreateRestrictedToken(
                proc_tok,
                _DISABLE_MAX_PRIVILEGE,
                0,
                None,
                0,
                None,
                0,
                None,
                ctypes.byref(restricted_tok),
            ):
                raise SandboxViolationError(
                    f"CreateRestrictedToken failed: winerr={_last_win_error()}"
                )

            if not adv.ConvertStringSidToSidW("S-1-16-4096", ctypes.byref(low_sid)):
                raise SandboxViolationError(
                    f"ConvertStringSidToSidW(Low IL) failed: winerr={_last_win_error()}"
                )
            tml = _TOKEN_MANDATORY_LABEL(
                Label=_SID_AND_ATTRIBUTES(Sid=low_sid, Attributes=_SE_GROUP_INTEGRITY)
            )
            if not adv.SetTokenInformation(
                restricted_tok, _TOKEN_INTEGRITY_LEVEL, ctypes.byref(tml), ctypes.sizeof(tml)
            ):
                raise SandboxViolationError(
                    f"SetTokenInformation(Low IL) failed: winerr={_last_win_error()}"
                )

            handles_arr = (wintypes.HANDLE * 3)(stdin_r, stdout_w, stderr_w)
            attr_size = ctypes.c_size_t(0)
            k32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(attr_size))
            attr_buf = (ctypes.c_byte * attr_size.value)()
            if not k32.InitializeProcThreadAttributeList(
                attr_buf, 1, 0, ctypes.byref(attr_size)
            ):
                raise SandboxViolationError(
                    f"InitializeProcThreadAttributeList failed: winerr={_last_win_error()}"
                )
            if not k32.UpdateProcThreadAttribute(
                attr_buf,
                0,
                _PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handles_arr,
                ctypes.sizeof(handles_arr),
                None,
                None,
            ):
                raise SandboxViolationError(
                    "UpdateProcThreadAttribute(HANDLE_LIST) failed: "
                    f"winerr={_last_win_error()}"
                )

            si = _STARTUPINFOEXW()
            si.StartupInfo.cb = ctypes.sizeof(_STARTUPINFOEXW)
            si.StartupInfo.lpDesktop = ""
            si.StartupInfo.dwFlags = _STARTF_USESTDHANDLES
            si.StartupInfo.hStdInput = stdin_r
            si.StartupInfo.hStdOutput = stdout_w
            si.StartupInfo.hStdError = stderr_w
            si.lpAttributeList = ctypes.cast(attr_buf, wintypes.LPVOID)

            pi = _PROCESS_INFORMATION()
            cmdline = ctypes.create_unicode_buffer(subprocess.list2cmdline(cmd))
            safe_env = dict(env)
            for sys_var in ("SYSTEMROOT", "SystemDrive", "WINDIR"):
                if sys_var not in safe_env and sys_var in os.environ:
                    safe_env[sys_var] = os.environ[sys_var]
            env_buf = _build_env_block(safe_env)
            flags = (
                _CREATE_SUSPENDED
                | _CREATE_UNICODE_ENVIRONMENT
                | _CREATE_NO_WINDOW
                | _EXTENDED_STARTUPINFO_PRESENT
            )
            if not adv.CreateProcessAsUserW(
                restricted_tok,
                cmd[0],
                cmdline,
                None,
                None,
                True,
                flags,
                ctypes.cast(env_buf, wintypes.LPVOID),
                str(cwd),
                ctypes.byref(si),
                ctypes.byref(pi),
            ):
                raise SandboxViolationError(
                    f"CreateProcessAsUserW failed: winerr={_last_win_error()}"
                )

            if not k32.AssignProcessToJobObject(job, pi.hProcess):
                err = _last_win_error()
                k32.TerminateJobObject(job, 1)
                k32.CloseHandle(pi.hThread)
                k32.CloseHandle(pi.hProcess)
                raise SandboxViolationError(f"AssignProcessToJobObject failed: winerr={err}")

            k32.ResumeThread(pi.hThread)
            k32.CloseHandle(pi.hThread)

            # Close child ends in parent
            k32.CloseHandle(stdin_r)
            k32.CloseHandle(stdout_w)
            k32.CloseHandle(stderr_w)

            guarantees = IsolationGuarantees(
                backend="win32_restricted",
                os_enforces_fs_write=parent_can_enforce_mic,
                os_enforces_fs_read_control_dir=bool(
                    parent_can_enforce_mic and profile.control_dir is not None
                ),
                os_enforces_fs_read_host=False,
                os_enforces_network=False,
                os_enforces_process_limit=True,
                os_enforces_memory_limit=profile.max_memory_bytes > 0,
                os_enforces_handle_isolation=True,
                os_enforces_ui_isolation=True,
                notes=(
                    "Low IL (S-1-16-4096) blocks writes to Medium/High IL paths and reads to "
                    "NO_READ_UP control_dir when Broker runs at Medium+ IL; outbound sockets rely "
                    "on ScopedHTTPExecutor unless AppContainer or Tier 2 is used.",
                ),
            )
            return Win32SandboxedProcess(
                k32=k32,
                userenv=userenv,
                proc_handle=int(pi.hProcess),
                job_handle=job,
                pid=int(pi.dwProcessId),
                stdin_stream=_open_fd_stream(stdin_w, "wb"),
                stdout_stream=_open_fd_stream(stdout_r, "rb"),
                stderr_stream=_open_fd_stream(stderr_r, "rb"),
                guarantees=guarantees,
            )
        except Exception:
            for h in (stdin_r, stdin_w, stdout_r, stdout_w, stderr_r, stderr_w):
                with contextlib.suppress(Exception):
                    k32.CloseHandle(h)
            with contextlib.suppress(Exception):
                k32.CloseHandle(job)
            raise
        finally:
            if attr_buf is not None:
                with contextlib.suppress(Exception):
                    k32.DeleteProcThreadAttributeList(attr_buf)
            if low_sid:
                with contextlib.suppress(Exception):
                    k32.LocalFree(low_sid)
            if restricted_tok:
                with contextlib.suppress(Exception):
                    k32.CloseHandle(restricted_tok)
            if proc_tok:
                with contextlib.suppress(Exception):
                    k32.CloseHandle(proc_tok)


class Win32AppContainerSandbox:
    """Windows 11 AppContainer sandbox (0 network capabilities, strict host FS isolation)."""

    @property
    def backend_name(self) -> IsolationBackendName:
        return "win32_appcontainer"

    def spawn(
        self,
        cmd: list[str],
        *,
        profile: WorkerCapabilityProfile,
        env: dict[str, str],
        cwd: Path,
    ) -> SandboxedProcess:
        if profile.allow_network:
            raise SandboxViolationError(
                "Win32AppContainerSandbox denies outbound network capabilities by default"
            )
        k32, _, userenv = _win32_libs()
        profile_name = f"actentra.worker.{uuid.uuid4().hex[:16]}"
        ac_sid = wintypes.LPVOID()
        hr = userenv.CreateAppContainerProfile(
            profile_name,
            "Actentra Isolated Worker",
            "Least-privilege AppContainer sandbox",
            None,
            0,
            ctypes.byref(ac_sid),
        )
        if hr != 0:
            raise SandboxViolationError(
                f"CreateAppContainerProfile failed: hr={hex(hr & 0xFFFFFFFF)}"
            )

        job = _create_configured_job(k32, profile)
        stdin_r, stdin_w = _create_pipe_pair(k32)
        stdout_r, stdout_w = _create_pipe_pair(k32)
        stderr_r, stderr_w = _create_pipe_pair(k32)
        attr_buf: ctypes.Array[ctypes.c_byte] | None = None

        try:
            k32.SetHandleInformation(stdin_w, _HANDLE_FLAG_INHERIT, 0)
            k32.SetHandleInformation(stdout_r, _HANDLE_FLAG_INHERIT, 0)
            k32.SetHandleInformation(stderr_r, _HANDLE_FLAG_INHERIT, 0)

            sec_caps = _SECURITY_CAPABILITIES(
                AppContainerSid=ac_sid,
                Capabilities=None,
                CapabilityCount=0,
                Reserved=0,
            )
            handles_arr = (wintypes.HANDLE * 3)(stdin_r, stdout_w, stderr_w)

            attr_size = ctypes.c_size_t(0)
            k32.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(attr_size))
            attr_buf = (ctypes.c_byte * attr_size.value)()
            if not k32.InitializeProcThreadAttributeList(
                attr_buf, 2, 0, ctypes.byref(attr_size)
            ):
                raise SandboxViolationError("InitializeProcThreadAttributeList failed")
            if not k32.UpdateProcThreadAttribute(
                attr_buf,
                0,
                _PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                ctypes.byref(sec_caps),
                ctypes.sizeof(sec_caps),
                None,
                None,
            ):
                raise SandboxViolationError(
                    f"UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed: "
                    f"winerr={_last_win_error()}"
                )
            if not k32.UpdateProcThreadAttribute(
                attr_buf,
                0,
                _PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handles_arr,
                ctypes.sizeof(handles_arr),
                None,
                None,
            ):
                raise SandboxViolationError("UpdateProcThreadAttribute(HANDLE_LIST) failed")

            si = _STARTUPINFOEXW()
            si.StartupInfo.cb = ctypes.sizeof(_STARTUPINFOEXW)
            si.StartupInfo.dwFlags = _STARTF_USESTDHANDLES
            si.StartupInfo.hStdInput = stdin_r
            si.StartupInfo.hStdOutput = stdout_w
            si.StartupInfo.hStdError = stderr_w
            si.lpAttributeList = ctypes.cast(attr_buf, wintypes.LPVOID)

            pi = _PROCESS_INFORMATION()
            cmdline = ctypes.create_unicode_buffer(subprocess.list2cmdline(cmd))
            safe_env = dict(env)
            for sys_var in ("SYSTEMROOT", "SystemDrive", "WINDIR"):
                if sys_var not in safe_env and sys_var in os.environ:
                    safe_env[sys_var] = os.environ[sys_var]
            env_buf = _build_env_block(safe_env)
            flags = (
                _CREATE_SUSPENDED
                | _CREATE_UNICODE_ENVIRONMENT
                | _CREATE_NO_WINDOW
                | _EXTENDED_STARTUPINFO_PRESENT
            )
            if not k32.CreateProcessW(
                cmd[0],
                cmdline,
                None,
                None,
                True,
                flags,
                ctypes.cast(env_buf, wintypes.LPVOID),
                str(cwd),
                ctypes.byref(si),
                ctypes.byref(pi),
            ):
                raise SandboxViolationError(
                    f"AppContainer CreateProcessW failed: winerr={_last_win_error()}"
                )

            if not k32.AssignProcessToJobObject(job, pi.hProcess):
                err = _last_win_error()
                k32.TerminateJobObject(job, 1)
                k32.CloseHandle(pi.hThread)
                k32.CloseHandle(pi.hProcess)
                raise SandboxViolationError(f"AssignProcessToJobObject failed: winerr={err}")

            k32.ResumeThread(pi.hThread)
            k32.CloseHandle(pi.hThread)
            k32.CloseHandle(stdin_r)
            k32.CloseHandle(stdout_w)
            k32.CloseHandle(stderr_w)

            guarantees = IsolationGuarantees(
                backend="win32_appcontainer",
                os_enforces_fs_write=True,
                os_enforces_fs_read_control_dir=True,
                os_enforces_fs_read_host=True,
                os_enforces_network=True,
                os_enforces_process_limit=True,
                os_enforces_memory_limit=profile.max_memory_bytes > 0,
                os_enforces_handle_isolation=True,
                os_enforces_ui_isolation=True,
                notes=(
                    "AppContainer with 0 network capabilities blocks outbound sockets and "
                    "unauthorized host filesystem reads at the Windows kernel/WFP layer.",
                ),
            )
            return Win32SandboxedProcess(
                k32=k32,
                userenv=userenv,
                proc_handle=int(pi.hProcess),
                job_handle=job,
                pid=int(pi.dwProcessId),
                stdin_stream=_open_fd_stream(stdin_w, "wb"),
                stdout_stream=_open_fd_stream(stdout_r, "rb"),
                stderr_stream=_open_fd_stream(stderr_r, "rb"),
                guarantees=guarantees,
                appcontainer_profile_name=profile_name,
            )
        except Exception:
            for h in (stdin_r, stdin_w, stdout_r, stdout_w, stderr_r, stderr_w):
                with contextlib.suppress(Exception):
                    k32.CloseHandle(h)
            with contextlib.suppress(Exception):
                k32.CloseHandle(job)
            with contextlib.suppress(Exception):
                userenv.DeleteAppContainerProfile(profile_name)
            raise
        finally:
            if attr_buf is not None:
                with contextlib.suppress(Exception):
                    k32.DeleteProcThreadAttributeList(attr_buf)
            if ac_sid:
                with contextlib.suppress(Exception):
                    k32.LocalFree(ac_sid)
