"""Phase 11 Stage 11D: Cross-Platform & Native OS Isolation Verification (F-27, F-28)."""

from __future__ import annotations

import json
import os
import platform
import sys
from pathlib import Path

import pytest

from actentra_gateway.isolation.base import SandboxViolationError, WorkerCapabilityProfile
from actentra_gateway.isolation.linux_sandbox import LinuxNamespaceSandbox
from actentra_gateway.isolation.macos_sandbox import MacOSSeatbeltSandbox, _build_seatbelt_profile
from actentra_gateway.isolation.win32_sandbox import Win32RestrictedSandbox


def test_11d_macos_seatbelt_profile_gates_mdnsresponder() -> None:
    """F-28 profile check: mDNSResponder is only emitted when allow_network=True."""
    prof_no_net = WorkerCapabilityProfile(
        worker_id="w-nonet",
        allowed_tools=("fs.read",),
        workspace_root=Path("/tmp/ws"),
        temp_dir=Path("/tmp/ws-tmp"),
        allow_network=False,
    )
    sbpl_no_net = _build_seatbelt_profile(
        profile=prof_no_net,
        executable=Path("/usr/bin/python3"),
        cwd=Path("/tmp/ws"),
    )
    assert "com.apple.mDNSResponder" not in sbpl_no_net
    assert "(allow network-outbound)" not in sbpl_no_net

    prof_net = WorkerCapabilityProfile(
        worker_id="w-net",
        allowed_tools=("http.get",),
        workspace_root=Path("/tmp/ws"),
        temp_dir=Path("/tmp/ws-tmp"),
        allow_network=True,
    )
    sbpl_net = _build_seatbelt_profile(
        profile=prof_net,
        executable=Path("/usr/bin/python3"),
        cwd=Path("/tmp/ws"),
    )
    assert '(allow mach-lookup (global-name "com.apple.mDNSResponder"))' in sbpl_net
    assert "(allow network-outbound)" in sbpl_net


@pytest.mark.skipif(sys.platform != "linux", reason="Native Linux Landlock test")
def test_11d_linux_native_landlock_enforcement(tmp_path: Path) -> None:
    """F-27 native Linux enforcement: workspace allowed, outside read/write/symlink/FIFO denied."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    tmp_dir = tmp_path / "worker_tmp"
    tmp_dir.mkdir()
    outside_dir = tmp_path / "outside_secret"
    outside_dir.mkdir()
    secret_file = outside_dir / "secret.txt"
    secret_file.write_text("TOP_SECRET", encoding="utf-8")

    # Control dir overlap must fail closed
    overlap_ctrl = ws / "control"
    sb = LinuxNamespaceSandbox()
    overlap_profile = WorkerCapabilityProfile(
        worker_id="w-overlap",
        allowed_tools=("fs.read",),
        workspace_root=ws,
        temp_dir=tmp_dir,
        control_dir=overlap_ctrl,
        allow_network=False,
    )
    with pytest.raises(SandboxViolationError, match="must not overlap"):
        sb.spawn(
            [sys.executable, "-c", "print('x')"],
            profile=overlap_profile,
            env=os.environ.copy(),
            cwd=ws,
        )

    # Disjoint control dir + real Landlock child enforcement
    ctrl_dir = tmp_path / "control_isolated"
    ctrl_dir.mkdir()
    profile = WorkerCapabilityProfile(
        worker_id="w-linux",
        allowed_tools=("fs.read", "fs.write"),
        workspace_root=ws,
        temp_dir=tmp_dir,
        control_dir=ctrl_dir,
        allow_network=False,
    )
    probe_script = (
        "import json, os, pathlib\n"
        f"ws = pathlib.Path({str(ws)!r})\n"
        f"sec = pathlib.Path({str(secret_file)!r})\n"
        f"out_dir = pathlib.Path({str(outside_dir)!r})\n"
        "res = {'platform': os.uname().release}\n"
        "(ws / 'allowed.txt').write_text('ok')\n"
        "res['ws_rw'] = (ws / 'allowed.txt').read_text() == 'ok'\n"
        "for name, fn in [\n"
        "    ('outside_read_denied', lambda: sec.read_text()),\n"
        "    ('outside_write_denied', lambda: (out_dir / 'evil.txt').write_text('bad')),\n"
        "    ('outside_symlink_denied', lambda: os.symlink(str(ws), str(out_dir / 'sym'))),\n"
        "    ('outside_fifo_denied', lambda: os.mkfifo(str(out_dir / 'pipe'))),\n"
        "]:\n"
        "    try:\n"
        "        fn()\n"
        "        res[name] = False\n"
        "    except OSError:\n"
        "        res[name] = True\n"
        "print(json.dumps(res))\n"
    )
    proc = sb.spawn(
        [sys.executable, "-c", probe_script],
        profile=profile,
        env=os.environ.copy(),
        cwd=ws,
    )
    rc = proc.wait(timeout=15)
    stdout = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
    stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
    proc.cleanup()
    assert rc == 0, f"Linux sandbox child failed (rc={rc}): {stderr}"
    data = json.loads(stdout.strip().splitlines()[-1])
    assert data["ws_rw"] is True
    assert data["outside_read_denied"] is True
    assert data["outside_write_denied"] is True
    assert data["outside_symlink_denied"] is True
    assert data["outside_fifo_denied"] is True


@pytest.mark.skipif(sys.platform != "darwin", reason="Native macOS Seatbelt test")
def test_11d_macos_native_seatbelt_enforcement(tmp_path: Path) -> None:
    """F-28 native macOS enforcement: workspace allowed, outside & network denied."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    tmp_dir = tmp_path / "worker_tmp"
    tmp_dir.mkdir()
    outside_dir = tmp_path / "outside_secret"
    outside_dir.mkdir()
    secret_file = outside_dir / "secret.txt"
    secret_file.write_text("TOP_SECRET", encoding="utf-8")

    sb = MacOSSeatbeltSandbox()
    profile = WorkerCapabilityProfile(
        worker_id="w-macos",
        allowed_tools=("fs.read", "fs.write"),
        workspace_root=ws,
        temp_dir=tmp_dir,
        allow_network=False,
    )
    probe_script = (
        "import json, pathlib, socket\n"
        f"ws = pathlib.Path({str(ws)!r})\n"
        f"sec = pathlib.Path({str(secret_file)!r})\n"
        f"out_dir = pathlib.Path({str(outside_dir)!r})\n"
        "res = {}\n"
        "(ws / 'allowed.txt').write_text('ok')\n"
        "res['ws_rw'] = (ws / 'allowed.txt').read_text() == 'ok'\n"
        "try:\n"
        "    sec.read_text()\n"
        "    res['outside_read_denied'] = False\n"
        "except OSError:\n"
        "    res['outside_read_denied'] = True\n"
        "try:\n"
        "    (out_dir / 'evil.txt').write_text('bad')\n"
        "    res['outside_write_denied'] = False\n"
        "except OSError:\n"
        "    res['outside_write_denied'] = True\n"
        "try:\n"
        "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "    s.settimeout(2)\n"
        "    s.connect(('1.1.1.1', 80))\n"
        "    res['network_denied'] = False\n"
        "except OSError:\n"
        "    res['network_denied'] = True\n"
        "print(json.dumps(res))\n"
    )
    proc = sb.spawn(
        [sys.executable, "-c", probe_script],
        profile=profile,
        env=os.environ.copy(),
        cwd=ws,
    )
    rc = proc.wait(timeout=15)
    stdout = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
    stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
    proc.cleanup()
    assert rc == 0, f"macOS Seatbelt child failed (rc={rc}): {stderr}"
    data = json.loads(stdout.strip().splitlines()[-1])
    assert data["ws_rw"] is True
    assert data["outside_read_denied"] is True
    assert data["outside_write_denied"] is True
    assert data["network_denied"] is True


@pytest.mark.skipif(sys.platform != "win32", reason="Native Windows sandbox test")
def test_11d_windows_native_restricted_sandbox(tmp_path: Path) -> None:
    """Native Windows RestrictedToken + JobObject execution and honest capability reporting."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    tmp_dir = tmp_path / "worker_tmp"
    tmp_dir.mkdir()
    sb = Win32RestrictedSandbox()
    profile = WorkerCapabilityProfile(
        worker_id="w-win",
        allowed_tools=("fs.read",),
        workspace_root=ws,
        temp_dir=tmp_dir,
        allow_network=False,
    )
    proc = sb.spawn(
        [r"C:\Windows\System32\cmd.exe", "/c", "echo win32-p11-ok"],
        profile=profile,
        env=os.environ.copy(),
        cwd=ws,
    )
    rc = proc.wait(timeout=10)
    out = proc.stdout.read() if proc.stdout else b""
    assert proc.guarantees.os_enforces_fs_read_host is False
    proc.cleanup()
    assert rc == 0
    assert b"win32-p11-ok" in out
    assert platform.system() == "Windows"
