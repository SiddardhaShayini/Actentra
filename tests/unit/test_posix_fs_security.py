"""Real filesystem, symlink, deterministic race, and verifier security tests (Phase 2)."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import pytest

from actentra import ActionBlockedError, Boundary, PostconditionFailedError, path_resource
from actentra_core.canonicalize import CanonicalizationError, canonicalize_windows_path
from actentra_core.envelope import build_envelope
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore, verify_log
from actentra_core.verdict import Decision, Verdict
from actentra_executors.fs import ExecutorError, LocalFSExecutor, _get_fd_real_path
from actentra_executors.verifiers import WorkspaceFileVerifier


def _allow_decision(env: Any) -> Decision:
    return Decision(
        verdict=Verdict.ALLOW,
        rule_id="test-allow",
        reason="allowed",
        policy_version="1",
        canonical_hash=env.canonical_hash,
    )


def _ws_policy(ws: Path) -> str:
    ws_canon = canonicalize_windows_path(str(ws.resolve()), resolve_fs=True)
    return f"""
version: 1
policy_id: posix-sec-test
mode: enforce
defaults:
  verdict: deny
  reason: "Denied by default"
rules:
  - id: allow-list
    match: {{ tool: fs.list, verb: read, resource: "path:{ws_canon}/**" }}
    verdict: allow
  - id: allow-read
    match: {{ tool: fs.read, verb: read, resource: "path:{ws_canon}/**" }}
    verdict: allow
  - id: allow-write
    match: {{ tool: fs.write, verb: write, resource: "path:{ws_canon}/**" }}
    verdict: allow
  - id: allow-delete
    match: {{ tool: fs.delete, verb: delete, resource: "path:{ws_canon}/**" }}
    verdict: allow
"""


def _create_symlink_or_skip_on_windows(
    target: Path, link_path: Path, *, is_dir: bool = False
) -> None:
    try:
        os.symlink(target, link_path, target_is_directory=is_dir)
    except OSError:
        if sys.platform != "win32":
            raise
        pytest.skip("Windows sandbox/OS privilege prevents creating symlinks")


def test_traversal_mixed_separators_and_encoded_paths(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")

    boundary = Boundary.from_yaml(
        policy_yaml=_ws_policy(ws),
        receipts_db=tmp_path / "receipts.db",
        workspace_root=ws,
    )

    for bad in ("../secret.txt", "a/../../secret.txt", "..\\secret.txt", str(outside)):
        with pytest.raises(CanonicalizationError):
            path_resource(bad, workspace_root=ws)

    # Direct Boundary.run with uncanonicalized traversal resource fails closed
    for raw_res in (
        f"path:{ws.as_posix()}/../secret.txt",
        f"path:{ws.as_posix()}/a/b/../../../secret.txt",
        f"path:{outside.as_posix()}",
    ):
        with pytest.raises(ActionBlockedError):
            boundary.run(tool="fs.read", verb="read", resource=raw_res)

    # URL-encoded "%2e%2e" does not decode to ".." in filesystem paths and never reads outside
    with pytest.raises(ExecutorError):
        boundary.run(
            tool="fs.read",
            verb="read",
            resource=path_resource("%2e%2e/secret.txt", workspace_root=ws),
        )

    assert outside.read_text(encoding="utf-8") == "TOP_SECRET"


def test_symlink_escapes_post_resolution_and_nested(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "sub").mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    ext_file = outside_dir / "protected.txt"
    ext_file.write_text("DO_NOT_TOUCH", encoding="utf-8")

    # 1. Resolve resource BEFORE symlink exists (simulates post-validation symlink creation)
    nested_link = ws / "sub" / "escape_dir"
    ws_canon = canonicalize_windows_path(str(ws.resolve()), resolve_fs=True)
    pre_resolved_res = f"path:{ws_canon}/sub/escape_dir/protected.txt"
    _create_symlink_or_skip_on_windows(outside_dir, nested_link, is_dir=True)

    db_path = tmp_path / "receipts.db"
    boundary = Boundary.from_yaml(
        policy_yaml=_ws_policy(ws),
        receipts_db=db_path,
        workspace_root=ws,
    )

    for tool, verb, params in (
        ("fs.read", "read", {}),
        ("fs.write", "write", {"content": "PWNED"}),
        ("fs.delete", "delete", {}),
    ):
        with pytest.raises(ExecutorError):
            boundary.run(tool=tool, verb=verb, resource=pre_resolved_res, params=params)

    # 2. Direct file symlink pointing to external file
    file_link = ws / "direct_link.txt"
    _create_symlink_or_skip_on_windows(ext_file, file_link, is_dir=False)
    direct_res = f"path:{ws_canon}/direct_link.txt"
    for tool, verb, params in (
        ("fs.read", "read", {}),
        ("fs.write", "write", {"content": "OVERWRITTEN"}),
        ("fs.delete", "delete", {}),
    ):
        with pytest.raises(ExecutorError):
            boundary.run(tool=tool, verb=verb, resource=direct_res, params=params)

    assert ext_file.read_text(encoding="utf-8") == "DO_NOT_TOUCH"
    assert verify_log(db_path, verify_envelopes=True).ok is True


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX dir_fd listing semantics")
def test_posix_list_skips_entry_removed_after_directory_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    entry = ws / "raced.txt"
    entry.write_text("temporary", encoding="utf-8")

    executor = LocalFSExecutor(ws)
    env = build_envelope(
        tool="fs.list",
        verb="read",
        resource=f"path:{executor.workspace_root}",
    )
    real_stat = os.stat
    removed = False

    def remove_listed_entry(path: str, *args: Any, **kwargs: Any) -> os.stat_result:
        nonlocal removed
        dir_fd = kwargs.get("dir_fd")
        if path == entry.name and dir_fd is not None and not removed:
            removed = True
            os.unlink(path, dir_fd=dir_fd)
            raise FileNotFoundError(path)
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", remove_listed_entry)
    result = executor.execute(env, _allow_decision(env))

    assert removed is True
    assert result == []


def test_verifier_rejects_symlink_swap(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("EXTERNAL_CONTENT", encoding="utf-8")

    link_path = ws / "swapped.txt"
    _create_symlink_or_skip_on_windows(outside, link_path, is_dir=False)

    verifier = WorkspaceFileVerifier(ws)
    obs = verifier.verify(
        f"path:{canonicalize_windows_path(str(ws.resolve()), resolve_fs=True)}/swapped.txt",
        claim="exists",
    )
    assert obs.status in {"error", "refuted"}
    assert outside.read_text(encoding="utf-8") == "EXTERNAL_CONTENT"


def test_verifier_refutes_false_success_and_no_false_receipt(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    verifier = WorkspaceFileVerifier(ws)
    db_path = tmp_path / "receipts.db"
    boundary = Boundary(
        policy=load_policy_yaml(_ws_policy(ws)),
        receipt_store=ReceiptStore(db_path),
        verifier=verifier,
    )
    boundary.register_executor("fs.write", lambda _env, _dec: {"written": True})
    target_res = path_resource("ghost.txt", workspace_root=ws)
    with pytest.raises(PostconditionFailedError):
        boundary.run(
            tool="fs.write",
            verb="write",
            resource=target_res,
            params={"content": "expected"},
            verify_postcondition=True,
            raise_on_postcondition_failure=True,
        )
    assert verify_log(db_path, verify_envelopes=True).ok is True


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX dir_fd / rename-while-open semantics")
def test_posix_deterministic_parent_move_race_aborts_before_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Moving an open POSIX dir_fd parent outside workspace before os.replace fails closed."""
    ws = tmp_path / "ws"
    ws.mkdir()
    sub = ws / "sub"
    sub.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    victim = outside / "victim.txt"
    victim.write_text("SAFE_OUTSIDE", encoding="utf-8")

    executor = LocalFSExecutor(ws)
    env = build_envelope(
        tool="fs.write",
        verb="write",
        resource=f"path:{executor.workspace_root}/sub/victim.txt",
        params={"content": "REDIRECTED"},
    )

    real_fsync = os.fsync
    moved = False

    def move_dir_during_fsync(fd: int) -> None:
        nonlocal moved
        real_fsync(fd)
        if not moved:
            moved = True
            os.rename(sub, outside / "sub_moved")

    monkeypatch.setattr(os, "fsync", move_dir_during_fsync)

    with pytest.raises(ExecutorError):
        executor.execute(env, _allow_decision(env))

    assert victim.read_text(encoding="utf-8") == "SAFE_OUTSIDE"
    assert not (outside / "sub_moved" / "victim.txt").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX O_NOFOLLOW / mkfifo semantics")
def test_posix_create_parents_symlink_race_and_fifo_nonblocking(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (ws / "link_parent").symlink_to(outside, target_is_directory=True)

    executor = LocalFSExecutor(ws)
    env_w = build_envelope(
        tool="fs.write",
        verb="write",
        resource=f"path:{executor.workspace_root}/link_parent/child/pwn.txt",
        params={"content": "nope", "create_parents": True},
    )
    with pytest.raises(ExecutorError):
        executor.execute(env_w, _allow_decision(env_w))
    assert not (outside / "child").exists()

    # FIFO inside workspace must fail immediately without hanging
    fifo_path = ws / "pipe.fifo"
    os.mkfifo(fifo_path)
    env_r = build_envelope(
        tool="fs.read",
        verb="read",
        resource=f"path:{executor.workspace_root}/pipe.fifo",
        params={},
    )
    with pytest.raises(ExecutorError, match="not a regular file"):
        executor.execute(env_r, _allow_decision(env_r))


def test_macos_f_getpath_fd_resolution_branch(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify the macOS F_GETPATH branch in _get_fd_real_path."""
    import types

    def fake_fcntl(_fd: int, cmd: int, arg: bytes) -> bytes:
        assert cmd == 50
        assert len(arg) == 1024
        return b"/private/tmp/ws/file.txt\x00" + b"\x00" * 100

    fake_fcntl_mod = types.SimpleNamespace(F_GETPATH=50, fcntl=fake_fcntl)
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setitem(sys.modules, "fcntl", fake_fcntl_mod)
    assert _get_fd_real_path(99) == "/private/tmp/ws/file.txt"
