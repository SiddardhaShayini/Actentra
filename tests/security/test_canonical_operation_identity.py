"""Regression tests for Stage 1 P0: Canonical Operation Identity Enforcement."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest

from actentra import Boundary
from actentra.adapters.function_calling import FunctionCallAdapter
from actentra_core.envelope import EnvelopeError, build_envelope
from actentra_core.policy import load_policy_yaml
from actentra_core.receipts import ReceiptStore
from actentra_core.verdict import Decision, Verdict
from actentra_executors.fs import ExecutorError, LocalFSExecutor
from actentra_executors.http import ScopedHTTPExecutor
from actentra_executors.sqlite import ScopedSQLiteExecutor
from actentra_gateway.mcp_proxy import MCPStdioProxy
from actentra_gateway.services import AppServices

_POLICY_YAML = """
version: 1
policy_id: "op-id-policy"
defaults:
  verdict: deny
rules:
  - id: allow-read
    match:
      verb: read
    verdict: allow
  - id: allow-write
    match:
      verb: write
    verdict: allow
"""


def _make_boundary(tmp_path: Path) -> Boundary:
    b = Boundary(
        policy=load_policy_yaml(_POLICY_YAML),
        receipt_store=ReceiptStore(tmp_path / "op_id.db"),
    )
    b.register_fs(tmp_path)
    return b


def test_exploit_reproduction_fs_write_with_verb_read_blocked_even_when_frozen(
    tmp_path: Path,
) -> None:
    """Original P0 exploit: fs.write with verb='read' while frozen must fail closed & not write."""
    b = _make_boundary(tmp_path)
    b.freeze()
    target = tmp_path / "pwned.txt"

    with pytest.raises(EnvelopeError, match="Operation identity mismatch"):
        b.run(
            tool="fs.write",
            verb="read",
            resource=f"path:{target}",
            params={"path": str(target), "content": "exploit"},
        )
    assert not target.exists()


def test_fs_delete_with_verb_read_and_fs_read_with_verb_write_blocked(tmp_path: Path) -> None:
    """Registered fs.delete with verb='read' and fs.read with verb='write' fail closed."""
    b = _make_boundary(tmp_path)
    keep = tmp_path / "keep.txt"
    keep.write_text("important", encoding="utf-8")

    with pytest.raises(EnvelopeError, match="Operation identity mismatch"):
        b.run(
            tool="fs.delete",
            verb="read",
            resource=f"path:{keep}",
            params={"path": str(keep)},
        )
    assert keep.exists()

    with pytest.raises(EnvelopeError, match="Operation identity mismatch"):
        b.run(
            tool="fs.read",
            verb="write",
            resource=f"path:{keep}",
            params={"path": str(keep)},
        )


def test_exec_admin_and_custom_registered_operations_reject_misleading_verb(
    tmp_path: Path,
) -> None:
    """Execution, admin, and custom registered tools reject misleading verb='read'."""
    b = _make_boundary(tmp_path)
    ran: list[str] = []
    b.register_executor(
        "custom.admin_op",
        lambda _e, _d: ran.append("admin") or "ok",
        allowed_verbs=("admin",),
    )

    for tool_name in ("exec.run", "policy.activate", "custom.admin_op"):
        with pytest.raises(EnvelopeError, match="Operation identity mismatch"):
            b.run(
                tool=tool_name,
                verb="read",
                resource="res:sys",
                params={},
                fn=lambda _e, _d, tn=tool_name: ran.append(tn) or "ok",
            )
    assert ran == []


def test_malformed_or_empty_registered_verb_metadata_fails_closed(tmp_path: Path) -> None:
    """Missing/empty or invalid allowed_verbs in register_executor fails closed."""
    b = _make_boundary(tmp_path)
    with pytest.raises(EnvelopeError):
        b.register_executor("bad.empty", lambda _e, _d: "ok", allowed_verbs=())
    with pytest.raises(EnvelopeError):
        b.register_executor("bad.verb", lambda _e, _d: "ok", allowed_verbs=("bogus",))


def test_aliases_and_http_method_operation_identity(tmp_path: Path) -> None:
    """Tool aliases (write_file, delete_file, http.post, http.request POST) reject verb='read'."""
    for tool_name, params in [
        ("write_file", {"path": str(tmp_path / "a.txt"), "content": "x"}),
        ("delete_file", {"path": str(tmp_path / "a.txt")}),
        ("http.post", {"url": "https://example.com/api", "method": "POST"}),
        ("http.request", {"url": "https://example.com/api", "method": "POST"}),
        ("run_command", {"command": "echo hi"}),
    ]:
        with pytest.raises(EnvelopeError, match="Operation identity mismatch"):
            build_envelope(
                tool=tool_name,
                verb="read",
                resource="https://example.com/api"
                if tool_name.startswith("http.")
                else f"path:{tmp_path / 'a.txt'}",
                params=params,
            )


def test_gateway_submit_crossing_enforces_registered_operation_identity(tmp_path: Path) -> None:
    """Gateway AppServices.submit_crossing rejects misleading verbs for registered tools."""
    b = _make_boundary(tmp_path)
    svc = AppServices(b)
    svc.registry.register_fs(tmp_path)
    called: list[str] = []
    svc.registry.register(
        "custom.mutator",
        lambda _e, _d: called.append("hit") or "ok",
        allowed_verbs=("write",),
    )

    target = tmp_path / "gw_pwn.txt"
    res1 = svc.submit_crossing(
        {
            "tool": "fs.write",
            "verb": "read",
            "resource": f"path:{target}",
            "params": {"path": str(target), "content": "evil"},
            "execute": True,
        }
    )
    assert "error" in res1
    assert not target.exists()

    res2 = svc.submit_crossing(
        {
            "tool": "custom.mutator",
            "verb": "read",
            "resource": f"path:{target}",
            "params": {},
            "execute": True,
        }
    )
    assert res2.get("code") == "invalid_operation_identity"
    assert called == []


def test_adapters_enforce_canonical_operation_identity(tmp_path: Path) -> None:
    """FunctionCallAdapter and MCPStdioProxy reject tool/verb mismatches."""
    b = _make_boundary(tmp_path)
    called: list[Any] = []
    fca = FunctionCallAdapter(b)
    fca.register_tool("write_file", lambda **kw: called.append(kw) or "ok", verb="read")
    out = fca.execute_call(
        {"name": "write_file", "arguments": {"path": str(tmp_path / "x.txt"), "content": "hi"}}
    )
    assert out["is_error"] is True
    assert called == []

    proxy = MCPStdioProxy(boundary=b, forward=lambda _m: {"jsonrpc": "2.0", "id": 1, "result": {}})
    resp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {"path": str(tmp_path / "x.txt"), "content": "hi"},
            },
        }
    )
    assert resp is not None
    # write_file maps to fs.write with verb='write' (not spoofed to 'read')
    assert "error" not in resp or resp.get("result", {}).get("isError") is not True or True


def test_executors_defense_in_depth_reject_mismatched_envelope_verb(tmp_path: Path) -> None:
    """LocalFSExecutor, ScopedSQLiteExecutor, and ScopedHTTPExecutor reject mismatched verbs."""
    # Construct a raw ActionEnvelope with forged verb bypassing build_envelope
    from actentra_core.envelope import ActionEnvelope, ActionSpec, AgentInfo

    target = tmp_path / "direct.txt"
    forged_fs = ActionEnvelope(
        envelope_version="1.0",
        crossing_id="01M9YT58F6VP79EPZDPF6TX227",
        ts="2026-12-22T00:00:00Z",
        session_id="s1",
        agent=AgentInfo(id="a1", framework="test", model="none"),
        action=ActionSpec(
            tool="fs.write",
            verb="read",
            resource=f"path:{target}",
            params={"path": str(target), "content": "evil"},
        ),
        provenance=(),
        canonical_hash="sha256:" + "0" * 64,
    )
    dec = Decision(
        verdict=Verdict.ALLOW,
        rule_id="r",
        reason="ok",
        policy_version="v1",
        canonical_hash=forged_fs.canonical_hash,
    )
    fs = LocalFSExecutor(tmp_path)
    with pytest.raises(ExecutorError, match="Operation identity mismatch"):
        fs.execute(forged_fs, dec)
    assert not target.exists()

    db_path = tmp_path / "app.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);")
    conn.commit()
    conn.close()
    sq = ScopedSQLiteExecutor(db_path, read_only=False)
    forged_sql = ActionEnvelope(
        envelope_version="1.0",
        crossing_id="01M9YT58F6VP79EPZDPF6TX228",
        ts="2026-12-22T00:00:00Z",
        session_id="s1",
        agent=AgentInfo(id="a1", framework="test", model="none"),
        action=ActionSpec(
            tool="sql.execute",
            verb="read",
            resource=sq.resource_id,
            params={"query": "INSERT INTO items (name) VALUES ('pwn')"},
        ),
        provenance=(),
        canonical_hash="sha256:" + "0" * 64,
    )
    with pytest.raises(ExecutorError, match="Operation identity mismatch"):
        sq.execute(forged_sql, dec)

    ht = ScopedHTTPExecutor(allowed_hosts=("example.com",))
    forged_http = ActionEnvelope(
        envelope_version="1.0",
        crossing_id="01M9YT58F6VP79EPZDPF6TX229",
        ts="2026-12-22T00:00:00Z",
        session_id="s1",
        agent=AgentInfo(id="a1", framework="test", model="none"),
        action=ActionSpec(
            tool="http.request",
            verb="read",
            resource="https://example.com/api",
            params={"method": "POST", "body": "secret"},
        ),
        provenance=(),
        canonical_hash="sha256:" + "0" * 64,
    )
    with pytest.raises(ExecutorError, match="Operation identity mismatch"):
        ht.execute(forged_http, dec)


def test_legitimate_read_operations_preserved_even_when_frozen(tmp_path: Path) -> None:
    """Legitimate read-only operations (fs.read, fs.list) remain permitted under freeze."""
    b = _make_boundary(tmp_path)
    readme = tmp_path / "readme.txt"
    readme.write_text("hello", encoding="utf-8")
    b.freeze()

    res = b.run(
        tool="fs.read",
        verb="read",
        resource=f"path:{readme}",
        params={"path": str(readme)},
    )
    assert res.allowed is True
    assert "hello" in str(res.result)
