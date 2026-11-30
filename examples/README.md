# Actentra Examples

All examples below use portable temporary workspaces and run from either a repository checkout or a `pip install actentra` wheel environment (via `actentra examples run <name>` or `actentra examples export ./my-examples`).

**Prerequisites:** Python 3.12+ and `actentra` installed (`pip install actentra` or `uv sync --extra dev`).

---

## Level 1 — Beginner (Basic SDK Usage)

| Example | What It Demonstrates | Run Command | Expected Output & Failure Cases |
|---|---|---|---|
| [`minimal_file_write.py`](minimal_file_write.py) | `Boundary.from_yaml`, `workspace_root`, `ASK` approval callback, `verify_postcondition=True`, `inspect_crossing`, `verify_receipts` | `actentra examples run minimal_file_write` (or `python examples/minimal_file_write.py`) | Prints `Allowed: True`, `Verified: True`, observation `digest_match -> verified`, and `Hash-chain Check: ok=True`. Fails if `approval_callback` returns `False` (`ActionBlockedError`). |
| [`minimal_blocked_action.py`](minimal_blocked_action.py) | Fail-closed `.env` `DENY`, unapproved `ASK` with `raise_on_blocked=False`, `../` traversal `CanonicalizationError`, and audit log check | `actentra examples run minimal_blocked_action` (or `python examples/minimal_blocked_action.py`) | Blocks `.env` read (`ActionBlockedError`), keeps `blocked.txt` absent (`allowed=False`), rejects `../outside.txt` (`CanonicalizationError`), and verifies hash chain (`ok=True`). |

---

## Level 2 — Intermediate (Policies, Approvals & Receipts)

| Example | What It Demonstrates | Run Command | Expected Output & Failure Cases |
|---|---|---|---|
| [`policy_approvals_receipts.py`](policy_approvals_receipts.py) | `PolicyValidationError` on invalid YAML, `boundary.dry_run()`, `ALLOW`/`DENY`/`ASK` evaluation, `grant_approval(canonical_hash=...)`, and receipt inspection | `actentra examples run policy_approvals_receipts` (or `python examples/policy_approvals_receipts.py`) | Catches `PolicyValidationError`, prints dry-run verdicts, allows `report.txt`, blocks `.env`, holds then approves `summary.txt`, and verifies hash chain (`ok=True`). |
| [`gateway_demo.py`](gateway_demo.py) | Restart-safe HTTP gateway / `AppServices` approval persistence across simulated process restarts, duplicate-claim rejection, and external outcome recording | `actentra examples run gateway_demo` (or `python examples/gateway_demo.py`) | Prints lifecycle steps across simulated restarts and exits `0` with `Receipt log verified`. |

---

## Level 3 — Advanced (AI Agent Integration)

| Example | What It Demonstrates | Run Command | Expected Output & Failure Cases |
|---|---|---|---|
| [`minimal_agent_integration.py`](minimal_agent_integration.py) | Minimal single-file agent loop separating **model-proposed actions** from **Actentra enforcement** (`ALLOW`, `DENY`, `ASK` + approval, `LocalFSExecutor`, receipts) | `actentra examples run minimal_agent_integration` (or `python examples/minimal_agent_integration.py`) | Allows `notes.txt`, denies `.env`, holds `output/report.txt` on `ASK`, approves by `canonical_hash`, verifies `digest_match`, and prints `ok=True`. |
| [`agent_function_calling.py`](agent_function_calling.py) | `FunctionCallAdapter` mediating OpenAI-format tool calls and blocking outbound `http_post` tainted by `ProvenanceItem(trust="untrusted")` | `actentra examples run agent_function_calling` (or `python examples/agent_function_calling.py`) | `[1]` returns `notes.txt` content; `[2]` returns JSON blocked error (`block-untrusted-egress`); prints `Hash chain ok: True`. |
| [`real_agent_demo/run_demo.py`](real_agent_demo/README.md) | End-to-end tool-calling agent across Scenarios A–E (`--backend scripted` offline, or `--backend openai` with Ollama/hosted LLMs) | `actentra examples run real_agent_demo` (or `python examples/real_agent_demo/run_demo.py --backend scripted`) | Exercises A (allow+verify), B1/B2 (deny external write & shell), C (refuted false success), D1/D2 (ASK hold & approve), E (receipts). Live LLM mode requires Ollama/OpenAI endpoint. |

---

## Level 4 — Specialized (MCP & HTTP Gateway)

| Example | What It Demonstrates | Run Command | Expected Output & Failure Cases |
|---|---|---|---|
| [`mcp_stdio_example.py`](mcp_stdio_example.py) | `MCPStdioProxy` mediating JSON-RPC 2.0 `tools/list` SHA-256 pinning and `tools/call` `ALLOW`/`DENY` enforcement | `actentra examples run mcp_stdio_example` (or `python examples/mcp_stdio_example.py`) | Pins `read_file`, allows workspace `notes.txt`, blocks `.env`, and rejects tampered `tools/list` (`mcp:tool-definition-changed`). |
| [`gateway_http_example.py`](gateway_http_example.py) | Loopback `create_gateway_server` on `127.0.0.1` + stdlib `http.client` submitting `POST /v1/crossings`, `GET /v1/receipts`, and `GET /v1/verify` | `actentra examples run gateway_http_example` (or `python examples/gateway_http_example.py`) | Prints `/health`, `ALLOW` outcome, `DENY` rule, receipt count, and `/v1/verify ok=True`. Requires loopback socket bind permission. |
