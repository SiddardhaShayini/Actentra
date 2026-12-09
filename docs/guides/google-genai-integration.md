# Google GenAI (`google-genai`) Integration Guide

## 1. Prerequisites
- Python `>= 3.12`
- `actentra` installed (optional: `google-genai>=1.0`)

## 2. Installation
```powershell
pip install actentra
# Optional provider extra:
pip install "actentra[google-genai]"
```

## 3. Minimal Working Example
```python
from pathlib import Path
from actentra import Boundary, GoogleGenAIToolAdapter, path_resource

ws = Path("./workspace").resolve()
ws.mkdir(exist_ok=True)
(ws / "notes.txt").write_text("Hello GenAI\n", encoding="utf-8")
ws_prefix = path_resource(ws).removeprefix("path:")

policy_yaml = f"""
version: 1
policy_id: genai-guide
mode: enforce
defaults:
  verdict: deny
  reason: "Denied by default"
rules:
  - id: allow-read
    match:
      tool: read_file
      verb: read
      resource: "path:{ws_prefix}/**"
    verdict: allow
    reason: "Allow workspace read"
"""

boundary = Boundary.from_yaml(policy_yaml=policy_yaml, receipts_db="genai.db", workspace_root=ws)
adapter = GoogleGenAIToolAdapter(boundary)
adapter.register_tool(
    "read_file",
    lambda path: (ws / path).read_text(encoding="utf-8"),
    verb="read",
    resource_fn=lambda args: path_resource(args["path"], workspace_root=ws),
    input_schema={
        "type": "object",
        "required": ["path"],
        "additionalProperties": False,
        "properties": {"path": {"type": "string", "minLength": 1}},
    },
)

resp = adapter.execute_function_call({"id": "g1", "name": "read_file", "args": {"path": "notes.txt"}})
print(resp)
```

## 4. Tool Registration, Policy, Identity, & Approvals
- Register tools with `adapter.register_tool(name, fn, verb=..., resource_fn=..., input_schema=...)`.
- Pass `caller_context`, `provenance`, `user_goal`, and `idempotency_key` to `execute_function_call()` or `execute_response_calls(response)`.

## 5. Execution, Error Handling, & Audit Receipts
- Returns `{"function_response": {"id": ..., "name": ..., "response": ...}, "is_error": bool}`.
- Policy denials, validation failures, and postcondition failures set `is_error: True` with `response.status` (`"blocked"`, `"validation_failed"`, `"failure"`, or `"unknown"`).
- Inspect receipts via `boundary.receipt_store.query_records(limit=20)`.

## 6. Security Limitations
- Mediates tool-call execution from `FunctionCall` / `GenerateContentResponse` objects; does not wrap or intercept `google.genai.Client` model-inference HTTP calls.
