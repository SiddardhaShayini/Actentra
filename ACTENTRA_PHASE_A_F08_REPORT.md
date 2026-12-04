# Actentra Phase A — F-08 Remediation Report

**Finding:** F-08 — Default Resource Extraction & Policy Matching  
**Branch:** `fix/phase-a-security-remediation`  
**Status:** Remediated & Verified

## 1. Root Cause
- `_default_resource_extractor` (`sdk/python/actentra/adapters/function_calling.py`) only recognized `("resource", "path", "file_path", "target_path", "filepath", "url", "endpoint")` and silently fell back to `tool:<name>` for any other key (e.g., `filename`, `file`, `target_file`, `dir`).
- `LangChainToolWrapper` (`sdk/python/actentra/adapters/langchain.py`) reused `_default_resource_extractor`.
- `default_mcp_tool_mapper` (`gateway/actentra_gateway/mcp_proxy.py`) used a smaller, inconsistent key tuple `("path", "file_path", "target_file", "directory", "dir")` and also fell back to `mcp:<name>` for security-sensitive tools.

## 2. Changes Implemented
- **[function_calling.py](file:///d:/Actentra/sdk/python/actentra/adapters/function_calling.py):**
  - Defined explicit `_PATH_ARG_KEYS`, `_URL_ARG_KEYS`, `_SQL_ARG_KEYS`, `_EXEC_ARG_KEYS`, and `_is_resource_sensitive_tool(tool_name, verb)`.
  - Updated `_default_resource_extractor` to extract resources consistently across all standard keys, preserve `tool:<name>` for resource-independent tools (e.g. `calculate`), and **fail closed** (`ValueError`) when a security-sensitive tool cannot establish its target resource and no `resource_fn` is provided.
- **[langchain.py](file:///d:/Actentra/sdk/python/actentra/adapters/langchain.py):**
  - Passed `verb=self.verb` into `_default_resource_extractor` while preserving custom `resource_fn`.
- **[mcp_proxy.py](file:///d:/Actentra/gateway/actentra_gateway/mcp_proxy.py):**
  - Aligned `default_mcp_tool_mapper` with `_PATH_ARG_KEYS`, `_URL_ARG_KEYS`, `_EXEC_ARG_KEYS`, and `_is_resource_sensitive_tool` while preserving custom `tool_mapper`.
  - Wrapped `self._tool_mapper(raw_name, raw_args)` in `MCPStdioProxy.handle_message` so resource-extraction failures return a JSON-RPC `isError: True` response cleanly.

## 3. Validation
- Added adversarial regression tests in [test_phase_a_security_remediations.py](file:///d:/Actentra/tests/unit/test_phase_a_security_remediations.py) (`test_f08_*`):
  - Verified `filename`, `filepath`, `target_file`, `file`, and `file_path` cannot bypass `path:**/.env` deny policies across `FunctionCallAdapter`, `LangChainToolWrapper`, and `MCPStdioProxy`.
  - Verified unrecognized argument names on `write_file` fail closed without falling back to `tool:write_file`.
  - Verified custom `resource_fn` and resource-independent `calculate` (`tool:calculate`) continue working.
- Verified in isolated clean-venv wheel install (`F08_blocked= True`).
