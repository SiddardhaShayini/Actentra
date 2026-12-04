# Actentra Phase A — F-02 Remediation Report

**Finding:** F-02 — Unauthenticated Loopback Approvals & Execution  
**Branch:** `fix/phase-a-security-remediation`  
**Status:** Remediated & Verified

## 1. Root Cause
- `DEFAULT_LOOPBACK_SCOPES` (`core/actentra_core/identity.py`) granted `crossings:approve`, `crossings:execute`, `crossings:claim`, `crossings:outcome`, and `system:admin` to unauthenticated callers on `127.0.0.1`/`::1`/`localhost` when no server token was configured.
- `CallerContext.is_trusted_operator` returned `True` for `"system:admin" in self.scopes` even when `authenticated=False`.
- `CallerContext.is_approver` explicitly permitted `not self.authenticated and self.trust_domain == "local_loopback"`.
- `POST /v1/freeze` and `POST /v1/unfreeze` in `http_service.py` checked `if caller_ctx.authenticated and not caller_ctx.is_trusted_operator:`.

## 2. Changes Implemented
- **[identity.py](file:///d:/Actentra/core/actentra_core/identity.py):**
  - Restricted `DEFAULT_LOOPBACK_SCOPES` to non-privileged read/propose scopes (`crossings:propose`, `crossings:read`, `receipts:read`, `policies:read`, `sessions:read`, `leases:read`, `handoffs:read`, `evidence:read`).
  - Required `self.authenticated` in `CallerContext.is_trusted_operator` and `CallerContext.is_approver`.
  - Added explicit `allow_unauthenticated_loopback: bool = False` parameter to `resolve_http_caller_context()` using `DEFAULT_UNSAFE_DEV_LOOPBACK_SCOPES` only when explicitly enabled.
- **[http_service.py](file:///d:/Actentra/gateway/actentra_gateway/http_service.py):**
  - Added `allow_unauthenticated_loopback: bool = False` to `ActentraHTTPServer`, `create_gateway_server`, and `serve_http`.
  - Prohibited `allow_unauthenticated_loopback=True` in `SecurityProfile.CONTROLLED_PILOT`, `SecurityProfile.EXTERNAL_PRODUCTION`, `REMOTE`, `PRIVATE_NETWORK`, and non-loopback hosts.
  - Updated `_get_caller_context` to check `getattr(server_obj, "allow_unauthenticated_loopback", False) is True`.
  - Fixed `/v1/freeze` and `/v1/unfreeze` to check `if not caller_ctx.is_trusted_operator:`.
- **[main.py](file:///d:/Actentra/cli/actentra_cli/main.py):**
  - Added explicit `--unsafe-unauthenticated-loopback` CLI flag (default `False`) to `actentra serve`.
- Updated `_dispatch_handler` in 7 HTTP gateway unit test files to supply an authenticated Bearer token rather than relying on unauthenticated loopback privileges.

## 3. Validation
- Added adversarial regression tests in [test_phase_a_security_remediations.py](file:///d:/Actentra/tests/unit/test_phase_a_security_remediations.py) (`test_f02_*`):
  - Verified forged `CallerContext(authenticated=False, scopes=("system:admin", "*"))` returns `is_trusted_operator=False` and `is_approver=False`.
  - Verified unauthenticated `127.0.0.1` `POST /v1/crossings/{id}/approve`, `/execute`, `/freeze`, and `/unfreeze` return `403`.
  - Verified `allow_unauthenticated_loopback=True` raises `ValueError` in `CONTROLLED_PILOT` and `EXTERNAL_PRODUCTION`.
- Verified in isolated clean-venv wheel install (`F02_approve= False False`).
