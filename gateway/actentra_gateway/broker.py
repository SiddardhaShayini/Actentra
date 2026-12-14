"""Mode B Execution Broker orchestrating policy, claims, secrets, and OS-isolated workers."""

from __future__ import annotations

import contextlib
import os
import re
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Literal

from actentra.boundary import ActionBlockedError, Boundary
from actentra.secrets import SecretsBroker, SecretsError
from actentra_core.canonicalize import hash_canonical
from actentra_core.checkpoints import SecurityProfile
from actentra_core.claims import ExecutionClaimError
from actentra_core.context import ContextError, PostconditionSpec, validate_postcondition_semantics
from actentra_core.envelope import ActionEnvelope, compute_approval_context_hash
from actentra_core.identity import CallerContext, IdentitySecurityError
from actentra_core.ipc import (
    DEFAULT_IPC_TTL_SECONDS,
    IPCAuthError,
    IPCError,
    IPCValidationError,
    WorkerExecutionRequest,
    WorkerExecutionResponse,
    generate_ipc_nonce,
    generate_ipc_secret,
    read_framed_message,
    validate_and_decode_worker_response,
    write_framed_message,
)
from actentra_core.observability import (
    emit_operational_event,
    generate_correlation_id,
)
from actentra_core.observations import build_observation
from actentra_core.provenance import compute_provenance_digest
from actentra_core.verdict import Decision, Verdict
from actentra_executors.verifiers import WorkspaceFileVerifier
from actentra_gateway.isolation import (
    IsolationGuarantees,
    SandboxedProcess,
    SandboxViolationError,
    WorkerCapabilityProfile,
    WorkerSandbox,
    select_tier1_sandbox,
)
from actentra_gateway.protocol import (
    GatewayProtocolError,
    build_gateway_response,
    parse_gateway_request,
)
from actentra_gateway.services import AppServices

_SECRET_REF_RE = re.compile(r"secret:([a-zA-Z0-9_\-]+)")


def _default_python_worker_executable() -> str:
    base_exe = getattr(sys, "_base_executable", None)
    if isinstance(base_exe, str) and base_exe and Path(base_exe).exists():
        return base_exe
    return sys.executable


def _default_pythonpath_entries() -> list[str]:
    entries: list[str] = []
    # Include the repo's package roots when running from a source checkout
    repo_root = Path(__file__).resolve().parents[2]
    for rel in ("core", "executors", "gateway", "sdk/python", "cli"):
        cand = repo_root / rel
        if cand.is_dir():
            entries.append(str(cand))
    for p in sys.path:
        if p and p not in entries and ("site-packages" in p or "dist-packages" in p):
            entries.append(p)
    return entries


class ExecutionBroker:
    """Authoritative Mode B Broker separating policy/claims/secrets from OS-isolated workers.

    The Broker owns ``AppServices``, ``PolicyEngine``, ``ReceiptStore``, and
    ``SecretsBroker``. Workers never receive arbitrary callables, never access
    ``ReceiptStore`` or the full ``SecretsBroker``, and run inside OS-enforced
    sandboxes. Mode B never silently falls back to Mode A.
    """

    def __init__(
        self,
        services: AppServices,
        *,
        broker_id: str | None = None,
        control_dir: str | Path | None = None,
        workspace_root: str | Path | None = None,
        sqlite_db_path: str | Path | None = None,
        allow_network: bool = False,
        allowed_hosts: list[str] | tuple[str, ...] = (),
        allow_private_ips: bool = False,
        sandbox: WorkerSandbox | None = None,
        max_memory_bytes: int = 256 * 1024 * 1024,
        max_processes: int = 1,
        default_timeout_seconds: float = 30.0,
        require_os_fs_isolation: bool = False,
        ipc_ttl_seconds: float = DEFAULT_IPC_TTL_SECONDS,
    ) -> None:
        self._services = services
        self._broker_id = broker_id or f"broker_{uuid.uuid4().hex[:12]}"
        self._control_dir = (
            Path(control_dir).resolve()
            if control_dir is not None
            else Path(services.boundary.receipt_store.db_path).resolve().parent
        )
        self._workspace_root = (
            Path(workspace_root).resolve()
            if workspace_root is not None
            else (
                Path(services.registry.workspace_root).resolve()
                if services.registry.workspace_root
                else None
            )
        )
        self._sqlite_db_path = Path(sqlite_db_path).resolve() if sqlite_db_path else None
        self._allow_network = allow_network
        self._allowed_hosts = tuple(h.strip().lower() for h in allowed_hosts if h.strip())
        self._allow_private_ips = allow_private_ips
        self._sandbox: WorkerSandbox = sandbox or select_tier1_sandbox()
        self._max_memory_bytes = max_memory_bytes
        self._max_processes = max(1, max_processes)
        self._default_timeout_seconds = default_timeout_seconds
        self._require_os_fs_isolation = require_os_fs_isolation
        self._ipc_ttl_seconds = ipc_ttl_seconds
        self._dispatch_lock = threading.RLock()
        self._verifier: WorkspaceFileVerifier | None = (
            services.file_verifier
            if services.file_verifier is not None
            else (
                WorkspaceFileVerifier(self._workspace_root)
                if self._workspace_root is not None
                else None
            )
        )

    @property
    def broker_id(self) -> str:
        return self._broker_id

    @property
    def services(self) -> AppServices:
        return self._services

    @property
    def boundary(self) -> Boundary:
        return self._services.boundary

    def reconcile_interrupted_executions(self) -> dict[str, Any]:
        """Recover and reconcile any in-flight crossings left after a broker/worker crash."""
        return self._services.boundary.receipt_store.recover_system_state()

    def _extract_scoped_secrets(
        self,
        decision: Decision,
        *,
        secrets_broker: SecretsBroker | None,
    ) -> dict[str, str]:
        """Extract ONLY the named secrets authorized by ``decision.constraints``."""
        secret_headers = decision.constraints.get("secret_headers")
        if not isinstance(secret_headers, dict) or not secret_headers:
            return {}
        needed: set[str] = set()
        for val in secret_headers.values():
            if isinstance(val, str):
                for m in _SECRET_REF_RE.finditer(val):
                    needed.add(m.group(1))
        if not needed:
            return {}
        if secrets_broker is None:
            raise SecretsError(
                f"SecretsBroker is required to resolve authorized secrets {sorted(needed)}"
            )
        resolved: dict[str, str] = {}
        for name in sorted(needed):
            resolved[name] = secrets_broker.get_secret(name)
        return resolved

    def _build_worker_profile(
        self,
        *,
        worker_id: str,
        tool: str,
        temp_dir: Path,
        timeout_seconds: float,
    ) -> WorkerCapabilityProfile:
        is_http = tool.startswith(("http.", "net.http", "webhook."))
        if is_http and not self._allow_network:
            raise SandboxViolationError(
                f"Tool '{tool}' requires network capability, which is disabled on this broker"
            )
        return WorkerCapabilityProfile(
            worker_id=worker_id,
            allowed_tools=(tool,),
            workspace_root=self._workspace_root,
            sqlite_db_path=self._sqlite_db_path if tool == "sql.execute" else None,
            control_dir=self._control_dir,
            temp_dir=temp_dir,
            allow_network=is_http and self._allow_network,
            allowed_hosts=self._allowed_hosts,
            allow_private_ips=self._allow_private_ips,
            max_memory_bytes=self._max_memory_bytes,
            max_processes=self._max_processes,
            timeout_seconds=timeout_seconds,
        )

    def _build_worker_env(self, *, ipc_key: bytes, temp_dir: Path) -> dict[str, str]:
        env: dict[str, str] = {
            "ACTENTRA_WORKER_IPC_KEY": ipc_key.hex(),
            "PYTHONPATH": os.pathsep.join(_default_pythonpath_entries()),
            "TMP": str(temp_dir),
            "TEMP": str(temp_dir),
            "TMPDIR": str(temp_dir),
        }
        for sys_var in ("PATH", "SYSTEMROOT", "SystemDrive", "WINDIR", "LD_LIBRARY_PATH"):
            if sys_var in os.environ:
                env[sys_var] = os.environ[sys_var]
        return env

    def _build_worker_cmd(self, profile: WorkerCapabilityProfile) -> list[str]:
        cmd = [
            _default_python_worker_executable(),
            "-m",
            "actentra_gateway.worker",
            "--worker-id",
            profile.worker_id,
            "--broker-id",
            self._broker_id,
            "--allowed-tools",
            ",".join(profile.allowed_tools),
            "--max-requests",
            "1",
        ]
        if profile.workspace_root is not None:
            cmd.extend(["--workspace-root", str(profile.workspace_root)])
        if profile.sqlite_db_path is not None:
            cmd.extend(["--sqlite-db", str(profile.sqlite_db_path)])
        if profile.allow_network:
            cmd.append("--allow-network")
        if profile.allowed_hosts:
            cmd.extend(["--allowed-hosts", ",".join(profile.allowed_hosts)])
        if profile.allow_private_ips:
            cmd.append("--allow-private-ips")
        return cmd

    def _dispatch_to_isolated_worker(
        self,
        envelope: ActionEnvelope,
        decision: Decision,
        *,
        caller_context: CallerContext | None,
        approval_context_hash: str,
    ) -> dict[str, Any]:
        """Issue claim, spawn OS-isolated worker, run IPC round-trip, verify, record outcome."""
        store = self._services.boundary.receipt_store
        effective_principal = (
            caller_context.authenticated_identity if caller_context else envelope.agent.id
        )

        # Validate postcondition semantics if required
        policy_require_post = bool(
            decision.constraints.get("require_postcondition")
            or "postcondition" in decision.constraints
            or "required_postconditions" in decision.constraints
            or decision.constraints.get("strict_postconditions")
        )
        effective_claim = str(decision.constraints.get("postcondition") or "exists")
        effective_digest = decision.constraints.get("expected_digest")
        validated_post: PostconditionSpec | None = None
        if policy_require_post:
            try:
                validated_post = validate_postcondition_semantics(
                    tool=envelope.action.tool,
                    verb=envelope.action.verb,
                    resource=envelope.action.resource,
                    claim=effective_claim,
                    params=envelope.action.params,
                    expected_digest=effective_digest,
                    strict=True,
                )
                effective_claim = validated_post.claim
                effective_digest = validated_post.expected_digest
            except ContextError as exc:
                err_msg = f"Invalid postcondition semantics: {exc}"
                store.record_outcome(
                    crossing_id=envelope.crossing_id,
                    session_id=envelope.session_id,
                    canonical_hash=envelope.canonical_hash,
                    policy_version=decision.policy_version,
                    status="failure",
                    error=err_msg,
                    reason="invalid_postcondition_semantics",
                    evidence_status="locally_observed",
                )
                store.transition_action_state(
                    envelope.crossing_id,
                    "failed",
                    actor_id="policy",
                    reason="invalid_postcondition_semantics",
                )
                return {
                    "executed": False,
                    "status": "blocked",
                    "error": err_msg,
                    "rule_id": "kernel:postcondition-invalid",
                }

        # Extract scoped credentials BEFORE issuing/executing (fail-closed)
        try:
            scoped_secrets = self._extract_scoped_secrets(
                decision, secrets_broker=self._services.boundary.secrets_broker
            )
        except SecretsError as exc:
            err_msg = f"Credential resolution failed: {exc}"
            store.record_outcome(
                crossing_id=envelope.crossing_id,
                session_id=envelope.session_id,
                canonical_hash=envelope.canonical_hash,
                policy_version=decision.policy_version,
                status="failure",
                error=err_msg,
                reason="credential_resolution_failed",
                evidence_status="locally_observed",
            )
            store.transition_action_state(
                envelope.crossing_id,
                "failed",
                actor_id="kernel",
                reason="credential_resolution_failed",
            )
            return {
                "executed": False,
                "status": "blocked",
                "error": err_msg,
                "rule_id": "kernel:credential-resolution-failed",
            }

        # Fail-closed ExecutionClaim issuance
        appr_or_war = (
            f"approval:{envelope.crossing_id}" if decision.rule_id.endswith(":approved") else None
        )
        try:
            claim = store.issue_execution_claim(
                crossing_id=envelope.crossing_id,
                executor_principal_id=effective_principal,
                session_id=envelope.session_id,
                canonical_hash=envelope.canonical_hash,
                approval_or_warrant_id=appr_or_war,
                context_hash=approval_context_hash,
            )
            if (
                claim is None
                or claim.status != "issued"
                or claim.crossing_id != envelope.crossing_id
                or claim.canonical_hash != envelope.canonical_hash
                or claim.is_expired()
            ):
                raise ExecutionClaimError("Invalid or unusable execution claim")
        except Exception as exc:
            err_label = f"Execution claim issuance failed ({type(exc).__name__})"
            with contextlib.suppress(Exception):
                store.record_outcome(
                    crossing_id=envelope.crossing_id,
                    session_id=envelope.session_id,
                    canonical_hash=envelope.canonical_hash,
                    policy_version=decision.policy_version,
                    status="failure",
                    error=err_label,
                    reason="execution_claim_failed",
                    evidence_status="locally_observed",
                )
            with contextlib.suppress(Exception):
                store.transition_action_state(
                    envelope.crossing_id,
                    "failed",
                    actor_id="kernel",
                    reason="execution_claim_failed",
                )
            if envelope.action.idempotency_key:
                with contextlib.suppress(Exception):
                    store.finalize_idempotency_key(
                        idempotency_key=envelope.action.idempotency_key,
                        principal_id=effective_principal,
                        crossing_id=envelope.crossing_id,
                        status="failed",
                        response={"error": "execution_claim_failed"},
                    )
            return {
                "executed": False,
                "status": "blocked",
                "error": err_label,
                "rule_id": "kernel:claim-issuance-failed",
            }

        store.transition_action_state(
            envelope.crossing_id, "claimed", actor_id=effective_principal, reason="claim_issued"
        )

        worker_id = f"worker_{uuid.uuid4().hex[:12]}"
        request_id = f"req_{uuid.uuid4().hex[:12]}"
        ipc_key = generate_ipc_secret()
        timeout_sec = float(
            decision.constraints.get("timeout_seconds", self._default_timeout_seconds)
        )

        with tempfile.TemporaryDirectory(prefix=f"actentra_{worker_id}_") as tmp_dir_str:
            tmp_dir = Path(tmp_dir_str)
            try:
                profile = self._build_worker_profile(
                    worker_id=worker_id,
                    tool=envelope.action.tool,
                    temp_dir=tmp_dir,
                    timeout_seconds=timeout_sec,
                )
                cwd = self._workspace_root if self._workspace_root is not None else tmp_dir
                sandbox_proc: SandboxedProcess = self._sandbox.spawn(
                    self._build_worker_cmd(profile),
                    profile=profile,
                    env=self._build_worker_env(ipc_key=ipc_key, temp_dir=tmp_dir),
                    cwd=cwd,
                )
            except Exception as exc:
                # Worker never spawned; fail closed and NEVER fall back to Mode A
                err_msg = f"Isolated worker creation failed closed: {type(exc).__name__}: {exc}"
                store.record_outcome(
                    crossing_id=envelope.crossing_id,
                    session_id=envelope.session_id,
                    canonical_hash=envelope.canonical_hash,
                    policy_version=decision.policy_version,
                    status="failure",
                    error=err_msg,
                    reason="worker_isolation_failed",
                    evidence_status="locally_observed",
                )
                store.transition_action_state(
                    envelope.crossing_id,
                    "failed",
                    actor_id="broker",
                    reason="worker_isolation_failed",
                )
                if envelope.action.idempotency_key:
                    store.finalize_idempotency_key(
                        idempotency_key=envelope.action.idempotency_key,
                        principal_id=effective_principal,
                        crossing_id=envelope.crossing_id,
                        status="failed",
                        response={"error": "worker_isolation_failed"},
                    )
                return {
                    "executed": False,
                    "status": "blocked",
                    "error": err_msg,
                    "rule_id": "broker:worker-isolation-failed",
                }

            guarantees: IsolationGuarantees = sandbox_proc.guarantees
            if self._require_os_fs_isolation and not guarantees.os_enforces_fs_write:
                sandbox_proc.cleanup()
                err_msg = (
                    f"OS filesystem write isolation could not be enforced by {guarantees.backend}"
                )
                store.record_outcome(
                    crossing_id=envelope.crossing_id,
                    session_id=envelope.session_id,
                    canonical_hash=envelope.canonical_hash,
                    policy_version=decision.policy_version,
                    status="failure",
                    error=err_msg,
                    reason="os_isolation_not_enforced",
                    evidence_status="locally_observed",
                )
                store.transition_action_state(
                    envelope.crossing_id,
                    "failed",
                    actor_id="broker",
                    reason="os_isolation_not_enforced",
                )
                return {
                    "executed": False,
                    "status": "blocked",
                    "error": err_msg,
                    "rule_id": "broker:os-isolation-unavailable",
                }

            corr_id = (
                str(envelope.action.params.get("_correlation_id"))
                if isinstance(envelope.action.params, dict)
                and "_correlation_id" in envelope.action.params
                else generate_correlation_id()
            )
            now_ts = time.time()
            sec_ctx: dict[str, Any] = {
                "max_taint": envelope.max_taint,
                "provenance_digest": compute_provenance_digest(envelope.provenance),
                "tenant_id": envelope.tenant_id,
                "correlation_id": corr_id,
            }
            emit_operational_event(
                "broker.worker_dispatch",
                correlation_id=corr_id,
                tenant_id=envelope.tenant_id,
                crossing_id=envelope.crossing_id,
                tool=envelope.action.tool,
            )
            if caller_context is not None:
                sec_ctx.update(
                    {
                        "authenticated_principal_id": caller_context.authenticated_identity,
                        "effective_principal_id": caller_context.effective_principal_id,
                        "initiating_principal_id": caller_context.original_initiating_principal_id,
                        "delegating_principal_id": caller_context.delegated_by,
                        "delegation_grant_id": caller_context.delegation_grant_id,
                        "tenant_id": caller_context.tenant_id,
                        "auth_method": (
                            caller_context.credential.auth_method
                            if caller_context.credential
                            else None
                        ),
                        "auth_assurance": (
                            caller_context.credential.assurance_level.value
                            if caller_context.credential
                            else None
                        ),
                    }
                )
            ipc_req = WorkerExecutionRequest(
                request_id=request_id,
                worker_id=worker_id,
                broker_id=self._broker_id,
                claim_id=claim.claim_id,
                crossing_id=envelope.crossing_id,
                session_id=envelope.session_id,
                canonical_hash=envelope.canonical_hash,
                approval_context_hash=approval_context_hash,
                envelope=envelope.to_dict(),
                decision=decision.to_dict(),
                allowed_tools=profile.allowed_tools,
                scoped_secrets=scoped_secrets,
                security_context=sec_ctx,
                issued_at=now_ts,
                expires_at=now_ts + self._ipc_ttl_seconds,
                nonce=generate_ipc_nonce(),
            )

            store.transition_action_state(
                envelope.crossing_id,
                "executing",
                actor_id=effective_principal,
                reason="isolated_worker_dispatch",
            )

            try:
                write_framed_message(sandbox_proc.stdin, ipc_req.signed_dict(ipc_key))
                sandbox_proc.stdin.close()
                rc = sandbox_proc.wait(timeout=timeout_sec)
                if rc != 0:
                    stderr_txt = (
                        sandbox_proc.stderr.read().decode("utf-8", errors="replace").strip()
                    )
                    raise IPCError(
                        f"Worker exited with status {rc}"
                        + (f": {stderr_txt[:200]}" if stderr_txt else "")
                    )
                raw_resp = read_framed_message(sandbox_proc.stdout)
                worker_resp: WorkerExecutionResponse = validate_and_decode_worker_response(
                    raw_resp,
                    key=ipc_key,
                    expected_request_id=request_id,
                    expected_worker_id=worker_id,
                    expected_broker_id=self._broker_id,
                    expected_claim_id=claim.claim_id,
                    expected_canonical_hash=envelope.canonical_hash,
                )
            except (
                TimeoutError,
                IPCError,
                IPCAuthError,
                IPCValidationError,
                BrokenPipeError,
            ) as exc:
                # Worker crashed, timed out, or returned tampered/invalid IPC AFTER dispatch:
                # outcome is UNKNOWN (never falsely claim failure or success!).
                sandbox_proc.terminate_tree()
                err_label = f"Worker execution indeterminate ({type(exc).__name__})"
                with contextlib.suppress(Exception):
                    store.consume_execution_claim(
                        claim.claim_id,
                        executor_principal_id=effective_principal,
                        crossing_id=envelope.crossing_id,
                        canonical_hash=envelope.canonical_hash,
                        approval_or_warrant_id=claim.approval_or_warrant_id,
                        verification_status="unknown",
                    )
                store.record_outcome(
                    crossing_id=envelope.crossing_id,
                    session_id=envelope.session_id,
                    canonical_hash=envelope.canonical_hash,
                    policy_version=decision.policy_version,
                    status="unknown",
                    error=err_label,
                    reason="worker_crash_or_ipc_interruption",
                    evidence_status="unknown",
                )
                store.transition_action_state(
                    envelope.crossing_id,
                    "unknown",
                    actor_id="broker",
                    reason="worker_crash_or_ipc_interruption",
                )
                if envelope.action.idempotency_key:
                    store.finalize_idempotency_key(
                        idempotency_key=envelope.action.idempotency_key,
                        principal_id=effective_principal,
                        crossing_id=envelope.crossing_id,
                        status="reconciliation_required",
                        response={"error": err_label, "status": "unknown"},
                    )
                return {
                    "executed": True,
                    "status": "unknown",
                    "error": err_label,
                    "isolation": guarantees.to_dict(),
                }
            finally:
                sandbox_proc.cleanup()

        # Worker returned an authenticated response; redact any residual secrets in result & error
        def _redact_obj(obj: Any) -> Any:
            broker = self._services.boundary.secrets_broker
            if broker is None or obj is None:
                return obj
            if isinstance(obj, str):
                return broker.redact(obj)
            if isinstance(obj, dict):
                return {k: _redact_obj(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [_redact_obj(v) for v in obj]
            if isinstance(obj, tuple):
                return tuple(_redact_obj(v) for v in obj)
            return obj

        redacted_result = _redact_obj(worker_resp.result)
        res_hash: str | None = None
        if redacted_result is not None:
            with contextlib.suppress(Exception):
                res_hash = hash_canonical(redacted_result)

        err_out = worker_resp.error
        if err_out and self._services.boundary.secrets_broker is not None:
            err_out = self._services.boundary.secrets_broker.redact(err_out)

        if worker_resp.outcome_status == "unknown":
            with contextlib.suppress(Exception):
                store.consume_execution_claim(
                    claim.claim_id,
                    executor_principal_id=effective_principal,
                    crossing_id=envelope.crossing_id,
                    canonical_hash=envelope.canonical_hash,
                    approval_or_warrant_id=claim.approval_or_warrant_id,
                    result_digest=res_hash,
                    verification_status="unknown",
                )
            store.record_outcome(
                crossing_id=envelope.crossing_id,
                session_id=envelope.session_id,
                canonical_hash=envelope.canonical_hash,
                policy_version=decision.policy_version,
                status="unknown",
                result_hash=res_hash,
                error=err_out,
                reason="worker_reported_unknown",
                evidence_status="unknown",
            )
            store.transition_action_state(
                envelope.crossing_id, "unknown", actor_id="broker", reason="worker_reported_unknown"
            )
            if envelope.action.idempotency_key:
                store.finalize_idempotency_key(
                    idempotency_key=envelope.action.idempotency_key,
                    principal_id=effective_principal,
                    crossing_id=envelope.crossing_id,
                    status="reconciliation_required",
                    result_hash=res_hash,
                    response={"status": "unknown", "error": err_out},
                )
            return {
                "executed": True,
                "status": "unknown",
                "error": err_out,
                "isolation": guarantees.to_dict(),
            }

        if worker_resp.outcome_status == "failure":
            with contextlib.suppress(Exception):
                store.consume_execution_claim(
                    claim.claim_id,
                    executor_principal_id=effective_principal,
                    crossing_id=envelope.crossing_id,
                    canonical_hash=envelope.canonical_hash,
                    approval_or_warrant_id=claim.approval_or_warrant_id,
                    result_digest=res_hash,
                    verification_status="error",
                )
            store.record_outcome(
                crossing_id=envelope.crossing_id,
                session_id=envelope.session_id,
                canonical_hash=envelope.canonical_hash,
                policy_version=decision.policy_version,
                status="failure",
                result_hash=res_hash,
                error=err_out or worker_resp.error_type,
                reason="worker_execution_failed",
                evidence_status="locally_observed",
            )
            store.transition_action_state(
                envelope.crossing_id, "failed", actor_id="broker", reason="worker_execution_failed"
            )
            if envelope.action.idempotency_key:
                store.finalize_idempotency_key(
                    idempotency_key=envelope.action.idempotency_key,
                    principal_id=effective_principal,
                    crossing_id=envelope.crossing_id,
                    status="failed",
                    result_hash=res_hash,
                    response={"status": "failure", "error": err_out},
                )
            return {
                "executed": True,
                "status": "failure",
                "result": worker_resp.result,
                "error": err_out,
                "isolation": guarantees.to_dict(),
            }

        # Worker reported success: enforce Broker-side independent postcondition check if required
        if policy_require_post:
            store.transition_action_state(
                envelope.crossing_id,
                "verification_pending",
                actor_id="broker",
                reason="verifying_postcondition",
            )
            if self._verifier is None:
                with contextlib.suppress(Exception):
                    store.consume_execution_claim(
                        claim.claim_id,
                        executor_principal_id=effective_principal,
                        crossing_id=envelope.crossing_id,
                        canonical_hash=envelope.canonical_hash,
                        approval_or_warrant_id=claim.approval_or_warrant_id,
                        result_digest=res_hash,
                        verification_status="unknown",
                    )
                store.record_outcome(
                    crossing_id=envelope.crossing_id,
                    session_id=envelope.session_id,
                    canonical_hash=envelope.canonical_hash,
                    policy_version=decision.policy_version,
                    status="unknown",
                    result_hash=res_hash,
                    error="No independent verifier configured",
                    reason="missing_verifier",
                    evidence_status="unknown",
                )
                store.transition_action_state(
                    envelope.crossing_id, "unknown", actor_id="broker", reason="missing_verifier"
                )
                return {
                    "executed": True,
                    "status": "unknown",
                    "error": "No independent verifier configured",
                    "isolation": guarantees.to_dict(),
                }

            target_res = (
                validated_post.resource if validated_post else envelope.action.resource
            )
            target_claim = validated_post.claim if validated_post else effective_claim
            target_digest = (
                validated_post.expected_digest if validated_post else effective_digest
            )
            try:
                kwargs: dict[str, Any] = {"crossing_id": envelope.crossing_id}
                if target_digest is not None:
                    kwargs["expected_digest"] = target_digest
                obs = self._verifier.verify(resource=target_res, claim=target_claim, **kwargs)
            except Exception as exc:
                obs = build_observation(
                    subject_resource=target_res,
                    claim=target_claim,
                    status="error",
                    verifier_id=getattr(self._verifier, "verifier_id", "actentra.broker.verifier"),
                    verifier_version=getattr(self._verifier, "verifier_version", "1.0.0"),
                    trust_domain="local_host",
                    crossing_id=envelope.crossing_id,
                    error=f"Verifier raised exception: {exc}",
                )

            final_stat: Literal["success", "failure", "unknown"] = (
                "success"
                if obs.status == "verified"
                else "failure"
                if obs.status == "refuted"
                else "unknown"
            )
            ev_stat = (
                "externally_verified"
                if final_stat == "success"
                else "locally_observed"
                if final_stat == "failure"
                else "unknown"
            )
            with contextlib.suppress(Exception):
                store.consume_execution_claim(
                    claim.claim_id,
                    executor_principal_id=effective_principal,
                    crossing_id=envelope.crossing_id,
                    canonical_hash=envelope.canonical_hash,
                    approval_or_warrant_id=claim.approval_or_warrant_id,
                    result_digest=res_hash,
                    evidence_id=obs.observation_id,
                    verification_status="verified" if final_stat == "success" else obs.status,
                )
            store.record_outcome(
                crossing_id=envelope.crossing_id,
                session_id=envelope.session_id,
                canonical_hash=envelope.canonical_hash,
                policy_version=decision.policy_version,
                status=final_stat,
                result_hash=res_hash,
                error=None if final_stat == "success" else f"Postcondition {final_stat}",
                evidence_status=ev_stat,
                observation=obs,
            )
            store.transition_action_state(
                envelope.crossing_id,
                "succeeded"
                if final_stat == "success"
                else "failed"
                if final_stat == "failure"
                else "unknown",
                actor_id="broker",
                reason="broker_postcondition_check",
            )
            return {
                "executed": True,
                "status": final_stat,
                "result": redacted_result,
                "isolation": guarantees.to_dict(),
            }

        # No policy-mandated postcondition: record locally_observed success
        with contextlib.suppress(Exception):
            store.consume_execution_claim(
                claim.claim_id,
                executor_principal_id=effective_principal,
                crossing_id=envelope.crossing_id,
                canonical_hash=envelope.canonical_hash,
                approval_or_warrant_id=claim.approval_or_warrant_id,
                result_digest=res_hash,
                verification_status="unverified",
            )
        store.record_outcome(
            crossing_id=envelope.crossing_id,
            session_id=envelope.session_id,
            canonical_hash=envelope.canonical_hash,
            policy_version=decision.policy_version,
            status="success",
            result_hash=res_hash,
            evidence_status="locally_observed",
        )
        store.transition_action_state(
            envelope.crossing_id, "succeeded", actor_id="broker", reason="isolated_worker_completed"
        )
        if envelope.action.idempotency_key:
            store.finalize_idempotency_key(
                idempotency_key=envelope.action.idempotency_key,
                principal_id=effective_principal,
                crossing_id=envelope.crossing_id,
                status="completed",
                result_hash=res_hash,
                response={"status": "success", "result": redacted_result},
            )
        return {
            "executed": True,
            "status": "success",
            "result": redacted_result,
            "isolation": guarantees.to_dict(),
        }

    def execute_gateway_request(
        self,
        raw_request: dict[str, Any],
        *,
        caller_context: CallerContext | None = None,
    ) -> dict[str, Any]:
        """Accept a GatewayProtocol v1 request, authorize in Broker, and run in Isolated Worker."""
        with self._dispatch_lock:
            if caller_context is not None:
                try:
                    self._services._require_scope_or_operator(caller_context, "crossings:propose")
                    if caller_context.authenticated:
                        caller_context.validate_lifecycle(
                            allow_local_dev=(
                                self._services.security_profile == SecurityProfile.LOCAL_DEV
                            )
                        )
                except IdentitySecurityError as exc:
                    return {
                        "protocol_version": "1",
                        "request_id": str(raw_request.get("request_id", "")),
                        "crossing_id": "",
                        "correlation_id": str(raw_request.get("request_id", "")),
                        "status": "blocked",
                        "verdict": "deny",
                        "rule_id": "identity:unauthorized-principal",
                        "executed": False,
                        "outcome": None,
                        "receipt_ref": None,
                        "error": str(exc),
                    }

            try:
                adapter_req, execute, crossing_payload = parse_gateway_request(
                    raw_request, caller_context=caller_context
                )
            except GatewayProtocolError as exc:
                return {
                    "protocol_version": "1",
                    "request_id": str(raw_request.get("request_id", "")),
                    "crossing_id": "",
                    "correlation_id": str(raw_request.get("request_id", "")),
                    "status": "blocked",
                    "verdict": "deny",
                    "rule_id": f"identity:{exc.code}",
                    "executed": False,
                    "outcome": None,
                    "receipt_ref": None,
                    "error": str(exc),
                }

            if (
                caller_context is not None
                and caller_context.authenticated
                and not caller_context.is_action_allowed_by_delegation(
                    tool=adapter_req.tool,
                    verb=adapter_req.verb,
                    resource=adapter_req.resource,
                )
            ):
                return {
                    "protocol_version": "1",
                    "request_id": adapter_req.call_id,
                    "crossing_id": "",
                    "correlation_id": adapter_req.call_id,
                    "status": "blocked",
                    "verdict": "deny",
                    "rule_id": "identity:delegation-scope-denied",
                    "executed": False,
                    "outcome": None,
                    "receipt_ref": None,
                    "error": (
                        f"Delegation grant for '{caller_context.authenticated_identity}' "
                        f"does not permit {adapter_req.tool} ({adapter_req.verb}) on "
                        f"{adapter_req.resource}"
                    ),
                }

            if (
                execute
                and caller_context is not None
                and not caller_context.is_trusted_operator
                and not caller_context.has_scope("crossings:execute")
            ):
                return {
                    "protocol_version": "1",
                    "request_id": adapter_req.call_id,
                    "crossing_id": "",
                    "correlation_id": adapter_req.call_id,
                    "status": "blocked",
                    "verdict": "deny",
                    "rule_id": "identity:scope-denied",
                    "executed": False,
                    "outcome": None,
                    "receipt_ref": None,
                    "error": f"Principal '{caller_context.principal_id}' lacks 'crossings:execute'",
                }

            # Evaluate policy and persist decision in AppServices WITHOUT in-process dispatch
            crossing_resp = self._services.submit_crossing(
                crossing_payload, execute=False, caller_context=caller_context
            )

            if not execute or crossing_resp.get("verdict") not in (
                "allow",
                "allow_with_constraints",
            ):
                return build_gateway_response(
                    request_id=adapter_req.call_id, crossing_resp=crossing_resp
                )

            if "error" in crossing_resp:
                return build_gateway_response(
                    request_id=adapter_req.call_id, crossing_resp=crossing_resp
                )

            crossing_id = str(crossing_resp["crossing_id"])
            raw_env = self._services.boundary.receipt_store.get_envelope(crossing_id)
            if raw_env is None:
                raise ActionBlockedError(
                    Decision(
                        verdict=Verdict.HOLD,
                        rule_id="broker:missing-envelope",
                        reason="Stored envelope missing after decision",
                        policy_version=str(crossing_resp.get("policy_version", "")),
                        canonical_hash=str(crossing_resp.get("canonical_hash", "")),
                    ),
                    crossing_id,
                )

            from actentra_gateway.worker import _reconstruct_envelope

            envelope = _reconstruct_envelope(raw_env)
            decision = Decision(
                verdict=Verdict(str(crossing_resp["verdict"])),
                rule_id=str(crossing_resp["rule_id"]),
                reason=str(crossing_resp["reason"]),
                policy_version=str(crossing_resp["policy_version"]),
                canonical_hash=str(crossing_resp["canonical_hash"]),
                risk_tags=tuple(str(t) for t in crossing_resp.get("risk_tags", ())),
                constraints=dict(crossing_resp.get("constraints") or {}),
                shadow=bool(crossing_resp.get("shadow", False)),
            )
            ctx_hash = compute_approval_context_hash(
                envelope=envelope,
                policy_version=decision.policy_version,
                authenticated_principal_id=(
                    caller_context.authenticated_identity if caller_context else None
                ),
                effective_principal_id=(
                    caller_context.effective_principal_id if caller_context else None
                ),
                initiating_principal_id=(
                    caller_context.original_initiating_principal_id if caller_context else None
                ),
                delegating_principal_id=(
                    caller_context.delegated_by if caller_context else None
                ),
                delegation_grant_id=(
                    caller_context.delegation_grant_id if caller_context else None
                ),
                tenant_id=(caller_context.tenant_id if caller_context else envelope.tenant_id),
            )
            dispatch_out = self._dispatch_to_isolated_worker(
                envelope,
                decision,
                caller_context=caller_context,
                approval_context_hash=ctx_hash,
            )

            merged_resp = dict(crossing_resp)
            merged_resp["executed"] = dispatch_out["executed"]
            merged_resp["outcome"] = {
                "status": dispatch_out["status"],
                "result": dispatch_out.get("result"),
                "error": dispatch_out.get("error"),
                "isolation": dispatch_out.get("isolation"),
            }
            if dispatch_out["status"] == "blocked" and dispatch_out.get("error"):
                merged_resp["error"] = dispatch_out["error"]
                merged_resp["rule_id"] = dispatch_out.get("rule_id", merged_resp.get("rule_id"))

            return build_gateway_response(
                request_id=adapter_req.call_id, crossing_resp=merged_resp
            )
