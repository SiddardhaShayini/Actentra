"""Actentra Python SDK."""

from actentra.adapters import (
    AnthropicToolAdapter,
    FunctionCallAdapter,
    GoogleGenAIToolAdapter,
    LangChainToolWrapper,
    LangGraphToolAdapter,
    LlamaIndexToolWrapper,
    ProtectedTool,
    wrap_langchain_tool,
    wrap_langgraph_tools,
    wrap_llamaindex_tool,
)
from actentra.boundary import (
    ActentraError,
    ActionBlockedError,
    ApprovalCallback,
    Boundary,
    CrossingReceipt,
    ExecutionResult,
    PostconditionFailedError,
    cli_approval_prompt,
    path_resource,
)
from actentra.client import ActentraGatewayClient, GatewayClientError, GatewayClientResponse
from actentra.resources import (
    BundledExample,
    bundled_docs_dir,
    bundled_examples_dir,
    bundled_policies_dir,
    bundled_root,
    export_bundled_examples,
    get_provenance,
    list_bundled_docs,
    list_bundled_examples,
    resolve_bundled_doc,
    resolve_bundled_example,
)
from actentra.secrets import (
    SecretsBroker,
    SecretsError,
    dpapi_protect,
    dpapi_unprotect,
)
from actentra_core.canonicalize import CanonicalizationError
from actentra_core.diagnostics import DiagnosticCategory, DiagnosticInfo
from actentra_core.envelope import ProvenanceItem
from actentra_core.policy import (
    PolicyPack,
    PolicyValidationError,
    load_policy_file,
    load_policy_yaml,
)
from actentra_core.receipts import (
    ReceiptRecord,
    ReceiptStore,
    VerificationResult,
    verify_log,
)
from actentra_core.verdict import Decision, Verdict
from actentra_core.version import get_version
from actentra_executors.fs import ExecutorError, LocalFSExecutor, ScopedFSTools
from actentra_executors.http import ScopedHTTPExecutor, ScopedHTTPTools
from actentra_executors.sqlite import ScopedSQLiteExecutor, ScopedSQLiteTools
from actentra_executors.verifiers import WorkspaceFileVerifier

__version__ = get_version()

__all__ = [
    "ActentraError",
    "ActentraGatewayClient",
    "ActionBlockedError",
    "AnthropicToolAdapter",
    "ApprovalCallback",
    "Boundary",
    "BundledExample",
    "CanonicalizationError",
    "CrossingReceipt",
    "Decision",
    "DiagnosticCategory",
    "DiagnosticInfo",
    "ExecutionResult",
    "ExecutorError",
    "FunctionCallAdapter",
    "GatewayClientError",
    "GatewayClientResponse",
    "GoogleGenAIToolAdapter",
    "LangChainToolWrapper",
    "LangGraphToolAdapter",
    "LlamaIndexToolWrapper",
    "LocalFSExecutor",
    "PolicyPack",
    "PolicyValidationError",
    "PostconditionFailedError",
    "ProtectedTool",
    "ProvenanceItem",
    "ReceiptRecord",
    "ReceiptStore",
    "ScopedFSTools",
    "ScopedHTTPExecutor",
    "ScopedHTTPTools",
    "ScopedSQLiteExecutor",
    "ScopedSQLiteTools",
    "SecretsBroker",
    "SecretsError",
    "VerificationResult",
    "Verdict",
    "WorkspaceFileVerifier",
    "__version__",
    "bundled_docs_dir",
    "bundled_examples_dir",
    "bundled_policies_dir",
    "bundled_root",
    "cli_approval_prompt",
    "dpapi_protect",
    "dpapi_unprotect",
    "export_bundled_examples",
    "get_provenance",
    "list_bundled_docs",
    "list_bundled_examples",
    "load_policy_file",
    "load_policy_yaml",
    "path_resource",
    "resolve_bundled_doc",
    "resolve_bundled_example",
    "verify_log",
    "wrap_langchain_tool",
    "wrap_langgraph_tools",
    "wrap_llamaindex_tool",
]
