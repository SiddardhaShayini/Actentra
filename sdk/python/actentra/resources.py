"""Bundled documentation, policy, and runnable example discovery for Actentra."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from actentra_core.version import get_build_provenance


@dataclass(frozen=True, slots=True)
class BundledExample:
    """Metadata describing a runnable Actentra example."""

    name: str
    relative_path: str
    path: Path
    description: str

    def to_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "relative_path": self.relative_path,
            "path": str(self.path),
            "description": self.description,
        }


_EXAMPLE_CATALOG: tuple[tuple[str, str, str], ...] = (
    (
        "minimal_file_write",
        "minimal_file_write.py",
        "[Beginner] Policy-gated, approved, SHA-256 verified file write and receipt check.",
    ),
    (
        "minimal_blocked_action",
        "minimal_blocked_action.py",
        "[Beginner] Fail-closed .env DENY, unapproved ASK block, traversal rejection.",
    ),
    (
        "policy_approvals_receipts",
        "policy_approvals_receipts.py",
        "[Intermediate] ALLOW/DENY/ASK rules, dry-run, validation error, approvals, receipts.",
    ),
    (
        "gateway_demo",
        "gateway_demo.py",
        "[Intermediate] Restart-safe HTTP gateway and persistent SQLite approval lifecycle.",
    ),
    (
        "minimal_agent_integration",
        "minimal_agent_integration.py",
        "[Advanced] Minimal Python agent loop separating model proposals from enforcement.",
    ),
    (
        "agent_function_calling",
        "agent_function_calling.py",
        "[Advanced] FunctionCallAdapter mediating reads and blocking untrusted HTTP.",
    ),
    (
        "real_agent_demo",
        "real_agent_demo/run_demo.py",
        "[Advanced] End-to-end tool-calling agent demo (scripted or Ollama/OpenAI).",
    ),
    (
        "mcp_stdio_example",
        "mcp_stdio_example.py",
        "[Specialized] MCPStdioProxy mediating tools/list pinning and tools/call ALLOW/DENY.",
    ),
    (
        "gateway_http_example",
        "gateway_http_example.py",
        "[Specialized] Loopback HTTP gateway server/client submitting ALLOW and DENY.",
    ),
)

_DOC_ALIASES: dict[str, str] = {
    "readme": "README.md",
    "index": "docs/README.md",
    "quickstart": "docs/guides/quickstart.md",
    "ai-agent-integration": "docs/guides/ai-agent-integration.md",
    "mcp-integration": "docs/guides/mcp-integration.md",
    "developer-guide": "docs/guides/developer-guide.md",
    "api-reference": "docs/reference/api-reference.md",
    "cli-reference": "docs/reference/cli-reference.md",
    "policy-reference": "docs/reference/policy-reference.md",
    "deployment": "docs/guides/deployment.md",
    "testing": "docs/guides/testing.md",
    "troubleshooting": "docs/guides/troubleshooting.md",
    "examples": "examples/README.md",
    "security-model": "ACTENTRA_SECURITY_MODEL.md",
    "changelog": "CHANGELOG.md",
    "release-readiness": "ACTENTRA_RELEASE_READINESS_REPORT.md",
}


def bundled_root() -> Path:
    """Return the root directory containing bundled examples, docs, and policies.

    Prefers ``actentra/_bundled`` inside an installed wheel/package and falls back
    to the repository checkout root in editable/source environments.
    """
    pkg_bundled = Path(__file__).resolve().parent / "_bundled"
    if (pkg_bundled / "examples").is_dir() and (pkg_bundled / "docs").is_dir():
        return pkg_bundled

    repo_root = Path(__file__).resolve().parents[3]
    if (repo_root / "examples").is_dir() and (repo_root / "docs").is_dir():
        return repo_root

    raise FileNotFoundError(
        "Actentra bundled examples and documentation were not found in package data "
        "or repository root."
    )


def bundled_examples_dir() -> Path:
    """Return the directory containing runnable Actentra examples."""
    path = bundled_root() / "examples"
    if not path.is_dir():
        raise FileNotFoundError(f"Bundled examples directory not found: {path}")
    return path


def bundled_docs_dir() -> Path:
    """Return the directory containing Actentra Markdown documentation."""
    path = bundled_root() / "docs"
    if not path.is_dir():
        raise FileNotFoundError(f"Bundled docs directory not found: {path}")
    return path


def bundled_policies_dir() -> Path:
    """Return the directory containing Actentra example policy YAML files."""
    path = bundled_root() / "policies"
    if not path.is_dir():
        raise FileNotFoundError(f"Bundled policies directory not found: {path}")
    return path


def list_bundled_examples() -> list[BundledExample]:
    """Return metadata and paths for all runnable bundled Actentra examples."""
    ex_dir = bundled_examples_dir()
    items: list[BundledExample] = []
    for name, rel_path, description in _EXAMPLE_CATALOG:
        full_path = ex_dir / rel_path
        if full_path.is_file():
            items.append(
                BundledExample(
                    name=name,
                    relative_path=rel_path,
                    path=full_path,
                    description=description,
                )
            )
    return items


def resolve_bundled_example(name: str) -> BundledExample:
    """Resolve an example by short name (e.g. ``minimal_file_write``) or filename."""
    cleaned = name.strip().removesuffix(".py")
    for item in list_bundled_examples():
        if item.name == cleaned or item.relative_path == name.strip():
            return item
    available = ", ".join(item.name for item in list_bundled_examples())
    raise KeyError(f"Unknown bundled example {name!r}. Available: {available}")


def export_bundled_examples(destination: str | Path, *, overwrite: bool = False) -> Path:
    """Copy bundled examples into ``destination`` for standalone inspection and execution."""
    src = bundled_examples_dir()
    dest = Path(destination).resolve()
    if dest.exists() and not overwrite and any(dest.iterdir()):
        raise FileExistsError(
            f"Destination directory is not empty: {dest} (pass overwrite=True / --force)"
        )
    shutil.copytree(
        src,
        dest,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns("__pycache__", "*.py[cod]", "*.db*", ".ipynb_checkpoints"),
    )
    return dest


def list_bundled_docs() -> list[Path]:
    """Return sorted filesystem paths to all bundled documentation Markdown files."""
    root = bundled_root()
    paths: list[Path] = []
    for top_name in (
        "README.md",
        "CHANGELOG.md",
        "ACTENTRA_SECURITY_MODEL.md",
        "ACTENTRA_RELEASE_READINESS_REPORT.md",
    ):
        top_path = root / top_name
        if top_path.is_file():
            paths.append(top_path)
    docs_dir = root / "docs"
    if docs_dir.is_dir():
        paths.extend(sorted(p for p in docs_dir.rglob("*.md") if p.is_file()))
    return paths


def resolve_bundled_doc(name: str = "quickstart") -> Path:
    """Resolve a bundled documentation file by alias (e.g. ``quickstart``) or relative path."""
    root = bundled_root()
    key = name.strip().lower()
    if key in _DOC_ALIASES:
        candidate = root / _DOC_ALIASES[key]
        if candidate.is_file():
            return candidate

    raw = name.strip().replace("\\", "/")
    for base in (root, root / "docs"):
        candidate = (base / raw).resolve()
        try:
            candidate.relative_to(root.resolve())
        except ValueError as exc:
            raise ValueError(f"Documentation path escapes bundled root: {name!r}") from exc
        if candidate.is_file():
            return candidate

    aliases = ", ".join(sorted(_DOC_ALIASES))
    raise FileNotFoundError(
        f"Bundled documentation {name!r} not found. Try an alias ({aliases}) "
        "or a relative path from `actentra docs list`."
    )


def get_provenance() -> dict[str, Any]:
    """Return Actentra package version and artifact build provenance."""
    return get_build_provenance()
