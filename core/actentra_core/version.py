"""Single-source version and build provenance helpers for Actentra."""

from __future__ import annotations

import json
import platform
import subprocess
from importlib import metadata
from pathlib import Path
from typing import Any

PACKAGE_NAME = "actentra"
PACKAGE_VERSION = "0.1.0a1"


def _find_repo_root(start: Path | None = None) -> Path | None:
    anchor = (start or Path(__file__)).resolve()
    for candidate in (anchor, *anchor.parents):
        if (candidate / "pyproject.toml").is_file() and (candidate / "core").is_dir():
            return candidate
    return None


def _read_embedded_provenance() -> dict[str, Any] | None:
    sdk_dir = Path(__file__).resolve().parents[2] / "sdk" / "python" / "actentra"
    candidates = [
        Path(__file__).resolve().parents[1] / "actentra" / "_provenance.json",
        sdk_dir / "_provenance.json",
    ]
    repo_root = _find_repo_root()
    if repo_root is not None:
        candidates.append(repo_root / "ARTIFACT_PROVENANCE.json")
    for path in candidates:
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except (OSError, json.JSONDecodeError):
                continue
    return None


def _run_git(repo_root: Path, *args: str) -> str | None:
    try:
        proc = subprocess.run(  # noqa: S603
            ["git", *args],  # noqa: S607
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def _collect_git_provenance(repo_root: Path) -> dict[str, Any] | None:
    if not (repo_root / ".git").exists():
        return None
    commit = _run_git(repo_root, "rev-parse", "HEAD")
    if not commit:
        return None
    short_commit = _run_git(repo_root, "rev-parse", "--short", "HEAD") or commit[:7]
    branch = _run_git(repo_root, "rev-parse", "--abbrev-ref", "HEAD")
    tag = _run_git(repo_root, "describe", "--tags", "--exact-match", "HEAD")
    commit_ts = _run_git(repo_root, "log", "-1", "--format=%cI", "HEAD")
    status_out = _run_git(repo_root, "status", "--porcelain")
    dirty_lines = [line for line in (status_out or "").splitlines() if line.strip()]
    return {
        "source_commit": commit,
        "source_commit_short": short_commit,
        "source_branch": branch,
        "source_tag": tag,
        "source_commit_timestamp": commit_ts,
        "git_dirty": bool(dirty_lines),
        "dirty_paths": dirty_lines[:50],
    }


def get_version() -> str:
    """Return the canonical Actentra package version."""
    embedded = _read_embedded_provenance()
    if embedded is not None and isinstance(embedded.get("version"), str):
        return str(embedded["version"])
    return PACKAGE_VERSION


def get_installed_metadata_version() -> str | None:
    """Return the version recorded in installed distribution metadata, if available."""
    try:
        return metadata.version(PACKAGE_NAME)
    except metadata.PackageNotFoundError:
        return None


def get_build_provenance() -> dict[str, Any]:
    """Return artifact provenance including source commit, version, and build metadata."""
    embedded = _read_embedded_provenance()
    installed_ver = get_installed_metadata_version()
    repo_root = _find_repo_root()

    direct_url_info: dict[str, Any] | None = None
    wheel_record_count: int | None = None
    try:
        dist = metadata.distribution(PACKAGE_NAME)
        direct_url_raw = dist.read_text("direct_url.json")
        if direct_url_raw:
            parsed = json.loads(direct_url_raw)
            if isinstance(parsed, dict):
                direct_url_info = parsed
        if dist.files is not None:
            wheel_record_count = len(list(dist.files))
    except (metadata.PackageNotFoundError, OSError, json.JSONDecodeError):
        pass

    if embedded is not None:
        payload = dict(embedded)
        payload["provenance_source"] = "embedded_artifact"
    elif repo_root is not None:
        git_info = _collect_git_provenance(repo_root) or {}
        payload = {
            "schema_version": 1,
            "package": PACKAGE_NAME,
            "version": PACKAGE_VERSION,
            "source_commit": git_info.get("source_commit"),
            "source_commit_short": git_info.get("source_commit_short"),
            "source_branch": git_info.get("source_branch"),
            "source_tag": git_info.get("source_tag"),
            "source_commit_timestamp": git_info.get("source_commit_timestamp"),
            "git_dirty": git_info.get("git_dirty"),
            "dirty_paths": git_info.get("dirty_paths", []),
            "built_at_utc": None,
            "build_python": platform.python_version(),
            "build_platform": platform.platform(),
            "build_backend": "editable_or_source_checkout",
            "provenance_source": "git_checkout",
        }
    else:
        payload = {
            "schema_version": 1,
            "package": PACKAGE_NAME,
            "version": installed_ver or PACKAGE_VERSION,
            "source_commit": None,
            "source_commit_short": None,
            "source_branch": None,
            "source_tag": None,
            "source_commit_timestamp": None,
            "git_dirty": None,
            "dirty_paths": [],
            "built_at_utc": None,
            "build_python": platform.python_version(),
            "build_platform": platform.platform(),
            "build_backend": "unknown",
            "provenance_source": "metadata_only",
        }

    payload["runtime_package_version"] = PACKAGE_VERSION
    payload["installed_metadata_version"] = installed_ver
    payload["runtime_python"] = platform.python_version()
    payload["runtime_platform"] = platform.platform()
    payload["direct_url"] = direct_url_info
    payload["installed_file_count"] = wheel_record_count
    return payload
