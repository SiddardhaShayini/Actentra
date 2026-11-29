"""Setuptools build hooks to bundle examples/docs/policies and artifact provenance."""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from setuptools import setup
from setuptools.command.build_py import build_py
from setuptools.command.sdist import sdist

_ROOT = Path(__file__).resolve().parent
_IGNORE_PATTERNS = shutil.ignore_patterns(
    "__pycache__",
    "*.py[cod]",
    "*.db",
    "*.db-wal",
    "*.db-shm",
    "*.sqlite",
    "*.sqlite3",
    ".ipynb_checkpoints",
)


def _run_git(*args: str) -> str | None:
    try:
        proc = subprocess.run(  # noqa: S603
            ["git", *args],  # noqa: S607
            cwd=str(_ROOT),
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


def _utc_now_iso() -> str:
    source_date_epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if source_date_epoch is not None and source_date_epoch.isdigit():
        return datetime.fromtimestamp(int(source_date_epoch), tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_provenance(version: str) -> dict[str, Any]:
    existing_path = _ROOT / "sdk" / "python" / "actentra" / "_provenance.json"
    if existing_path.is_file():
        data = json.loads(existing_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data["version"] = version
            data["wheel_built_at_utc"] = _utc_now_iso()
            data["wheel_build_python"] = platform.python_version()
            data["wheel_build_platform"] = platform.platform()
            return data

    commit = _run_git("rev-parse", "HEAD") if (_ROOT / ".git").exists() else None
    short_commit = _run_git("rev-parse", "--short", "HEAD") if commit else None
    branch = _run_git("rev-parse", "--abbrev-ref", "HEAD") if commit else None
    tag = _run_git("describe", "--tags", "--exact-match", "HEAD") if commit else None
    commit_ts = _run_git("log", "-1", "--format=%cI", "HEAD") if commit else None
    status_out = _run_git("status", "--porcelain") if commit else None
    dirty_lines = [line for line in (status_out or "").splitlines() if line.strip()]

    return {
        "schema_version": 1,
        "package": "actentra",
        "version": version,
        "source_commit": commit,
        "source_commit_short": short_commit,
        "source_branch": branch,
        "source_tag": tag,
        "source_commit_timestamp": commit_ts,
        "git_dirty": bool(dirty_lines) if commit else None,
        "dirty_paths": dirty_lines[:50],
        "built_at_utc": _utc_now_iso(),
        "build_python": platform.python_version(),
        "build_platform": platform.platform(),
        "build_backend": "setuptools.build_meta",
    }


class ActentraSdist(sdist):
    """Stamp artifact provenance into the sdist release tree without dirtying git."""

    def initialize_options(self) -> None:
        super().initialize_options()
        self._cached_provenance: dict[str, Any] | None = None

    def run(self) -> None:
        # Capture git status before sdist creates the temporary distribution staging folder.
        self._cached_provenance = _build_provenance(str(self.distribution.get_version()))
        super().run()

    def make_release_tree(self, base_dir: str, files: list[str]) -> None:
        super().make_release_tree(base_dir, files)
        base = Path(base_dir)
        version = str(self.distribution.get_version())
        provenance = (
            dict(self._cached_provenance)
            if self._cached_provenance is not None
            else _build_provenance(version)
        )
        provenance["sdist_built_at_utc"] = provenance["built_at_utc"]
        payload = json.dumps(provenance, indent=2) + "\n"

        pkg_prov = base / "sdk" / "python" / "actentra" / "_provenance.json"
        pkg_prov.parent.mkdir(parents=True, exist_ok=True)
        pkg_prov.write_text(payload, encoding="utf-8")

        root_prov = base / "ARTIFACT_PROVENANCE.json"
        root_prov.write_text(payload, encoding="utf-8")


class ActentraBuildPy(build_py):
    """Bundle runnable examples, docs, policies, and provenance into the built wheel."""

    def initialize_options(self) -> None:
        super().initialize_options()
        self._bundled_outputs: list[str] = []

    def run(self) -> None:
        super().run()
        self._bundled_outputs = []
        build_pkg = Path(self.build_lib) / "actentra"
        bundled_dir = build_pkg / "_bundled"
        bundled_dir.mkdir(parents=True, exist_ok=True)

        for folder_name in ("examples", "docs", "policies"):
            src_dir = _ROOT / folder_name
            dst_dir = bundled_dir / folder_name
            if dst_dir.exists():
                shutil.rmtree(dst_dir)
            if src_dir.is_dir():
                shutil.copytree(src_dir, dst_dir, ignore=_IGNORE_PATTERNS)

        for doc_name in (
            "README.md",
            "CHANGELOG.md",
            "ACTENTRA_SECURITY_MODEL.md",
            "ACTENTRA_RELEASE_READINESS_REPORT.md",
        ):
            src_file = _ROOT / doc_name
            if src_file.is_file():
                shutil.copy2(src_file, bundled_dir / doc_name)

        provenance = _build_provenance(str(self.distribution.get_version()))
        prov_path = build_pkg / "_provenance.json"
        prov_path.write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")

        self._bundled_outputs.append(str(prov_path))
        for item in sorted(bundled_dir.rglob("*")):
            if item.is_file():
                self._bundled_outputs.append(str(item))

    def get_outputs(self, include_bytecode: bool = True) -> list[str]:
        base = super().get_outputs(include_bytecode=include_bytecode)
        seen = set(base)
        extra = [p for p in self._bundled_outputs if p not in seen]
        return [*base, *extra]


setup(
    cmdclass={
        "build_py": ActentraBuildPy,
        "sdist": ActentraSdist,
    }
)
