"""Helpers for path-only fixtures that must use the current host's path syntax."""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath, PureWindowsPath


def native_absolute_path(relative: str) -> str:
    """Return a synthetic absolute path valid for the current host's path parser."""
    root = PureWindowsPath("C:/") if os.name == "nt" else PurePosixPath("/")
    return root.joinpath(relative).as_posix()


def native_workspace_resource(resource: str, workspace: Path) -> str:
    """Rebase a Windows-style C:/work corpus resource into a host-native workspace."""
    raw_path = resource.removeprefix("path:")
    relative = PureWindowsPath(raw_path).relative_to(PureWindowsPath("C:/work"))
    suffix = "" if relative == PureWindowsPath(".") else f"/{relative.as_posix()}"
    return f"path:{workspace.as_posix()}{suffix}"
