"""Release integrity tests for wheel/sdist packaging, provenance, and clean-venv execution."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

import actentra
from actentra_cli.main import app
from actentra_core.version import PACKAGE_VERSION, get_version

REPO_ROOT = Path(__file__).resolve().parents[2]


def _venv_paths(venv_dir: Path) -> tuple[Path, Path]:
    if sys.platform == "win32":
        bin_dir = venv_dir / "Scripts"
        return bin_dir / "python.exe", bin_dir / "actentra.exe"
    bin_dir = venv_dir / "bin"
    return bin_dir / "python", bin_dir / "actentra"


def _run_uv(args: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    uv_bin = shutil.which("uv")
    assert uv_bin is not None, "uv executable is required for release packaging tests"
    return subprocess.run(  # noqa: S603
        [uv_bin, *args],
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _clean_env_outside_repo() -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env.pop("VIRTUAL_ENV", None)
    return env


def test_version_metadata_and_docs_parity() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    expected_version = project["version"]

    assert expected_version == PACKAGE_VERSION
    assert actentra.__version__ == expected_version
    assert get_version() == expected_version

    urls = project.get("urls", {})
    for key in ("Homepage", "Repository", "Documentation", "Changelog", "Issues"):
        assert key in urls and str(urls[key]).startswith("https://")
    assert project.get("classifiers")

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert expected_version in readme
    assert '<img src="assets/' not in readme

    changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [0.1.0a0]" in changelog
    assert f"## [{expected_version}]" in changelog


def test_cli_version_provenance_examples_and_docs(tmp_path: Path) -> None:
    runner = CliRunner()

    res_ver_flag = runner.invoke(app, ["--version"])
    assert res_ver_flag.exit_code == 0, res_ver_flag.output
    assert PACKAGE_VERSION in res_ver_flag.output

    res_ver_cmd = runner.invoke(app, ["version"])
    assert res_ver_cmd.exit_code == 0, res_ver_cmd.output
    assert PACKAGE_VERSION in res_ver_cmd.output

    res_prov = runner.invoke(app, ["provenance", "--json"])
    assert res_prov.exit_code == 0, res_prov.output
    prov = json.loads(res_prov.output)
    assert prov["package"] == "actentra"
    assert prov["version"] == PACKAGE_VERSION

    res_examples = runner.invoke(app, ["examples", "list", "--json"])
    assert res_examples.exit_code == 0, res_examples.output
    examples = json.loads(res_examples.output)
    names = {item["name"] for item in examples}
    assert {
        "minimal_file_write",
        "minimal_blocked_action",
        "agent_function_calling",
        "gateway_demo",
        "gateway_http_example",
        "real_agent_demo",
    }.issubset(names)

    export_dir = tmp_path / "exported_examples"
    res_export = runner.invoke(app, ["examples", "export", str(export_dir)])
    assert res_export.exit_code == 0, res_export.output
    assert (export_dir / "minimal_file_write.py").is_file()
    assert (export_dir / "real_agent_demo" / "run_demo.py").is_file()
    assert not list(export_dir.rglob("__pycache__"))

    res_docs = runner.invoke(app, ["docs", "list", "--json"])
    assert res_docs.exit_code == 0, res_docs.output
    docs_list = json.loads(res_docs.output)
    assert any(p.endswith("quickstart.md") for p in docs_list)

    res_show = runner.invoke(app, ["docs", "show", "quickstart"])
    assert res_show.exit_code == 0, res_show.output
    assert "Actentra Installation & Quickstart Guide" in res_show.output


def test_built_wheel_and_sdist_contents_and_clean_venv_install(tmp_path: Path) -> None:
    if shutil.which("uv") is None:
        pytest.skip("uv is not available on PATH")

    dist_dir = tmp_path / "dist"
    build_proc = _run_uv(["build", "--offline", "--out-dir", str(dist_dir)])
    if build_proc.returncode != 0:
        build_proc = _run_uv(["build", "--out-dir", str(dist_dir)])
    assert build_proc.returncode == 0, f"uv build failed:\n{build_proc.stdout}\n{build_proc.stderr}"

    wheels = list(dist_dir.glob(f"actentra-{PACKAGE_VERSION}-*.whl"))
    sdists = list(dist_dir.glob(f"actentra-{PACKAGE_VERSION}.tar.gz"))
    assert len(wheels) == 1, f"Expected 1 wheel, found {wheels}"
    assert len(sdists) == 1, f"Expected 1 sdist, found {sdists}"
    wheel_path = wheels[0]
    sdist_path = sdists[0]

    # 1. Inspect wheel contents & metadata
    with zipfile.ZipFile(wheel_path) as zf:
        wheel_names = zf.namelist()
        wheel_set = set(wheel_names)
        assert not any("__pycache__" in n or n.endswith(".pyc") for n in wheel_names)
        assert not any(n.endswith((".db", ".db-wal", ".db-shm")) for n in wheel_names)

        required_wheel_entries = {
            "actentra/__init__.py",
            "actentra/boundary.py",
            "actentra/resources.py",
            "actentra/_provenance.json",
            "actentra/_bundled/README.md",
            "actentra/_bundled/CHANGELOG.md",
            "actentra/_bundled/ACTENTRA_SECURITY_MODEL.md",
            "actentra/_bundled/docs/README.md",
            "actentra/_bundled/docs/guides/quickstart.md",
            "actentra/_bundled/docs/reference/api-reference.md",
            "actentra/_bundled/examples/minimal_file_write.py",
            "actentra/_bundled/examples/minimal_blocked_action.py",
            "actentra/_bundled/examples/agent_function_calling.py",
            "actentra/_bundled/examples/gateway_http_example.py",
            "actentra/_bundled/examples/real_agent_demo/run_demo.py",
            "actentra/_bundled/policies/examples/starter.yaml",
            "actentra_core/version.py",
            "actentra_executors/fs.py",
            "actentra_gateway/console.html",
            "actentra_cli/main.py",
        }
        missing_wheel = required_wheel_entries - wheel_set
        assert not missing_wheel, f"Missing expected entries in wheel: {missing_wheel}"

        dist_info = f"actentra-{PACKAGE_VERSION}.dist-info"
        metadata_text = zf.read(f"{dist_info}/METADATA").decode("utf-8")
        assert f"Version: {PACKAGE_VERSION}" in metadata_text
        assert "Project-URL: Repository," in metadata_text
        assert '<img src="assets/' not in metadata_text

        record_text = zf.read(f"{dist_info}/RECORD").decode("utf-8")
        recorded_files = {
            line.split(",", 1)[0] for line in record_text.splitlines() if line.strip()
        }
        assert "actentra/_provenance.json" in recorded_files
        assert "actentra/_bundled/examples/minimal_file_write.py" in recorded_files
        assert "actentra/_bundled/docs/guides/quickstart.md" in recorded_files

        wheel_prov = json.loads(zf.read("actentra/_provenance.json").decode("utf-8"))
        assert wheel_prov["version"] == PACKAGE_VERSION
        assert wheel_prov["package"] == "actentra"
        if (REPO_ROOT / ".git").exists():
            assert wheel_prov["source_commit"]

    # 2. Inspect sdist contents
    prefix = f"actentra-{PACKAGE_VERSION}"
    with tarfile.open(sdist_path, "r:gz") as tf:
        sdist_names = tf.getnames()
        sdist_set = set(sdist_names)
        assert not any("__pycache__" in n or n.endswith(".pyc") for n in sdist_names)
        assert not any(n.endswith((".db", ".db-wal", ".db-shm")) for n in sdist_names)

        required_sdist_entries = {
            f"{prefix}/ARTIFACT_PROVENANCE.json",
            f"{prefix}/MANIFEST.in",
            f"{prefix}/setup.py",
            f"{prefix}/pyproject.toml",
            f"{prefix}/README.md",
            f"{prefix}/CHANGELOG.md",
            f"{prefix}/ACTENTRA_SECURITY_MODEL.md",
            f"{prefix}/docs/guides/quickstart.md",
            f"{prefix}/examples/minimal_file_write.py",
            f"{prefix}/examples/real_agent_demo/run_demo.py",
            f"{prefix}/policies/examples/starter.yaml",
            f"{prefix}/spec/policy.v1.schema.json",
            f"{prefix}/sdk/python/actentra/_provenance.json",
            f"{prefix}/tests/unit/test_release_packaging.py",
        }
        missing_sdist = required_sdist_entries - sdist_set
        assert not missing_sdist, f"Missing expected entries in sdist: {missing_sdist}"

    # 3. Install wheel into an isolated clean venv and test completely outside REPO_ROOT
    venv_dir = tmp_path / "clean_venv"
    venv_proc = _run_uv(["venv", str(venv_dir), "--python", sys.executable], cwd=tmp_path)
    assert venv_proc.returncode == 0, f"uv venv failed:\n{venv_proc.stdout}\n{venv_proc.stderr}"
    venv_python, venv_cli = _venv_paths(venv_dir)

    install_proc = _run_uv(
        ["pip", "install", "--offline", "--python", str(venv_python), str(wheel_path)],
        cwd=tmp_path,
    )
    if install_proc.returncode != 0:
        install_proc = _run_uv(
            ["pip", "install", "--python", str(venv_python), str(wheel_path)],
            cwd=tmp_path,
        )
    assert install_proc.returncode == 0, (
        f"Wheel install failed:\n{install_proc.stdout}\n{install_proc.stderr}"
    )

    workdir = tmp_path / "clean_workdir"
    workdir.mkdir()
    clean_env = _clean_env_outside_repo()

    def run_clean(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(  # noqa: S603
            cmd,
            cwd=str(workdir),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, (
            f"Command failed: {cmd}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
        return proc

    # Verify site-packages isolation, public SDK imports, ALLOW/DENY/ASK/approval & receipt check
    probe_file = workdir / "sdk_probe.py"
    probe_template = """\
import json
from pathlib import Path
import actentra
from actentra import (
    ActionBlockedError,
    Boundary,
    Verdict,
    bundled_docs_dir,
    bundled_examples_dir,
    get_provenance,
    path_resource,
)

repo_root = Path(__REPO_ROOT__).resolve()
pkg_path = Path(actentra.__file__).resolve()
assert repo_root not in pkg_path.parents, f"Imported from repo instead of venv: {pkg_path}"
assert actentra.__version__ == __EXPECTED_VERSION__
assert bundled_examples_dir().is_dir()
assert bundled_docs_dir().is_dir()
prov = get_provenance()
assert prov["provenance_source"] == "embedded_artifact"
assert prov["version"] == __EXPECTED_VERSION__

ws = Path("ws").resolve()
ws.mkdir()
(ws / ".env").write_text("SECRET=1\\n", encoding="utf-8")
ws_pat = path_resource(ws).removeprefix("path:")
policy_yaml = f'''
version: 1
policy_id: wheel-smoke
mode: enforce
defaults:
  verdict: deny
  reason: "Denied by default"
rules:
  - id: deny-env
    match: {{ resource: "**/.env*" }}
    verdict: deny
    reason: "Sensitive .env blocked"
  - id: allow-read
    match: {{ tool: fs.read, verb: read, resource: "path:{ws_pat}/**" }}
    verdict: allow
    reason: "Allow read"
  - id: ask-write
    match: {{ tool: fs.write, verb: write, resource: "path:{ws_pat}/**" }}
    verdict: ask
    reason: "Approve write"
'''

b_no_approve = Boundary.from_yaml(
    policy_yaml=policy_yaml,
    receipts_db="receipts.db",
    workspace_root=ws,
)
try:
    b_no_approve.run(tool="fs.read", verb="read", resource=path_resource(".env", workspace_root=ws))
    raise AssertionError("Expected .env read to be blocked")
except ActionBlockedError as exc:
    assert exc.decision.verdict == Verdict.DENY

ask_res = b_no_approve.run(
    tool="fs.write",
    verb="write",
    resource=path_resource("notes.txt", workspace_root=ws),
    params={"content": "hello\\n"},
    raise_on_blocked=False,
)
assert ask_res.allowed is False
assert ask_res.verdict == Verdict.ASK

b_approve = Boundary.from_yaml(
    policy_yaml=policy_yaml,
    receipts_db="receipts.db",
    workspace_root=ws,
    approval_callback=lambda _env, _dec: True,
)
write_res = b_approve.run(
    tool="fs.write",
    verb="write",
    resource=path_resource("notes.txt", workspace_root=ws),
    params={"content": "hello\\n"},
    verify_postcondition=True,
    raise_on_postcondition_failure=True,
)
assert write_res.allowed is True
assert write_res.verified is True
read_res = b_approve.run(
    tool="fs.read",
    verb="read",
    resource=path_resource("notes.txt", workspace_root=ws),
)
assert read_res.result == "hello\\n"
vr = b_approve.verify_receipts(verify_envelopes=True)
assert vr.ok is True
print(json.dumps({"ok": True, "records": vr.total_records}))
"""
    probe_code = probe_template.replace("__REPO_ROOT__", repr(str(REPO_ROOT))).replace(
        "__EXPECTED_VERSION__", repr(PACKAGE_VERSION)
    )
    probe_file.write_text(probe_code, encoding="utf-8")

    sdk_out = run_clean([str(venv_python), str(probe_file)])
    assert json.loads(sdk_out.stdout.strip())["ok"] is True

    # Verify CLI entry points in clean venv
    ver_out = run_clean([str(venv_cli), "--version"])
    assert PACKAGE_VERSION in ver_out.stdout

    prov_out = run_clean([str(venv_cli), "provenance", "--json"])
    prov_json = json.loads(prov_out.stdout)
    assert prov_json["provenance_source"] == "embedded_artifact"
    assert prov_json["version"] == PACKAGE_VERSION

    policy_dir = workdir / "policy_init"
    run_clean([str(venv_cli), "init", str(policy_dir), "--workspace", str(workdir / "ws")])
    check_out = run_clean(
        [str(venv_cli), "policy", "check", str(policy_dir / "actentra.policy.yaml")]
    )
    assert "OK policy=local-workspace" in check_out.stdout

    verify_out = run_clean([str(venv_cli), "verify-log", str(workdir / "receipts.db"), "-e"])
    assert "OK verified" in verify_out.stdout

    docs_out = run_clean([str(venv_cli), "docs", "show", "quickstart"])
    assert "Actentra Installation & Quickstart Guide" in docs_out.stdout

    # Run bundled examples directly via CLI from clean venv
    ex_write = run_clean([str(venv_cli), "examples", "run", "minimal_file_write"])
    assert "Verified        : True" in ex_write.stdout
    assert "Hash-Chain Check: ok=True" in ex_write.stdout

    ex_blocked = run_clean([str(venv_cli), "examples", "run", "minimal_blocked_action"])
    assert "Blocked as expected" in ex_blocked.stdout
    assert "Hash-Chain Check: ok=True" in ex_blocked.stdout

    ex_agent = run_clean([str(venv_cli), "examples", "run", "real_agent_demo"])
    assert "Protected file unchanged : True" in ex_agent.stdout
    assert "Hash-chain integrity     : ok=True" in ex_agent.stdout

    # Export examples and execute standalone script outside repo
    exported_dir = workdir / "my_examples"
    run_clean([str(venv_cli), "examples", "export", str(exported_dir)])
    standalone = run_clean(
        [
            str(venv_python),
            str(exported_dir / "real_agent_demo" / "run_demo.py"),
            "--backend",
            "scripted",
        ]
    )
    assert "Approved file created    : True" in standalone.stdout
