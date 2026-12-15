# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Cover for keeping audited packages out of the job's Python.

The interpreter that actions/setup-python puts on PATH serves every
later step of the calling job. Packages installed into it stay there
after the action finishes, and any ``.pth`` file or ``sitecustomize``
they ship runs in every later Python process. The install step must
therefore install into a virtual environment of the action's own,
leave PATH and VIRTUAL_ENV alone, and hand that environment to both
pip-audit steps.

The install step runs against stub tooling (see ``conftest.py``); the
audit steps are read out of ``action.yaml``.
"""

from __future__ import annotations

import io
import os
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest
import yaml
from conftest import (
    REPO_ROOT,
    InstallStepRunner,
    install_step,
    step_script,
)

AUDIT_ACTION = "pypa/gh-action-pip-audit@"
VENV_SUBPATH = Path("python-audit-action") / "venv"


def _invocations(log: str) -> list[tuple[str, list[str]]]:
    """Split the stub log into (program, arguments) pairs."""
    calls: list[tuple[str, list[str]]] = []
    for line in log.splitlines():
        key, _, value = line.partition("=")
        if key == "prog":
            calls.append((value, []))
        elif key == "arg":
            calls[-1][1].append(value)
    return calls


def _wheel_dir(tmp_path: Path) -> Path:
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "pkg-1.0-py3-none-any.whl").touch()
    return dist


def test_venv_created_from_job_python(
    run_install_step: InstallStepRunner, tmp_path: Path
):
    """The job's python only creates the venv, cleared of earlier runs."""
    proc, log = run_install_step(_wheel_dir(tmp_path))

    assert proc.returncode == 0, proc.stdout + proc.stderr
    venv = run_install_step.runner_temp / VENV_SUBPATH
    path_tools = {str(run_install_step.stub_dir / t) for t in ("pip", "python")}
    calls = [args for prog, args in _invocations(log) if prog in path_tools]
    assert calls == [["-m", "venv", "--clear", str(venv)]], calls


def test_every_install_runs_in_the_venv(
    run_install_step: InstallStepRunner, tmp_path: Path
):
    """Wheels and tooling install through the venv's own interpreter."""
    dist = _wheel_dir(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("example==1.0\n")

    proc, log = run_install_step(dist)

    assert proc.returncode == 0, proc.stdout + proc.stderr
    venv_python = str(run_install_step.runner_temp / VENV_SUBPATH / "bin" / "python")
    installs = [(p, a) for p, a in _invocations(log) if "install" in a]
    assert installs, log
    assert all(p == venv_python for p, _ in installs), installs
    installed = [arg for _, args in installs for arg in args]
    assert str(dist / "pkg-1.0-py3-none-any.whl") in installed, installs
    assert "requirements.txt" in installed, installs


def test_venv_path_is_a_step_output(
    run_install_step: InstallStepRunner, tmp_path: Path
):
    """The step reports the venv so the audit steps can use it."""
    proc, _ = run_install_step(_wheel_dir(tmp_path))

    assert proc.returncode == 0, proc.stdout + proc.stderr
    venv = run_install_step.runner_temp / VENV_SUBPATH
    output = run_install_step.env_files["GITHUB_OUTPUT"].read_text()
    assert output.splitlines() == [f"venv={venv}"], output


def test_job_environment_left_alone(
    run_install_step: InstallStepRunner, tmp_path: Path
):
    """Nothing is added to PATH or the environment of later steps."""
    proc, _ = run_install_step(_wheel_dir(tmp_path))

    assert proc.returncode == 0, proc.stdout + proc.stderr
    for name in ("GITHUB_ENV", "GITHUB_PATH"):
        content = run_install_step.env_files[name].read_text()
        assert content == "", f"{name}: {content!r}"


def test_audit_steps_use_the_install_venv():
    """Both pip-audit steps audit the venv the install step built."""
    step_id = install_step().get("id")
    assert step_id, "install step needs an id to expose its output"
    action = yaml.safe_load((REPO_ROOT / "action.yaml").read_text())
    audits = [
        s
        for s in action["runs"]["steps"]
        if str(s.get("uses", "")).startswith(AUDIT_ACTION)
    ]
    assert len(audits) == 2, audits
    expected = f"${{{{ steps.{step_id}.outputs.venv }}}}"
    for step in audits:
        assert step["with"].get("virtual-environment") == expected, step


def _wheel(dest: Path, name: str, version: str, requires: str = "") -> Path:
    """Write a minimal, empty wheel that pip will install offline."""
    dist_info = f"{name}-{version}.dist-info"
    metadata = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
    if requires:
        metadata += f"Requires-Dist: {requires}\n"
    files = {
        f"{dist_info}/METADATA": metadata,
        f"{dist_info}/WHEEL": (
            "Wheel-Version: 1.0\nGenerator: test\n"
            "Root-Is-Purelib: true\nTag: py3-none-any\n"
        ),
    }
    path = dest / f"{name}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as whl:
        for arcname, text in files.items():
            whl.writestr(arcname, text)
        record = "".join(f"{a},,\n" for a in files) + f"{dist_info}/RECORD,,\n"
        whl.writestr(f"{dist_info}/RECORD", record)
    return path


def _unbuildable_sdist(dest: Path, name: str, version: str) -> None:
    """Write an sdist whose build fails, like lxml without its headers."""
    base = f"{name}-{version}"
    files = {
        f"{base}/PKG-INFO": (
            f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
        ),
        f"{base}/pyproject.toml": (
            '[build-system]\nrequires = ["no-such-build-backend"]\n'
            'build-backend = "no_such_build_backend"\n'
        ),
    }
    with tarfile.open(dest / f"{base}.tar.gz", "w:gz") as sdist:
        for arcname, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(arcname)
            info.size = len(data)
            sdist.addfile(info, io.BytesIO(data))


@pytest.fixture(name="real_install", scope="module")
def _real_install(
    tmp_path_factory: pytest.TempPathFactory,
) -> tuple[subprocess.CompletedProcess[str], Path]:
    """Run the install step with real pip against a local index.

    The audited wheel depends on ``dep``, whose newest release is an
    sdist that cannot build while an older release has a wheel. pip
    reads only the local directory, so the result never depends on
    PyPI. An empty setuptools wheel stands in for the real one, so the
    step's pip/setuptools upgrade has something to install offline.
    """
    tmp_path = tmp_path_factory.mktemp("real-install")
    index = tmp_path / "index"
    index.mkdir()
    _wheel(index, "setuptools", "0.0.1")
    _wheel(index, "dep", "1.0")
    _unbuildable_sdist(index, "dep", "2.0")
    dist = tmp_path / "dist"
    dist.mkdir()
    _wheel(dist, "app", "1.0", requires="dep")
    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir()
    script = tmp_path / "install-step.sh"
    script.write_text(step_script(install_step()))

    env = dict(os.environ)
    env.pop("VIRTUAL_ENV", None)
    env["PATH"] = f"{Path(sys.executable).parent}{os.pathsep}{env['PATH']}"
    env.update(
        {
            "PIP_NO_INDEX": "1",
            "PIP_FIND_LINKS": str(index),
            "PIP_NO_CACHE_DIR": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "RUNNER_TEMP": str(runner_temp),
            "INPUT_PATH_PREFIX": "",
            "INPUT_ARTEFACT_PATH": str(dist),
            "GITHUB_OUTPUT": str(tmp_path / "github_output"),
        }
    )
    proc = subprocess.run(
        ["bash", str(script)],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
        check=False,
    )
    return proc, runner_temp / VENV_SUBPATH


def test_install_prefers_older_wheel_over_newer_sdist(
    real_install: tuple[subprocess.CompletedProcess[str], Path],
):
    """An older release with a wheel wins over a newer source-only one."""
    proc, venv = real_install

    assert proc.returncode == 0, proc.stdout + proc.stderr
    installed = {p.name for p in venv.glob("lib*/python*/site-packages/*")}
    installed |= {p.name for p in venv.glob("Lib/site-packages/*")}
    assert "dep-1.0.dist-info" in installed, sorted(installed)


def test_installed_versions_logged(
    real_install: tuple[subprocess.CompletedProcess[str], Path],
):
    """The step prints the versions it installed."""
    proc, _ = real_install

    assert proc.returncode == 0, proc.stdout + proc.stderr
    lines = proc.stdout.splitlines()
    assert "app==1.0" in lines, proc.stdout
    assert "dep==1.0" in lines, proc.stdout


def test_package_installs_prefer_binary(
    run_install_step: InstallStepRunner, tmp_path: Path
):
    """Wheel and requirements.txt installs pass --prefer-binary."""
    (tmp_path / "requirements.txt").write_text("example==1.0\n")

    proc, log = run_install_step(_wheel_dir(tmp_path))

    assert proc.returncode == 0, proc.stdout + proc.stderr
    installs = [a for _, a in _invocations(log) if "install" in a]
    packages = [a for a in installs if "setuptools" not in a]
    assert len(packages) == 2, installs
    assert all("--prefer-binary" in a for a in packages), packages
