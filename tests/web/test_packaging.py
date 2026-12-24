"""The wheel holds the whole web client and nothing else, and runs once installed.

Needs uv and the package index (the build backend, and the versions uv.lock names).
"""

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
STATIC = REPO / "src" / "talos" / "web" / "static"
# Test code, caches and editor leftovers that must never ship.
STRAY = re.compile(r"(^|/)(tests?|scratch(pad)?|__pycache__|node_modules)(/|$)"
                   r"|(^|/)(test_[^/]*|conftest\.py|\.[^/]*)$"
                   r"|\.(test|spec)\.m?js$|\.(pyc|bak|orig|rej|swp|tmp|log)$|~$")


def run(*cmd, **kwargs):
    done = subprocess.run([str(c) for c in cmd], capture_output=True, text=True,
                          timeout=600, **kwargs)
    assert done.returncode == 0, f"{cmd[:3]} failed:\n{done.stdout}{done.stderr}"
    return done.stdout


@pytest.fixture(scope="module")
def wheel(tmp_path_factory):
    if not shutil.which("uv"):
        pytest.skip("uv is not installed")
    try:
        socket.create_connection(("pypi.org", 443), timeout=5).close()
    except OSError as exc:
        pytest.skip(f"no network: cannot reach pypi.org ({exc})")
    tmp = tmp_path_factory.mktemp("packaging")
    # Build from a copy: a stale build/ directory in the checkout would leak into
    # the wheel, and building must not write into the repository.
    project = tmp / "project"
    shutil.copytree(REPO / "src", project / "src",
                    ignore=shutil.ignore_patterns("__pycache__", "*.egg-info"))
    for name in ("pyproject.toml", "uv.lock", "README.md"):
        shutil.copy(REPO / name, project)
    run("uv", "build", "--wheel", "--python", sys.executable,
        "--out-dir", tmp / "dist", project, cwd=tmp)
    (built,) = (tmp / "dist").glob("*.whl")
    return built


def test_wheel_contents(wheel):
    names = zipfile.ZipFile(wheel).namelist()
    static = {"talos/web/static/" + p.relative_to(STATIC).as_posix()
              for p in STATIC.rglob("*")
              if p.is_file() and "__pycache__" not in p.parts}
    assert "talos/web/static/index.html" in static
    shipped = {n for n in names if n.startswith("talos/web/static/")}
    assert shipped == static
    assert [n for n in names if STRAY.search(n)] == []
    assert {n.split("/")[0] for n in names if ".dist-info/" not in n} == {"talos"}


def test_installed_wheel_serves(wheel, tmp_path):
    venv = tmp_path / "venv"
    python = venv / "bin" / "python"
    requirements = tmp_path / "requirements.txt"
    run("uv", "venv", venv, "--python", sys.executable, cwd=tmp_path)
    run("uv", "export", "--frozen", "--no-dev", "--extra", "web",
        "--no-emit-project", "--python", sys.executable,
        "--project", wheel.parents[1] / "project", "-o", requirements, cwd=tmp_path)
    run("uv", "pip", "install", "--python", python, "--require-hashes",
        "-r", requirements, cwd=tmp_path)
    run("uv", "pip", "install", "--python", python, "--no-deps", wheel, cwd=tmp_path)

    outside = tmp_path / "elsewhere"
    outside.mkdir()
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("PYTHON", "TALOS_"))}
    env["PYTHONUNBUFFERED"] = "1"
    where = run(python, "-c", "import talos.web; print(talos.web.__file__)",
                cwd=outside, env=env)
    assert Path(where.strip()).is_relative_to(venv)

    log = tmp_path / "server.log"
    with open(log, "w") as out:
        server = subprocess.Popen([venv / "bin" / "talos", "web", "--port", "0"],
                                  cwd=outside, env=env, stdout=out,
                                  stderr=subprocess.STDOUT)
    try:
        url = _wait_for_url(server, log)

        def get(path):
            with urllib.request.urlopen(url + path, timeout=10) as response:
                return response.read()

        assert json.loads(get("healthz"))["ok"] is True
        assert json.loads(get("api/snapshot"))["mode"] == "demo"
        assert get("") == (STATIC / "index.html").read_bytes()
        for folder in ("js", "css", "vendor"):
            for path in (STATIC / folder).rglob("*"):
                if path.is_file() and "__pycache__" not in path.parts:
                    name = path.relative_to(STATIC).as_posix()
                    assert get(name) == path.read_bytes(), name
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()


def _wait_for_url(server, log):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        found = re.search(r"http://127\.0\.0\.1:\d+/", log.read_text())
        if found:
            # The socket is bound before the line is printed, so requests queue.
            return found.group()
        assert server.poll() is None, f"talos web exited:\n{log.read_text()}"
        time.sleep(0.1)
    raise AssertionError(f"talos web printed no address:\n{log.read_text()}")
